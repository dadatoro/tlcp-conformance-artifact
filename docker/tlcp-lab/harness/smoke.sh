#!/bin/bash
# tlcp-lab 冒烟测试（在 harness 里以 checker 身份跑：ssh ... 'bash /repo/docker/tlcp-lab/harness/smoke.sh'）
#
# 第 1 段 握手：每个被测端用未篡改的正常握手连一次，验证 PKI 装载与套件协商（openHiTLS 吃 Tongsuo 私钥、
#            GmSSL 自建 PKI 这两处都是本次迁移新引入的，未实测过）
# 第 2 段 填充预言机 N=200：只比第一级（条款符合性）是否与 v2 一致——
#            ts840-ecc 与 gotlcp-ecc 应为 conformant，gotlcp-faulty-ecc 应为 violation。
#            N=200 时填充合法组非空的概率只有约 54%，第二级 inconclusive 属正常，不算失败。
#            但**第一级也要看样本数**：只分析到个位数条试验却报 conformant 是没有意义的，
#            smoke 会判 FAIL_insufficient_samples（下限 = 0.9N）。
# 结果：/out/smoke/summary.json（写回 Windows 项目目录），大文件在 /work/smoke
set -u
N="${N:-200}"
T=/opt/tongsuo/bin/openssl          # 与 ts840 镜像同一构建（harness 从该镜像拷入，路径不能改，见 Dockerfile）
# SSH 会话不继承 Dockerfile ENV，这里显式设全
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo PO_RELAY_PY=/repo/tools/padding_oracle/relay.py
"$T" version | grep -q "Tongsuo 8.4.0" || { echo "FATAL: $T 不是 Tongsuo 8.4.0"; exit 2; }
PO=/repo/tools/padding_oracle
W=/work/smoke; O=/out/smoke; mkdir -p "$W" "$O"
declare -A RES

# ---------------------------------------------------------------- 1 握手
# tag host port suite pki clientcert(yes|no)
HS=(
  "ts840-ecc     ts840-ecc     15621 ECC-SM2-SM4-CBC-SM3   /pki       no"
  "ts840-ecdhe   ts840-ecdhe   15631 ECDHE-SM2-SM4-CBC-SM3 /pki       yes"
  "ts850-ecc     ts850-ecc     15641 ECC-SM2-SM4-CBC-SM3   /pki       no"
  "gotlcp-ecdhe  gotlcp-ecdhe  15651 ECDHE-SM2-SM4-CBC-SM3 /pki       yes"
  "gotlcp-ecc    gotlcp-ecc    15661 ECC-SM2-SM4-CBC-SM3   /pki       no"
  "gotlcp-faulty gotlcp-faulty-ecc 15671 ECC-SM2-SM4-CBC-SM3 /pki     no"
  "openhitls-ecc openhitls-ecc 15681 ECC-SM2-SM4-CBC-SM3   /pki       no"
  "gmssl-ecc     gmssl-ecc     15691 ECC-SM2-SM4-CBC-SM3   /pki-gmssl no"
)
echo "== 1 握手"
for line in "${HS[@]}"; do
  read -r tag host port suite pki cc <<< "$line"
  args=(s_client -enable_ntls -ntls -connect "$host:$port" -cipher "$suite" -CAfile "$pki/sca.crt" -no_ticket)
  [ "$cc" = yes ] && args+=(-sign_cert /pki/csign.crt -sign_key /pki/csign.key -enc_cert /pki/cenc.crt -enc_key /pki/cenc.key)
  out=$(printf 'GET / HTTP/1.0\r\n\r\n' | timeout 10 "$T" "${args[@]}" 2>&1)
  echo "$out" > "$O/hs_$tag.log"
  # 判据必须是"Cipher is" **且没有 fatal alert**。只 grep "Cipher is" 会假阳性：
  # s_client 在协商出套件之后、握手最终以 fatal alert 结束时，照样打印那一行。
  # 2026-09-30 实测 gmssl-ecc 就是这种情况（同时打印 "Cipher is ECC-SM2-SM4-CBC-SM3"
  # 与 "alert bad certificate"，grep 命中而成绿），详见 tools/c1_probe/LAB核验记录_2026-09-30.md §7.1。
  if echo "$out" | grep -qE "Cipher is (ECC|ECDHE)-SM2-SM4-CBC-SM3" \
     && ! echo "$out" | grep -qiE "alert (bad|unexpected|handshake|decrypt|illegal|internal|unknown|no |unsupported|access|decode|decompress|export|insufficient|protocol|record|user)"; then
    RES[hs_$tag]=ok
  else
    RES[hs_$tag]=FAIL
  fi
  printf '  %-14s %s\n' "$tag" "${RES[hs_$tag]}"
done

# ---------------------------------------------------------------- 2 填充预言机
# 抓包口：Kali 上是 lo（服务端与中继同机）；这里客户端→中继走 lo，中继→服务端走 lab 网卡，
# analyze_batch.py 按 server_port 取的正是中继→服务端那一跳，所以抓 lab 网卡。网卡名按路由现查，不写死 eth0。
iface_for() { ip route get "$(getent hosts "$1" | awk '{print $1}')" | grep -oP 'dev \K\S+'; }
# tag host port expected_level1
PO_CASES=(
  "ts840-ecc     ts840-ecc         15621 conformant"
  "gotlcp-ecc    gotlcp-ecc        15661 conformant"
  "gotlcp-faulty gotlcp-faulty-ecc 15671 violation"
)
echo "== 2 填充预言机 N=$N"
rport=16000
for line in "${PO_CASES[@]}"; do
  read -r tag host port expect <<< "$line"
  if [ "${RES[hs_$tag]:-FAIL}" != ok ]; then RES[po_$tag]=SKIP_handshake_failed; echo "  $tag 跳过（握手未通）"; continue; fi
  ifc=$(iface_for "$host"); rport=$((rport+10))
  dumpcap -i "$ifc" -P -q -w "$W/$tag.pcap" -f "tcp port $port" > "$W/${tag}_dump.log" 2>&1 & DP=$!
  sleep 2
  PO_SERVER_HOST="$host" python3 "$PO/batch_probe.py" "$N" "$T" /pki ECC-SM2-SM4-CBC-SM3 "$port" "$rport" \
      corrupt_last "$W/$tag" - > "$W/${tag}_batch.log" 2>&1
  sleep 1; kill $DP; wait $DP 2>/dev/null
  python3 "$PO/analyze_batch.py" "$W/$tag.pcap" "$W/${tag}_keylog.txt" "$port" "$O/po_${tag}_verdict.json" \
      > "$O/po_${tag}_analyze.log" 2>&1
  read -r got nSamp <<< "$(python3 -c "
import json
d=json.load(open('$O/po_${tag}_verdict.json'))
print(d['clause_6_3_3_4_3'], d['n_pad_ok']+d['n_pad_bad'])" 2>/dev/null || echo 'error 0')"
  # 样本数下限：判据必须看"有多少条试验真的被分析到了"。
  # 2026-09-30 实测过只采到 2/200 条而 analyze 仍报 conformant、冒烟照样判 ok 的情况
  # （原因见 tools/padding_oracle/batch_probe.py 的 _wait_relay_listen 注释）。
  minS=$(( N * 9 / 10 ))
  if [ "$got" = "$expect" ] && [ "$nSamp" -ge "$minS" ]; then
    RES[po_$tag]=ok
  elif [ "$nSamp" -lt "$minS" ]; then
    RES[po_$tag]="FAIL_insufficient_samples_${nSamp}_of_${N}"
  else
    RES[po_$tag]="FAIL_got_${got}_expected_${expect}"
  fi
  printf '  %-14s iface=%s 样本 %s/%s 第一级=%s（期望 %s）→ %s\n' "$tag" "$ifc" "$nSamp" "$N" "$got" "$expect" "${RES[po_$tag]}"
done

# ---------------------------------------------------------------- 汇总
{ echo "{"; first=1
  for k in "${!RES[@]}"; do [ $first = 1 ] || echo ","; first=0; printf '  "%s": "%s"' "$k" "${RES[$k]}"; done
  echo; echo "}"; } > "$O/summary.json"
cp /out/harness_env.txt "$O/" 2>/dev/null || true
# 已知缺口白名单（空格分隔，两侧留空格便于精确匹配）：这些不是"通过"，是**已知且已定位**的失败。
# 目的是让退出码只在出现**新**失败时非 0——一个永远红着的门禁等于没有门禁，会被直接忽略。
# 来源：tools/c1_probe/LAB核验记录_2026-09-30.md §7.1（openHiTLS 要求 sca 签的客户端证书；
# GmSSL 要求其子 CA 签的客户端证书），2026-09-30 定位。
# 若哪天这些项变绿，会打印 KNOWN_GAP_FIXED，提醒把白名单删掉。
KNOWN_GAPS=" hs_openhitls-ecc hs_gmssl-ecc "
fails=0; gaps=0; fixed=""; gaplist=""
for k in "${!RES[@]}"; do
  if [[ "$KNOWN_GAPS" == *" $k "* ]]; then
    if [ "${RES[$k]}" = ok ]; then fixed="$fixed $k"; else gaps=$((gaps+1)); gaplist="$gaplist $k"; fi
  else
    [ "${RES[$k]}" = ok ] || fails=$((fails+1))
  fi
done
echo "== 汇总：$O/summary.json，未通过 $fails 项（另有已知缺口 $gaps 项，不计入退出码）"
[ "$gaps" -gt 0 ] && echo "   已知缺口：$gaplist （详见 LAB核验记录 §7.1）"
[ -n "$fixed" ] && echo "   ⚠ KNOWN_GAP_FIXED：$fixed 现在是绿的，请从 smoke.sh 的白名单里删掉"
[ "$fails" = 0 ]
