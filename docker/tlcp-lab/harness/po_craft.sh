#!/bin/bash
# po_craft.sh —— 填充预言机**确定性构造用例**（密码学贡献审视 建议 B），在 harness 里以 checker 身份跑：
#   ssh ... 'setsid bash /repo/docker/tlcp-lab/harness/po_craft.sh [R=100] [N_RAND=2000] > /work/po_craft.log 2>&1 < /dev/null &'
#
# 段 1 确定性用例：6 个用例 × R 次 × 每个目标（目标之间并行、用例之间串行）。
#      客户端 pocraftclient 持有客户端写密钥，在 CBC 加密前直接改明文尾部（tools/padding_oracle/craft/pocraft.go），
#      不经中继、不需要 pcap/keylog——服务端的 Alert 由客户端自己解密读出。
# 段 2 盲区对照：在宽松阳性对照 gotlcp-lax-ecc 上跑一遍**原有**随机密文探测（batch_probe + analyze_batch）。
#      期望它判"合规"——这正是要证明的：随机探测按构造查不出 POODLE-TLS 类宽松检查，而段 1 的 padcontent 能。
# 判定与门禁：tools/padding_oracle/craft/judge_craft.py（退出码把关）；结果 /out/po_craft/summary.json。
#
# 不动任何已冻结数字：段 2 的产物写在 /out/po_craft/，不写 /out/po_multi/。
set -u
R="${1:-100}"; N_RAND="${2:-2000}"
T=/opt/tongsuo/bin/openssl
PC=/opt/gotlcp/pocraftclient
CR=/repo/tools/padding_oracle/craft
PO=/repo/tools/padding_oracle
W=/work/po_craft; O=/out/po_craft
rm -rf "$W"; mkdir -p "$W" "$O"
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo PO_RELAY_PY=$PO/relay.py
"$T" version | grep -q "Tongsuo 8.4.0" || { echo "FATAL: $T 不是 Tongsuo 8.4.0"; exit 2; }
[ -x "$PC" ] || { echo "FATAL: 缺 $PC（gotlcp 与 harness 镜像需重建）"; exit 2; }
getent hosts gotlcp-lax-ecc > /dev/null || { echo "FATAL: gotlcp-lax-ecc 不可达（compose 需重新 up）"; exit 2; }
CASES="none mac padcontent padlen padmac maxpad"

# ---------------------------------------------------------------- 客户端证书
# openHiTLS 按 /pki/sca.crt 校验客户端链，所以现签一对 sca 的（与 c1.sh 同法）；ECDHE 双向认证用 cca 签的 csign/cenc。
# GmSSL 3.1.1 要求由其子 CA 签发的客户端证书，且按"实体证书 + CA 链"校验，所以只给签名证书。
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\nO=CryptoImpl-Bench TEST ONLY\n' > "$W/req.cnf"
for n in csign2 cenc2; do
  "$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/$n.key"
  "$T" req -new -key "$W/$n.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=$n" -out "$W/$n.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyAgreement\n' > "$W/$n.ext"
  "$T" x509 -req -in "$W/$n.csr" -CA /pki/sca.crt -CAkey /pki/sca.key -CAcreateserial -days 30 -sm3 \
      -extfile "$W/$n.ext" -out "$W/$n.crt" 2>/dev/null
done
CERT_SCA="-sig $W/csign2.crt,$W/csign2.key -enc $W/cenc2.crt,$W/cenc2.key"
CERT_PKI="-sig /pki/csign.crt,/pki/csign.key -enc /pki/cenc.crt,/pki/cenc.key"
G=/opt/gmssl/bin/gmssl
if [ ! -s "$W/gmcsign.crt" ]; then
  "$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/gmcsign.key"
  "$T" req -new -key "$W/gmcsign.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=gmcsign" -out "$W/gmcsign.csr"
  LD_LIBRARY_PATH=/opt/gmssl/lib "$G" reqsign -in "$W/gmcsign.csr" -days 30 -key_usage digitalSignature -key_usage nonRepudiation \
      -cacert /pki-gmssl/cacert.pem -key /pki-gmssl/cakey.pem -pass 1234 -out "$W/gmcsign.crt"
fi
CERT_GM="-sig $W/gmcsign.crt,$W/gmcsign.key"
cc_args() { case "$1" in sca) echo "$CERT_SCA";; pki) echo "$CERT_PKI";; gm) echo "$CERT_GM";; *) echo "";; esac; }

# tag host port suite 客户端证书 角色（neg=阴性对照 faulty/lax=阳性对照 target=被测）
TG=(
  "normal      gotlcp-ecc        15661 ECC_SM4_CBC_SM3   -   neg"
  "go_ecdhe    gotlcp-ecdhe      15651 ECDHE_SM4_CBC_SM3 pki neg"
  "faulty      gotlcp-faulty-ecc 15671 ECC_SM4_CBC_SM3   -   faulty"
  "lax         gotlcp-lax-ecc    15721 ECC_SM4_CBC_SM3   -   lax"
  "ts840_ecc   ts840-ecc         15621 ECC_SM4_CBC_SM3   -   target"
  "ts840_ecdhe ts840-ecdhe       15631 ECDHE_SM4_CBC_SM3 pki target"
  "ts850_ecc   ts850-ecc         15641 ECC_SM4_CBC_SM3   -   target"
  "openhitls   openhitls-ecc     15681 ECC_SM4_CBC_SM3   sca target"
  "gmssl_ecc   gmssl-ecc         15691 ECC_SM4_CBC_SM3   gm  target"
)
{ date -u +%FT%TZ; "$T" version; cat /opt/gotlcp/build_env.txt; python3 --version; echo "R=$R N_RAND=$N_RAND"; } > "$O/env.txt"
: > "$W/roles.txt"

# ClientHello 剖面：基线握手先 strict（GB/T 38636，无扩展），不通再 gmt0024（GM/T 0024—2023，带扩展）。
# 选中的剖面对该端点**固定**并记录，确定性填充沿用——探针阶段失败不换剖面重试，否则会把"探针导致的失败"误当"Hello 被拒"。
declare -A PROF
echo; echo "== 0 基线握手（确定与记录 Hello 剖面）"
for line in "${TG[@]}"; do
  read -r tag host port suite cc role <<< "$line"; echo "$tag $role" >> "$W/roles.txt"
  PROF[$tag]=gmt0024  # 默认兜底；两种都不通时至少不会传 none 给 pocraftclient
  for prof in strict gmt0024; do
    for _ in $(seq 10); do
      # shellcheck disable=SC2086
      CRYPTOIMPL_HELLO_PROFILE=$prof CRYPTOIMPL_PO_CASE=none timeout 20 "$PC" -host "$host" -port "$port" -suite "$suite" -wait 2s \
          $(cc_args "$cc") > "$W/base_${tag}_$prof.log" 2>&1
      grep -q "connection refused" "$W/base_${tag}_$prof.log" || break; sleep 0.5
    done
    if grep -q "hs=ok" "$W/base_${tag}_$prof.log"; then PROF[$tag]=$prof; break; fi
  done
  printf '  %-12s %-7s 剖面=%s\n' "$tag" "$role" "${PROF[$tag]}"
done
python3 - <<PY > "$O/hello_profile.json"
import json; prof = {$(for t in "${!PROF[@]}"; do echo "\"$t\": \"${PROF[$t]}\","; done)}
json.dump({"hello_profile": prof}, open("/dev/stdout", "w"), ensure_ascii=False, indent=1)
PY

# ---------------------------------------------------------------- 1 确定性用例
echo "== 1 确定性用例（$CASES）× R=$R，目标并行 $(date +%T)"
run_tg() {  # <tag> <host> <port> <suite> <cc>
  local tag=$1 host=$2 port=$3 suite=$4 cc=$5 c i prof=${PROF[$1]}
  for c in $CASES; do
    for ((i = 0; i < R; i++)); do
      # GmSSL 每次握手失败后退出重启，紧随其后的探针会撞上 connection refused；重试到连上。
      for _ in $(seq 10); do
        # shellcheck disable=SC2046
        CRYPTOIMPL_HELLO_PROFILE=$prof CRYPTOIMPL_PO_CASE=$c timeout 20 "$PC" -host "$host" -port "$port" -suite "$suite" -wait 2s \
            $(cc_args "$cc") > "$W/${tag}_$c.tmp" 2>> "$W/${tag}_stderr.log"
        grep -q "connection refused" "$W/${tag}_$c.tmp" || break; sleep 0.5
      done
      cat "$W/${tag}_$c.tmp" >> "$W/${tag}_$c.txt"
    done
  done
  echo "   $tag 完成 $(date +%T)"
}
for line in "${TG[@]}"; do
  read -r tag host port suite cc role <<< "$line"
  run_tg "$tag" "$host" "$port" "$suite" "$cc" &
done
wait

# ---------------------------------------------------------------- 2 盲区对照：随机密文探测打宽松对照
echo; echo "== 2 随机密文探测 × N=$N_RAND 打 gotlcp-lax-ecc（期望：判合规 = 盲区复现）$(date +%T)"
ifc=$(ip route get "$(getent hosts gotlcp-lax-ecc | awk '{print $1}')" | grep -oP 'dev \K\S+')
dumpcap -i "$ifc" -P -q -w "$W/lax_rand.pcap" -f "tcp port 15721" > "$W/lax_rand_dump.log" 2>&1 &
DP=$!; sleep 2
PO_SERVER_HOST=gotlcp-lax-ecc python3 "$PO/batch_probe.py" "$N_RAND" "$T" /pki ECC-SM2-SM4-CBC-SM3 15721 17210 \
    corrupt_last "$W/lax_rand" - > "$W/lax_rand_batch.log" 2>&1
sleep 1; kill $DP; wait $DP 2>/dev/null
python3 "$PO/analyze_batch.py" "$W/lax_rand.pcap" "$W/lax_rand_keylog.txt" 15721 "$O/lax_rand_verdict.json" \
    > "$O/lax_rand_analyze.log" 2>&1
tail -3 "$O/lax_rand_analyze.log"

# ---------------------------------------------------------------- 3 判定与门禁
echo; echo "== 3 两级判定"
python3 "$CR/judge_craft.py" "$W" "$W/roles.txt" "$R" "$O/summary.json"; rc=$?
cp "$W"/*_*.txt "$W"/*_stderr.log "$O/" 2>/dev/null
python3 - "$O/lax_rand_verdict.json" "$N_RAND" <<'PY' || rc=1
import json, sys
v = json.load(open(sys.argv[1])); N = int(sys.argv[2])
n = v["n_pad_ok"] + v["n_pad_bad"]
ok_n = n >= 0.99 * N
ok_c = v["clause_6_3_3_4_3"] == "conformant"
print(f"  [{'ok  ' if ok_n else 'FAIL'}] 随机探测样本 {n}/{N}")
print(f"  [{'ok  ' if ok_c else 'FAIL'}] ★ 盲区复现：随机探测在宽松对照上判 {v['clause_6_3_3_4_3']} / {v['verdict']}"
      f"（期望 conformant；若判出违规，说明'随机探测查不出宽松检查'这一论断不成立，需重新审视）")
sys.exit(0 if ok_n and ok_c else 1)
PY
echo; [ "$rc" = 0 ] && echo "PO_CRAFT_ALL_OK" || echo "PO_CRAFT_ALL_FAIL"
echo ALL_DONE
exit $rc