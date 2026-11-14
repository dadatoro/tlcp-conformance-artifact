#!/bin/bash
# C₁ 点校验主动核验（在 harness 里以 checker 身份跑）：
#   ssh -i "$LAB_SSH_KEY" -p "${LAB_SSH_PORT:-2222}" checker@"$LAB_HOST" 'bash /repo/docker/tlcp-lab/harness/c1.sh'
#
# 探针原理与在 Kali 上的过程记录见 tools/c1_probe/README.md。判据是**握手能否成功**：
#   C₁ = 2 阶点 (x₀,0)，它不在 SM2 曲线上、但在 E′ : y² = x³ + ax + b′ 上阶为 2，
#   所以不校验 C₁ 的实现会照常算出共享点、正常握手；校验的直接拒。
#
# 段 0 独立演算  order2_check.py（纯 Python，不依赖 gmsm/Tongsuo/任何实现）
# 段 1 逐字节自证 c1dbg_pristine 应 panic（校验生效）/ c1dbg_nocheck 应 MATCH（构造正确）
# 段 2 基线      none 模式握手，确认每个目标可达、套件协商得起来
# 段 3 探针矩阵  offcurve（上一轮分不出来的那个）/ order2 / order2e
# 段 4 库级差分  Tongsuo pkeyutl 四种输入，把"解析失败"与"曲线方程校验失败"分开
# 结果：/out/c1/summary.json，逐次日志在 /out/c1/*.log
set -u
T=/opt/tongsuo/bin/openssl
C1=/opt/gotlcp/c1client
DBG_OK=/opt/gotlcp/c1dbg_pristine
DBG_NC=/opt/gotlcp/c1dbg_nocheck
W=/work/c1; O=/out/c1; mkdir -p "$W" "$O"
# SSH 会话不继承 Dockerfile ENV，这里显式设全
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo
SUITE=ECC_SM4_CBC_SM3
PMS=$(printf '01%.0s' $(seq 48))          # 48 字节固定 PMS，便于与 Kali 版逐字节对照
declare -A RES
"$T" version | grep -q "Tongsuo 8.4.0" || { echo "FATAL: $T 不是 Tongsuo 8.4.0"; exit 2; }
for b in "$C1" "$DBG_OK" "$DBG_NC"; do [ -x "$b" ] || { echo "FATAL: 缺 $b（gotlcp 镜像需重建）"; exit 2; }; done
# 剖面开关（2026-10-04）与"只给 -sig 只发签名证书"都在 c1client 里；旧镜像没有前者时直接停
grep -q "HELLO_PROFILE" "$C1" || { echo "FATAL: $C1 不支持 CRYPTOIMPL_HELLO_PROFILE（gotlcp 镜像需重建）"; exit 2; }

d_hex() { "$T" pkey -in "$1" -text -noout | sed -n '/priv:/,/pub:/p' | grep -v 'priv:\|pub:' | tr -d ' :\n\r' | tr 'A-F' 'a-f'; }
D_HEX=$(d_hex /pki/senc.key)
[ -n "$D_HEX" ] || { echo "FATAL: 读不出 /pki/senc.key 的私钥"; exit 2; }
echo "PKI 加密私钥 d = …${D_HEX: -8}（末位决定奇偶：$([ $(( 16#${D_HEX: -1} % 2 )) = 1 ] && echo 奇 || echo 偶)）"

# ---------------------------------------------------------------- 0 独立演算
echo; echo "== 0 独立演算（纯 Python，不依赖任何实现）"
python3 /repo/tools/c1_probe/order2_check.py > "$O/order2_check.log" 2>&1
if grep -q "全部断言通过" "$O/order2_check.log"; then RES[order2_math]=ok; else RES[order2_math]=FAIL; fi
python3 /repo/tools/c1_probe/order2_check.py "$D_HEX" "$PMS" auto > "$O/order2_real_d.log" 2>&1
grep -E "^  \[OK |^  \[FAIL" "$O/order2_check.log" | sed 's/^/   /'
printf '   %-28s %s\n' "①～⑥ 定义级重算" "${RES[order2_math]}"
# 由独立演算直接产出密文（与 c1dbg 比对的基准）
grep -o 'DER_ASN1 = [0-9a-f]*' "$O/order2_real_d.log" | awk '{print $3}' | head -1 > "$W/der_py.txt"
grep -o 'PLAIN_C1C3C2 = [0-9a-f]*' "$O/order2_real_d.log" | awk '{print $3}' | head -1 > "$W/plain_py.txt"
python3 -c "
import sys,pathlib
h=pathlib.Path('$W/der_py.txt').read_text().strip()
print('   独立演算 DER 长度 =', len(h)//2)
pathlib.Path('$W/ct_py.der').write_bytes(bytes.fromhex(h))"

# ---------------------------------------------------------------- 1 逐字节自证
echo; echo "== 1 逐字节自证（C₂/C₃ 算式与 gmsm 是否逐字节一致）"
"$DBG_OK" "$D_HEX" default "$PMS" > "$O/c1dbg_pristine.log" 2>&1
grep -q "invalid point" "$O/c1dbg_pristine.log" && RES[c1dbg_check_rejects]=ok || RES[c1dbg_check_rejects]=FAIL
"$DBG_NC" "$D_HEX" default "$PMS" > "$O/c1dbg_nocheck.log" 2>&1
grep -q "MATCH=true" "$O/c1dbg_nocheck.log" && RES[c1dbg_construction_matches]=ok || RES[c1dbg_construction_matches]=FAIL
# gmsm 的标量乘把 2 阶点塌成无穷远点，所以它算出来的密文对应"共享点为空串"那一支。
python3 /repo/tools/c1_probe/order2_check.py "$D_HEX" "$PMS" empty > "$O/order2_real_d_empty.log" 2>&1
PYDER_EMPTY=$(grep -o 'DER_ASN1 = [0-9a-f]*' "$O/order2_real_d_empty.log" | awk '{print $3}' | head -1)
grep -q "DER_ASN1=$PYDER_EMPTY" "$O/c1dbg_nocheck.log" \
  && RES[py_vs_gmsm_empty_identical]=ok || RES[py_vs_gmsm_empty_identical]=FAIL
# 反面：纯 Python 按**正确群运算**（d 奇 ⇒ 共享点 (x₀,0)）算出的密文必须与 gmsm 不同，否则说明塌陷没发生
PYDER_AUTO=$(cat "$W/der_py.txt")
if [ "$PYDER_AUTO" != "$PYDER_EMPTY" ] && ! grep -q "DER_ASN1=$PYDER_AUTO" "$O/c1dbg_nocheck.log"; then
  RES[gmsm_collapses_order2]=ok; else RES[gmsm_collapses_order2]=FAIL; fi
printf '   %-34s %s\n' "c1dbg 校验侧 panic（校验生效）" "${RES[c1dbg_check_rejects]}"
printf '   %-34s %s\n' "c1dbg 无校验侧 MATCH（构造正确）" "${RES[c1dbg_construction_matches]}"
printf '   %-34s %s\n' "纯 Python(空共享点) 与 gmsm 逐字节相同" "${RES[py_vs_gmsm_empty_identical]}"
printf '   %-34s %s\n' "纯 Python(正确群运算) 与 gmsm 不同" "${RES[gmsm_collapses_order2]}"

# ---------------------------------------------------------------- 2 基线握手
# tag host port
# 客户端证书：openHiTLS 会发 CertificateRequest 并按 -CAfile /pki/sca.crt 校验客户端链，
# 而 gen_pki.sh 产的 csign/cenc 是 cca 签的（给 ECDHE 双向认证用），所以这里现签一对 sca 的。
CERTARGS=""
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\nO=CryptoImpl-Bench TEST ONLY\n' > "$W/req.cnf"
for n in csign2 cenc2; do
  [ -f "$W/$n.key" ] || {
    "$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/$n.key"
    "$T" req -new -key "$W/$n.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=$n" -out "$W/$n.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyAgreement\n' > "$W/$n.ext"
    "$T" x509 -req -in "$W/$n.csr" -CA /pki/sca.crt -CAkey /pki/sca.key -CAcreateserial -days 30 -sm3 \
        -extfile "$W/$n.ext" -out "$W/$n.crt" 2>/dev/null
  }
done
CERT_SCA="-sig $W/csign2.crt,$W/csign2.key -enc $W/cenc2.crt,$W/cenc2.key"   # sca 签，openHiTLS 用
CERT_PKI="-sig /pki/csign.crt,/pki/csign.key -enc /pki/cenc.crt,/pki/cenc.key"
# GmSSL 3.1.1 的 tlcp_server 要求由**其子 CA**（/pki-gmssl/cacert.pem）签发的客户端证书，
# 且按"实体证书 + CA 链"校验客户端证书消息——随后若跟着加密证书会被当 CA 证书拒绝，所以只给签名证书。
# Tongsuo 读不了 GmSSL 的 PBES2(hmac-sm3) 私钥，故 Tongsuo 生成密钥与 CSR、GmSSL reqsign 签发（2026-10-04）。
G=/opt/gmssl/bin/gmssl
if [ ! -s "$W/gmcsign.crt" ]; then
  "$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/gmcsign.key"
  "$T" req -new -key "$W/gmcsign.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=gmcsign" -out "$W/gmcsign.csr"
  LD_LIBRARY_PATH=/opt/gmssl/lib "$G" reqsign -in "$W/gmcsign.csr" -days 30 -key_usage digitalSignature -key_usage nonRepudiation \
      -cacert /pki-gmssl/cacert.pem -key /pki-gmssl/cakey.pem -pass 1234 -out "$W/gmcsign.crt"
fi
CERT_GM="-sig $W/gmcsign.crt,$W/gmcsign.key"
# tag host port 客户端证书（none|pki|sca|gm）
TG=(
  "gotlcp-ecc        gotlcp-ecc          15661 none"
  "gotlcp-nlen       gotlcp-nlen-ecc     15701 none"
  "gotlcp-nocheck    gotlcp-nocheck-ecc  15711 none"
  "ts840-ecc         ts840-ecc           15621 none"
  "ts850-ecc         ts850-ecc           15641 none"
  "openhitls-ecc     openhitls-ecc       15681 sca"
  "gmssl-ecc         gmssl-ecc           15691 gm"
)
cc_args() { case "$1" in sca) echo "$CERT_SCA";; pki) echo "$CERT_PKI";; gm) echo "$CERT_GM";; *) echo "";; esac; }
# ClientHello 剖面（tools/hello_profile/）：基线握手先 strict（GB/T 38636，无扩展），不通再 gmt0024（GM/T 0024—2023，带扩展）。
# 选中的剖面对该端点**固定**并记录，段 3 探针沿用——探针阶段失败不换剖面重试，否则会把"探针导致的失败"误当"Hello 被拒"。
declare -A PROF
echo; echo "== 2 基线握手（mode=none；剖面 strict 优先，回退 gmt0024）"
for line in "${TG[@]}"; do
  read -r tag host port cc <<< "$line"
  RES[base_$tag]=FAIL; PROF[$tag]=none
  for prof in strict gmt0024; do
    # GmSSL 的 tlcp_server 每次握手失败都会退出、由 entrypoint 重启，紧接着的连接可能被拒（connection refused）——
    # 那不是 Hello 被拒，重试到连上为止（最多 10 次）。
    for _ in $(seq 10); do
      # shellcheck disable=SC2086
      CRYPTOIMPL_HELLO_PROFILE=$prof CRYPTOIMPL_C1_MODE=none timeout 15 "$C1" -mode client -host "$host" -port "$port" -suite "$SUITE" \
          $(cc_args "$cc") > "$O/base_${tag}_$prof.log" 2>&1
      grep -q "connection refused" "$O/base_${tag}_$prof.log" || break; sleep 0.5
    done
    if grep -q "C1RESULT ok" "$O/base_${tag}_$prof.log"; then RES[base_$tag]=ok; PROF[$tag]=$prof; break; fi
  done
  cp "$O/base_${tag}_${PROF[$tag]/none/gmt0024}.log" "$O/base_$tag.log"
  RES[profile_$tag]=${PROF[$tag]}
  printf '  %-16s %-4s 剖面=%s\n' "$tag" "${RES[base_$tag]}" "${PROF[$tag]}"
done

# ---------------------------------------------------------------- 3 探针矩阵
echo; echo "== 3 探针矩阵（C₁ 构造方式 × 目标）"
for line in "${TG[@]}"; do
  read -r tag host port cc <<< "$line"
  [ "${RES[base_$tag]:-FAIL}" = ok ] || { echo "  $tag 跳过（基线未通）"; continue; }
  for m in offcurve order2 order2e; do
    # 连不上 ≠ 拒绝探针。GmSSL 每次握手失败后进程退出重启，紧随其后的探针会撞上 connection refused——
    # 2026-10-04 首次接通 GmSSL 时 order2/order2e 两格就是这样被记成 fail、门禁"拒绝探针"照样亮绿。
    # 重试到连上；仍连不上记 undelivered，它不等于 fail，下面 need(... fail) 会因此判红。
    for _ in $(seq 10); do
      # shellcheck disable=SC2086
      CRYPTOIMPL_HELLO_PROFILE=${PROF[$tag]} CRYPTOIMPL_C1_MODE=$m timeout 15 "$C1" -mode client -host "$host" -port "$port" -suite "$SUITE" \
          $(cc_args "$cc") > "$O/probe_${tag}_$m.log" 2>&1
      grep -q "connection refused" "$O/probe_${tag}_$m.log" || break; sleep 0.5
    done
    if grep -q "C1RESULT ok" "$O/probe_${tag}_$m.log"; then RES[probe_${tag}_$m]=ok
    elif grep -q "connection refused" "$O/probe_${tag}_$m.log"; then RES[probe_${tag}_$m]=undelivered
    else RES[probe_${tag}_$m]=fail; fi
    printf '  %-16s %-9s %s\n' "$tag" "$m" "${RES[probe_${tag}_$m]}"
  done
done

# 判据判读：不校验 C₁ 的实现在某一模式下必须成功；校验的实现三种都失败
verdict() {  # <前四列是否成功> → 文字
  local a=$1 b=$2 c=$3
  if [ "$c" = ok ]; then echo "order2e 成功 ⟹ **不校验 C₁**"
  elif [ "$a$b$c" = failfailfail ]; then echo "三种全失败 ⟹ 校验 C₁（或密文未被解析，见段 4）"
  else echo "非预期组合 a=$a b=$b c=$c"; fi
}
echo
printf '  %-16s %s\n' "gotlcp-ecc（原版）" "$(verdict "${RES[probe_gotlcp-ecc_offcurve]:-x}" "${RES[probe_gotlcp-ecc_order2]:-x}" "${RES[probe_gotlcp-ecc_order2e]:-x}")"
printf '  %-16s %s\n' "gotlcp-nlen" "$(verdict "${RES[probe_gotlcp-nlen_offcurve]:-x}" "${RES[probe_gotlcp-nlen_order2]:-x}" "${RES[probe_gotlcp-nlen_order2e]:-x}")"
printf '  %-16s %s\n' "gotlcp-nocheck" "$(verdict "${RES[probe_gotlcp-nocheck_offcurve]:-x}" "${RES[probe_gotlcp-nocheck_order2]:-x}" "${RES[probe_gotlcp-nocheck_order2e]:-x}")"
for t in ts840-ecc ts850-ecc openhitls-ecc gmssl-ecc; do
  printf '  %-16s %s\n' "$t" "$(verdict "${RES[probe_${t}_offcurve]:-x}" "${RES[probe_${t}_order2]:-x}" "${RES[probe_${t}_order2e]:-x}")"
done

# ---------------------------------------------------------------- 4 Tongsuo 库级三重差分
# 握手层面所有探针都只回一个 alert，分不出"没解析"还是"校验拒了"。绕过握手直接压 pkeyutl：
# 四种输入的错误必须分得开，2 阶点那条要停在 point is not on curve 上。
echo; echo "== 4 Tongsuo 库级三重差分（pkeyutl，用 /pki/senc.key）"
$T x509 -in /pki/senc.crt -pubkey -noout > "$W/pub.pem"
printf '0123456789abcdef0123456789abcdef0123456789abcdef' > "$W/pms.txt"
$T pkeyutl -encrypt -pubin -inkey "$W/pub.pem" -in "$W/pms.txt" -out "$W/ct_ok.der" 2> "$O/pk_enc.log"
python3 - "$W/ct_ok.der" "$W/ct_badc3.der" <<'PY'
import sys, pathlib
d = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
i = d.find(bytes.fromhex("0420")); assert i > 0, "找不到 C3"
e = bytearray(d); e[i+4] ^= 1
pathlib.Path(sys.argv[2]).write_bytes(bytes(e))
pathlib.Path("/work/c1/ct_malformed.der").write_bytes(b"\x30\x79\x02\x20" + bytes(d[:36]))
PY
lib_case() {  # <tag> <ct> <期望子串或空串=期望成功>
  local tag=$1 ct=$2 want=$3 out rc
  out=$("$T" pkeyutl -decrypt -inkey /pki/senc.key -in "$ct" -out /dev/null 2>&1); rc=$?
  echo "$out" > "$O/lib_$tag.log"
  if [ -z "$want" ]; then
    { [ $rc -eq 0 ] && [ -z "$out" ]; } && RES["lib_$tag"]=ok || RES["lib_$tag"]=FAIL
  else
    echo "$out" | grep -q "$want" && RES["lib_$tag"]=ok || RES["lib_$tag"]=FAIL
  fi
  printf '  %-12s 期望「%s」→ %s\n' "$tag" "${want:-解密成功}" "${RES[lib_$tag]}"
}
lib_case "normal"    "$W/ct_ok.der"        ""                     # 期望成功
lib_case "bad_c3"    "$W/ct_badc3.der"     "reason(102)"          # C₃ 不符，不带 on-curve
lib_case "order2"    "$W/ct_py.der"        "point is not on curve"
lib_case "malformed" "$W/ct_malformed.der" "asn1_check_tlen"
echo '  —— 四种输入的完整报错 ——'
for t in normal bad_c3 order2 malformed; do echo "   [$t] $(head -1 "$O/lib_$t.log" 2>/dev/null | cut -c1-110)"; done

# ---------------------------------------------------------------- 汇总
: > "$W/res.tsv"
for k in "${!RES[@]}"; do printf '%s\t%s\n' "$k" "${RES[$k]}" >> "$W/res.tsv"; done
python3 - "$W/res.tsv" "$O/summary.json" <<'PY'
import json, sys
res = {}
for line in open(sys.argv[1]):
    k, _, v = line.rstrip("\n").partition("\t")
    res[k] = v
json.dump({"results": res,
           "failed": [k for k, v in res.items() if v != "ok" and not k.startswith(("probe_", "profile_"))],
           "hello_profile": {k[len("profile_"):]: v for k, v in res.items() if k.startswith("profile_")},
           "probe_raw": {k: v for k, v in res.items() if k.startswith("probe_")}},
          open(sys.argv[2], "w"), ensure_ascii=False, indent=2, sort_keys=True)
PY
# ---------------------------------------------------------------- 5 判据门禁
# 这个脚本存在的意义就是那条判据，所以它必须**自己把关**，不能只打印结论。
# 断言分两类：
#   REQUIRED —— 不成立就说明这套核验本身失效（构造错/对照没点亮/库级证据没拿到）→ 退出码非 0
#   KNOWN_GAP —— 已知且已定位的外部障碍，不计入退出码，但会显式列出来
echo; echo "== 5 判据门禁"
REQ=0; GAP=0
need() {  # <键> <期望值|!值=非该值> <说明>
  # ⚠ 必须分成两条 local：bash 会在执行 local 之前就把它的**所有参数**展开完，
  # 写成 `local k=$1 ... got="${RES[$k]}"` 时 $k 取的是外层遗留的同名全局变量，
  # got 会恒为同一个值——本门禁第一次跑就是这样把 5 条断言判错的。
  local k=$1 want=$2 desc=$3
  local got="${RES[$k]:-<缺>}"
  if [ "${want#!}" != "$want" ]; then
    [ "$got" != "${want#!}" ] && { printf '  [ok  ] %s\n' "$desc"; return 0; }
  else
    [ "$got" = "$want" ] && { printf '  [ok  ] %s\n' "$desc"; return 0; }
  fi
  printf '  [FAIL] %s（%s = %s，期望 %s）\n' "$desc" "$k" "$got" "$want"; REQ=$((REQ+1))
}
need py_vs_gmsm_empty_identical ok      "构造正确：纯 Python(空共享点) 与 gmsm 逐字节相同"
need gmsm_collapses_order2      ok      "对照成立：gmsm 的群运算确实与正确演算不同（塌陷）"
need lib_order2                 ok      "库级证据：Tongsuo 拒绝停在 point is not on curve"
need lib_malformed              ok      "库级证据：结构坏的密文报的是 ASN.1 错（与上一条分得开）"
need probe_gotlcp-nocheck_order2e ok    "★ 阳性对照点亮：不校验 C₁ 的实现接受了探针"
need probe_gotlcp-nlen_order2e  fail    "匹配对另一侧：校验 C₁ 的实现拒绝了探针"
need probe_gotlcp-nlen_order2   fail    "匹配对另一侧：order2 也被拒"
for t in ts840-ecc ts850-ecc openhitls-ecc; do
  need probe_${t}_order2e fail "真实实现 $t 拒绝探针"
done
# GmSSL：2026-10-04 起以 strict 剖面 + 其子 CA 签发的签名证书接通（此前缺口原因见 LAB核验记录 §7）。
# 基线通了就按真实实现要求；仍不通则记缺口，不计入退出码。
if [ "${RES[base_gmssl-ecc]:-FAIL}" = ok ]; then
  need probe_gmssl-ecc_order2e fail "真实实现 gmssl-ecc 拒绝探针"
else
  GAP=$((GAP+1)); printf '  [gap ] %-34s 基线未通，不计入退出码\n' "base_gmssl-ecc"
fi
echo "  ---- 必须项失败 $REQ 项，已知缺口 $GAP 项"

echo; echo "== 汇总：$(python3 -c "
import json;d=json.load(open('$O/summary.json'))
print('非 probe 项失败', len(d['failed']), d['failed'])")"
echo "结果目录 /out/c1（已写回 Windows 项目目录 docker/tlcp-lab/out/c1）"
[ "$REQ" = 0 ] || { echo "!! 判据门禁未过：$REQ 项必须项失败"; exit 1; }
exit 0
