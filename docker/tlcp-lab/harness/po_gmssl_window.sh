#!/bin/bash
# po_gmssl_window.sh —— 审稿意见 M04 补充实验（2026-10-17）：GmSSL 3.1.1 在更长观测窗口下是否发出告警。
#   ssh ... 'setsid bash /repo/docker/tlcp-lab/harness/po_gmssl_window.sh <wait> [R=20] > /work/po_gmssl_window_<wait>.log 2>&1 < /dev/null &'
#   wait 取 Go Duration 写法，如 10s、30s。
# 只打 gmssl_ecc 一个目标，用例、客户端、证书、Hello 剖面与 po_craft.sh 完全相同，只把 -wait 2s 改成参数。
# 结果写 /out/po_gmssl_window/<wait>/，不碰 /out/po_craft/ 的冻结数据。
set -u
WAIT="${1:?用法: po_gmssl_window.sh <wait> [R]}"; R="${2:-20}"
T=/opt/tongsuo/bin/openssl
PC=/opt/gotlcp/pocraftclient
G=/opt/gmssl/bin/gmssl
W=/work/po_gmssl_window/$WAIT; O=/out/po_gmssl_window/$WAIT
# 可续跑（2026-10-17 宿主机崩溃后加）：/out 里已有的试次保留，只补足到目标次数。
rm -rf "$W"; mkdir -p "$W" "$O"
have() { [ -f "$O/$1.txt" ] && grep -c '^POCRAFT' "$O/$1.txt" || echo 0; }
export OPENSSL_CONF=/dev/null
[ -x "$PC" ] || { echo "FATAL: 缺 $PC"; exit 2; }
getent hosts gmssl-ecc > /dev/null || { echo "FATAL: gmssl-ecc 不可达"; exit 2; }
# 外层 timeout 必须大于观测窗口 + 握手（客户端握手阶段 deadline 10 s）
WAIT_S=$(echo "$WAIT" | sed 's/s$//'); OUTER=$((WAIT_S + 25))

# 客户端证书：与 po_craft.sh 相同（GmSSL 子 CA 签发，只给签名证书）
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\nO=CryptoImpl-Bench TEST ONLY\n' > "$W/req.cnf"
"$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/gmcsign.key"
"$T" req -new -key "$W/gmcsign.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=gmcsign" -out "$W/gmcsign.csr"
LD_LIBRARY_PATH=/opt/gmssl/lib "$G" reqsign -in "$W/gmcsign.csr" -days 30 -key_usage digitalSignature -key_usage nonRepudiation \
    -cacert /pki-gmssl/cacert.pem -key /pki-gmssl/cakey.pem -pass 1234 -out "$W/gmcsign.crt"
CC="-sig $W/gmcsign.crt,$W/gmcsign.key"

{ date -u +%FT%TZ; cat /opt/gotlcp/build_env.txt; echo "WAIT=$WAIT R=$R OUTER=$OUTER profile=strict"; } >> "$O/env.txt"

one() {  # <case>
  local c=$1
  for _ in $(seq 10); do
    # shellcheck disable=SC2086
    CRYPTOIMPL_HELLO_PROFILE=strict CRYPTOIMPL_PO_CASE=$c timeout "$OUTER" "$PC" -host gmssl-ecc -port 15691 \
        -suite ECC_SM4_CBC_SM3 -wait "$WAIT" $CC > "$W/$c.tmp" 2>> "$W/stderr.log"
    grep -q "connection refused" "$W/$c.tmp" || break; sleep 0.5
  done
  cat "$W/$c.tmp" >> "$O/$c.txt"
}

echo "== WAIT=$WAIT R=$R 开始 $(date +%T)"
for c in none maxpad; do for ((i = $(have $c); i < 5; i++)); do one "$c"; done; done   # 正常用例各 5 次作对照
for c in mac padcontent padlen padmac; do
  n0=$(have $c)
  for ((i = n0; i < R; i++)); do one "$c"; done
  echo "   $c 完成（原有 $n0 次，补到 $R）$(date +%T)"
done

# 汇总：每个用例的 (resp, close) 计数
python3 - "$O" <<'PY'
import collections, json, os, re, sys
O = sys.argv[1]; out = {}
for c in ("none", "maxpad", "mac", "padcontent", "padlen", "padmac"):
    p = os.path.join(O, c + ".txt")
    lines = [l for l in open(p) if l.startswith("POCRAFT")] if os.path.exists(p) else []
    cnt = collections.Counter()
    for l in lines:
        m = dict(re.findall(r"(\w+)=(\S+)", l))
        cnt[f"hs={m.get('hs')} resp={m.get('resp')} close={m.get('close')}"] += 1
    out[c] = {"n": len(lines), "signatures": dict(cnt)}
json.dump(out, open(os.path.join(O, "summary.json"), "w"), ensure_ascii=False, indent=1)
for c, v in out.items():
    print(f"  {c:11s} n={v['n']:3d}  {v['signatures']}")
PY
echo ALL_DONE
