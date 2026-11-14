#!/bin/bash
# msverify_batch.sh —— 批量运行参与式核验（独立推导 master_secret）
#
# 用法（在 harness 里以 checker 身份跑）：
#   ssh -i "$LAB_SSH_KEY" -p "${LAB_SSH_PORT:-2222}" checker@"$LAB_HOST" 'bash /repo/docker/tlcp-lab/harness/msverify_batch.sh'
#
# 对每个目标实现：
#   1. 抓包：基线握手（none case）
#   2. 调用 tlcp_ms_verify.py，传入服务端私钥
#   3. 汇总结果到 /out/msverify/summary.json
#
# 退出码：任一目标验证失败则非 0。
set -u
T=/opt/tongsuo/bin/openssl
PC=/opt/gotlcp/pocraftclient
MV=/repo/tools/msverify/tlcp_ms_verify.py
W=/work/msverify; O=/out/msverify
rm -rf "$W" "$O"; mkdir -p "$W" "$O"
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo

# 生成客户端证书（复用 po_craft 逻辑）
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

# GmSSL 客户端证书
G=/opt/gmssl/bin/gmssl
"$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/gmcsign.key"
"$T" req -new -key "$W/gmcsign.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=gmcsign" -out "$W/gmcsign.csr"
LD_LIBRARY_PATH=/opt/gmssl/lib "$G" reqsign -in "$W/gmcsign.csr" -days 30 -key_usage digitalSignature -key_usage nonRepudiation \
    -cacert /pki-gmssl/cacert.pem -key /pki-gmssl/cakey.pem -pass 1234 -out "$W/gmcsign.crt"
CERT_GM="-sig $W/gmcsign.crt,$W/gmcsign.key"
cc_args() { case "$1" in sca) echo "$CERT_SCA";; pki) echo "$CERT_PKI";; gm) echo "$CERT_GM";; *) echo "";; esac; }

# tag host port suite 客户端证书 服务端加密私钥 剖面
TG=(
  "gotlcp-ecc       gotlcp-ecc          15661 ECC_SM4_CBC_SM3     -   /pki/senc.key     strict"
  "ts840-ecc        ts840-ecc           15621 ECC_SM4_CBC_SM3     -   /pki/senc.key     strict"
  "ts850-ecc        ts850-ecc           15641 ECC_SM4_CBC_SM3     -   /pki/senc.key     strict"
  "openhitls-ecc    openhitls-ecc       15681 ECC_SM4_CBC_SM3     sca /pki/senc.key     strict"
  "gmssl-ecc        gmssl-ecc           15691 ECC_SM4_CBC_SM3     gm  /pki/senc.key     strict"
)

echo "== 参与式核验（master_secret 独立推导）"
{ date -u +%FT%TZ; "$T" version; cat /opt/gotlcp/build_env.txt; python3 --version; dumpcap --version | head -1; } > "$O/env.txt"
declare -A RES

for line in "${TG[@]}"; do
  read -r tag host port suite cc skey prof <<< "$line"
  echo
  echo "=== $tag (port $port, profile $prof) ==="

  # 1. 抓包：基线握手
  ifc=$(ip route get "$(getent hosts "$host" | awk '{print $1}')" | grep -oP 'dev \K\S+')
  dumpcap -i "$ifc" -P -q -w "$W/${tag}.pcap" -f "tcp port $port" > "$W/${tag}_dump.log" 2>&1 &
  DP=$!; sleep 1

  # 握手 5 次，增加成功率（GmSSL 可能需要重试）
  for _ in {1..5}; do
    for _ in $(seq 10); do
      # shellcheck disable=SC2086
      CRYPTOIMPL_HELLO_PROFILE=$prof CRYPTOIMPL_PO_CASE=none timeout 20 "$PC" -host "$host" -port "$port" -suite "$suite" -wait 1s \
          $(cc_args "$cc") > "$W/${tag}_client.log" 2>&1
      grep -q "connection refused" "$W/${tag}_client.log" || break; sleep 0.5
    done
    grep -q "hs=ok" "$W/${tag}_client.log" && break
    sleep 0.5
  done

  sleep 1; kill "$DP" 2>/dev/null; wait "$DP" 2>/dev/null

  # 2. 验证
  if ! grep -q "hs=ok" "$W/${tag}_client.log"; then
    echo "  [FAIL] 握手失败"
    RES[$tag]="HANDSHAKE_FAILED"
    continue
  fi

  python3 "$MV" "$W/${tag}.pcap" --port "$port" --key "$skey" --json "$W/${tag}_msverify.json" > "$W/${tag}_msverify.log" 2>&1
  rc=$?

  if [ $rc -eq 0 ]; then
    verdict=$(python3 -c "import json,sys; j=json.load(open('$W/${tag}_msverify.json')); print(j[0]['verdict'] if isinstance(j,list) else j.get('verdict','PARSE_ERROR'))" 2>/dev/null || echo "PARSE_ERROR")
    RES[$tag]=$verdict
    echo "  [ok  ] $verdict"
  else
    RES[$tag]="ERROR"
    echo "  [FAIL] 验证出错（退出码 $rc）"
    tail -5 "$W/${tag}_msverify.log"
  fi
done

# 3. 汇总
echo
echo "== 汇总"
python3 - <<PY > "$O/summary.json"
import json
res = {$(for t in "${!RES[@]}"; do echo "\"$t\": \"${RES[$t]}\","; done)}
gate_ok = all(v.startswith("VERIFIED") for v in res.values())
print(json.dumps({"results": res, "gate_ok": gate_ok}, indent=1, ensure_ascii=False))
PY

cp "$W"/*.{json,log,pcap} "$O/" 2>/dev/null
python3 -c "import json; s=json.load(open('$O/summary.json')); print('\n'.join(f'{k:16s} {v}' for k,v in s['results'].items())); print(f\"\n门禁: {'PASS' if s['gate_ok'] else 'FAIL'}\")"

python3 -c "import json,sys; sys.exit(0 if json.load(open('$O/summary.json'))['gate_ok'] else 1)"
