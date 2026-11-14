#!/bin/bash
# pms_probe.sh —— 畸形预主密钥探针（GB/T 38636—2020 §6.4.5.8，ECC 套件；2026-11-02 外部建议 3 / 代码②）
#
#   ssh ... 'setsid bash /repo/docker/tlcp-lab/harness/pms_probe.sh [N=20] > /work/pms_probe.log 2>&1 < /dev/null &'
#
# 每个目标 × 每个用例跑 N 次握手（pmsclient，CRYPTOIMPL_PMS_CASE 选用例），抓包 + 我方 keylog；
# 离线由 tools/pms_probe/judge_pms.py 判定，汇总写 /out/pms_probe/gate.json。
# 不动任何已冻结数字：产物只写 /out/pms_probe/。
set -u
N="${1:-20}"
T=/opt/tongsuo/bin/openssl
PC=/opt/gotlcp/pmsclient
J=/repo/tools/pms_probe/judge_pms.py
W=/work/pms_probe; O=/out/pms_probe
rm -rf "$W" "$O"; mkdir -p "$W" "$O"
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo PYTHONMALLOC=malloc   # 环境级堆损坏（见 u15-g22 记录）的已知规避
[ -x "$PC" ] || { echo "FATAL: 没有 $PC（gotlcp 镜像需按 2026-11-02 的 Dockerfile 重建）"; exit 2; }
SUITE=ECC_SM4_CBC_SM3
CASES=(none ver_tls12 ver_zero len47 len49)

# 客户端证书：同 msverify_batch.sh（openHiTLS 要 sca 签发的客户端证书，GmSSL 要 gmssl CA 签发的签名证书）
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\nO=CryptoImpl-Bench TEST ONLY\n' > "$W/req.cnf"
for n in csign2 cenc2; do
  "$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/$n.key"
  "$T" req -new -key "$W/$n.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=$n" -out "$W/$n.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyAgreement\n' > "$W/$n.ext"
  "$T" x509 -req -in "$W/$n.csr" -CA /pki/sca.crt -CAkey /pki/sca.key -CAcreateserial -days 30 -sm3 \
      -extfile "$W/$n.ext" -out "$W/$n.crt" 2>/dev/null
done
CERT_SCA="-sig $W/csign2.crt,$W/csign2.key -enc $W/cenc2.crt,$W/cenc2.key"
G=/opt/gmssl/bin/gmssl
"$T" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$W/gmcsign.key"
"$T" req -new -key "$W/gmcsign.key" -sm3 -config "$W/req.cnf" -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=gmcsign" -out "$W/gmcsign.csr"
LD_LIBRARY_PATH=/opt/gmssl/lib "$G" reqsign -in "$W/gmcsign.csr" -days 30 -key_usage digitalSignature -key_usage nonRepudiation \
    -cacert /pki-gmssl/cacert.pem -key /pki-gmssl/cakey.pem -pass 1234 -out "$W/gmcsign.crt"
CERT_GM="-sig $W/gmcsign.crt,$W/gmcsign.key"
cc_args() { case "$1" in sca) echo "$CERT_SCA";; gm) echo "$CERT_GM";; *) echo "";; esac; }

# tag host port 客户端证书 服务端加密私钥（第二条来源）
TG=(
  "gotlcp-ecc            gotlcp-ecc            15661 -   /pki/senc.key"
  "gotlcp-vercheck-ecc   gotlcp-vercheck-ecc   15761 -   /pki/senc.key"
  "gotlcp-nolencheck-ecc gotlcp-nolencheck-ecc 15771 -   /pki/senc.key"
  "ts840-ecc             ts840-ecc             15621 -   /pki/senc.key"
  "ts850-ecc             ts850-ecc             15641 -   /pki/senc.key"
  "openhitls-ecc         openhitls-ecc         15681 sca /pki/senc.key"
  "gmssl-ecc             gmssl-ecc             15691 gm  -"            # 自建 PKI、私钥带口令：不做第二条来源
)
{ date -u +%FT%TZ; "$T" version; cat /opt/gotlcp/build_env.txt; python3 --version; dumpcap --version | head -1; echo "N=$N"; } > "$O/env.txt"

for line in "${TG[@]}"; do
  read -r tag host port cc skey <<< "$line"
  getent hosts "$host" > /dev/null || { echo "!! $tag 不可达，跳过（compose 需 up）"; continue; }
  ifc=$(ip route get "$(getent hosts "$host" | awk '{print $1}')" | grep -oP 'dev \K\S+')
  for c in "${CASES[@]}"; do
    p="$W/${tag}_$c"; : > "${p}_keylog.txt"; : > "${p}_pmslog.txt"
    dumpcap -i "$ifc" -P -q -w "$p.pcap" -f "tcp port $port" > "${p}_dump.log" 2>&1 &
    DP=$!; sleep 1
    for i in $(seq "$N"); do
      for _ in $(seq 10); do
        # shellcheck disable=SC2086
        CRYPTOIMPL_HELLO_PROFILE=strict CRYPTOIMPL_PMS_CASE=$c CRYPTOIMPL_PMS_LOG="${p}_pmslog.txt" timeout 15 "$PC" -mode client -host "$host" -port "$port" \
            -suite "$SUITE" -keylog "${p}_kl_$i.txt" $(cc_args "$cc") > "${p}_client_$i.log" 2>&1
        grep -q "connection refused" "${p}_client_$i.log" || break; sleep 0.5
      done
      cat "${p}_kl_$i.txt" >> "${p}_keylog.txt" 2>/dev/null; rm -f "${p}_kl_$i.txt"
    done
    sleep 1; kill "$DP" 2>/dev/null; wait "$DP" 2>/dev/null
    cat "${p}_pmslog.txt" >> "${p}_keylog.txt"   # 被拒的握手只有这里有 PMS（keylog 补丁只在成功后写）
    KA=(); [ "$skey" != "-" ] && KA=(--key "$skey")
    python3 "$J" one "$p.pcap" --port "$port" --secrets "${p}_keylog.txt" --case "$c" "${KA[@]}" \
        --target "$tag" --json "$O/${tag}_$c.json" | tee -a "$O/judge.log"
    echo "   $tag/$c 客户端自报 ok=$(grep -l 'RESULT ok' "${p}"_client_*.log 2>/dev/null | wc -l)/$N" | tee -a "$O/judge.log"
  done
done

python3 "$J" gate "$O"/*_*.json --json "$O/gate.json" > "$O/gate.log"
cat "$O/gate.log"
cp "$W"/*.pcap "$W"/*_keylog.txt "$O/" 2>/dev/null
