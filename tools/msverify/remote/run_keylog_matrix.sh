#!/usr/bin/env bash
# run_keylog_matrix.sh —— 在 Kali 上对打三实现 TLCP，每个用例留：pcap + 双方各自的 keylog + PKI。
#
#   bash run_keylog_matrix.sh <workdir>      # workdir 里需已有本目录的 .go/.c 源文件
#
# 纪律（沿用 capture_tlcp.sh）：dumpcap -P 抓 classic pcap、只抓 lo 上目标端口；
# 每个用例各自一套 PKI；服务端 s_server 必须 -www（否则 stdin EOF 提前退出）；
# s_client 必须 -ntls（否则发 TLS1.3 ClientHello）。
set -u
W="${1:?workdir}"
T=~/opt/tongsuo-8.4.0
G=~/opt/gmssl-3.1.1
OSSL=$T/bin/openssl
GM=$G/bin/gmssl
export LD_LIBRARY_PATH=$G/lib:$T/lib64:$T/lib
export OPENSSL_CONF=/dev/null
cd "$W" || exit 2

# ---------------------------------------------------------------- 构建
gcc -o gmssl_keylog_client gmssl_keylog_client.c -I$G/include -L$G/lib -lgmssl || exit 3
gcc -o gmssl_keylog_server ~/gmssl_test_keylog.c -I$G/include -L$G/lib -lgmssl || exit 3
if [ ! -x gotlcp_keylog_peer ]; then
  mkdir -p ~/gotlcp_workspace/example/keylogpeer
  cp gotlcp_keylog_peer.go ~/gotlcp_workspace/example/keylogpeer/main.go
  (cd ~/gotlcp_workspace && ~/go/bin/go build -o "$W/gotlcp_keylog_peer" ./example/keylogpeer) || exit 3
fi

# ---------------------------------------------------------------- PKI
tongsuo_pki() {  # <dir>：Tongsuo 生成、私钥明文 PKCS#8
  local P=$1; mkdir -p $P
  printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > $P/req.cnf
  for n in sca cca; do
    $OSSL genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out $P/$n.key
    $OSSL req -x509 -new -key $P/$n.key -sm3 -days 3650 -subj "/C=CN/CN=$n" -config $P/req.cnf -extensions v3_ca -out $P/$n.crt
  done
  for n in ssign:sca:digitalSignature,nonRepudiation senc:sca:keyEncipherment,dataEncipherment,keyAgreement \
           csign:cca:digitalSignature,nonRepudiation cenc:cca:keyEncipherment,dataEncipherment,keyAgreement; do
    IFS=: read nm ca ku <<< "$n"
    $OSSL genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out $P/$nm.key
    $OSSL req -new -key $P/$nm.key -sm3 -config $P/req.cnf -subj "/C=CN/CN=$nm.test" -out $P/$nm.csr
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,%s\n' "$ku" > $P/$nm.ext
    $OSSL x509 -req -in $P/$nm.csr -CA $P/$ca.crt -CAkey $P/$ca.key -CAcreateserial -days 825 -sm3 -extfile $P/$nm.ext -out $P/$nm.crt
  done
} > /dev/null 2>&1

gmssl_pki() {  # <dir>：GmSSL 生成、私钥为 PBES2 加密（口令 1234）
  local P=$1; mkdir -p $P
  $GM sm2keygen -pass 1234 -out $P/ca.key
  $GM certgen -C CN -CN ca -days 3650 -key $P/ca.key -pass 1234 -ca -key_usage keyCertSign -key_usage cRLSign -out $P/ca.crt
  for n in sign:digitalSignature enc:keyEncipherment; do
    IFS=: read nm ku <<< "$n"
    $GM sm2keygen -pass 1234 -out $P/$nm.key
    $GM reqgen -C CN -CN localhost -key $P/$nm.key -pass 1234 -out $P/$nm.req
    $GM reqsign -in $P/$nm.req -days 365 -key_usage $ku -cacert $P/ca.crt -key $P/ca.key -pass 1234 -out $P/$nm.crt
  done
  cat $P/sign.crt $P/enc.crt $P/ca.crt > $P/tlcp_chain.pem
} > /dev/null 2>&1

# ---------------------------------------------------------------- 单个用例
# run_case <tag> <port> <server 命令> <client 命令>；命令里用 $D 指用例目录
run_case() {
  local tag=$1 port=$2 scmd=$3 ccmd=$4
  D="${OUTROOT:-$W/out}/$tag"; export D
  dumpcap -i lo -P -q -w "$D/$tag.pcap" -f "tcp port $port" > "$D/dumpcap.log" 2>&1 &
  local dp=$!; sleep 1.5
  (cd "$D" && eval "$scmd") > "$D/server.txt" 2>&1 < /dev/null &
  local sp=$!; sleep 1.5
  (cd "$D" && eval "$ccmd") > "$D/client.txt" 2>&1
  local rc=$?
  sleep 1; kill $sp 2>/dev/null; wait $sp 2>/dev/null
  sleep 0.5; kill $dp 2>/dev/null; wait $dp 2>/dev/null
  echo "CASE $tag port=$port client_rc=$rc server_kl=$(wc -l < $D/server_keylog.txt 2>/dev/null || echo -) client_kl=$(wc -l < $D/client_keylog.txt 2>/dev/null || echo -)"
}

TS_SRV='$OSSL s_server -enable_ntls -accept $PORT -naccept 1 -www -sign_cert pki/ssign.crt -sign_key pki/ssign.key -enc_cert pki/senc.crt -enc_key pki/senc.key -keylogfile server_keylog.txt $EXTRA_S'
TS_CLI='echo "GET / HTTP/1.0" | timeout 15 $OSSL s_client -enable_ntls -ntls -connect 127.0.0.1:$PORT -cipher $CIPHER -keylogfile client_keylog.txt $EXTRA_C'

# 被 run_client_secret_cases.sh 以 MATRIX_LIB=1 source 时只取上面的函数与模板，不跑矩阵
[ "${MATRIX_LIB:-0}" = 1 ] && return 0

rm -rf "$W/out"; mkdir -p "$W/out"
PORT=15101
# 1) Tongsuo ↔ Tongsuo：四个套件，双方都导 keylog
for c in ECC-SM2-SM4-CBC-SM3 ECC-SM2-SM4-GCM-SM3 ECDHE-SM2-SM4-CBC-SM3 ECDHE-SM2-SM4-GCM-SM3; do
  tag="ts_ts_$(echo $c | tr 'A-Z-' 'a-z_')"; mkdir -p $W/out/$tag; tongsuo_pki $W/out/$tag/pki
  CIPHER=$c; EXTRA_S=""; EXTRA_C=""
  case $c in ECDHE*) EXTRA_S="-Verify 2 -CAfile pki/cca.crt"
     EXTRA_C="-sign_cert pki/csign.crt -sign_key pki/csign.key -enc_cert pki/cenc.crt -enc_key pki/cenc.key";; esac
  run_case $tag $PORT "$TS_SRV" "$TS_CLI"; PORT=$((PORT+1))
done
# 2) GmSSL 服务端 ← Tongsuo 客户端（GmSSL 补丁服务端路径；私钥为 GmSSL 加密格式）
tag=gm_srv_ts_cli; mkdir -p $W/out/$tag; gmssl_pki $W/out/$tag/pki
(cd $W/out/$tag && cp pki/tlcp_chain.pem . && cp pki/sign.key SM2_sign_key.pem && cp pki/enc.key SM2_enc_key.pem)
# GmSSL 3.1.1 的 TLCP 服务端见到**任何** ClientHello 扩展都回 unexpected_message
# （上游 tlcp.c:672-676）——这符合 GB/T 38636（Hello 无扩展字段，spec_clauses.yaml
# #no-extension）；Tongsuo 默认带 session_ticket(0x23)，故客户端必须 -no_ticket。
CIPHER=ECC-SM2-SM4-CBC-SM3; EXTRA_C="-no_ticket"
gm_server_at() {  # <port>：GmSSL 测试服务端硬编码 4433，逐用例改端口重编
  sed "s/int port = 4433;/int port = $1;/" ~/gmssl_test_keylog.c > $W/gm_srv_port.c
  gcc -o $W/gmssl_keylog_server $W/gm_srv_port.c -I$G/include -L$G/lib -lgmssl
}
gm_server_at $PORT
run_case $tag $PORT "$W/gmssl_keylog_server server_keylog.txt" "$TS_CLI"; PORT=$((PORT+1))
# 2b) GmSSL 客户端 → GmSSL 服务端：补丁两条路径互相对打
tag=gm_srv_gm_cli; mkdir -p $W/out/$tag; gmssl_pki $W/out/$tag/pki
(cd $W/out/$tag && cp pki/tlcp_chain.pem . && cp pki/sign.key SM2_sign_key.pem && cp pki/enc.key SM2_enc_key.pem)
gm_server_at $PORT
run_case $tag $PORT "$W/gmssl_keylog_server server_keylog.txt" "$W/gmssl_keylog_client $PORT client_keylog.txt"; PORT=$((PORT+1))
# 3) GmSSL 客户端 → Tongsuo 服务端（GmSSL 补丁客户端路径，此前从未测过）
tag=ts_srv_gm_cli; mkdir -p $W/out/$tag; tongsuo_pki $W/out/$tag/pki; EXTRA_S=""
run_case $tag $PORT "$TS_SRV" "$W/gmssl_keylog_client $PORT client_keylog.txt"; PORT=$((PORT+1))
# 4) GoTLCP 服务端 ← Tongsuo 客户端；5) GoTLCP 客户端 → Tongsuo 服务端（CBC、GCM 各一）
for c in CBC GCM; do
  tag=go_srv_ts_cli_$c; mkdir -p $W/out/$tag; tongsuo_pki $W/out/$tag/pki
  CIPHER=ECC-SM2-SM4-$c-SM3; EXTRA_C=""
  run_case $tag $PORT "$W/gotlcp_keylog_peer -mode server -port $PORT -sig pki/ssign.crt,pki/ssign.key -enc pki/senc.crt,pki/senc.key -keylog server_keylog.txt" "$TS_CLI"; PORT=$((PORT+1))
  tag=ts_srv_go_cli_$c; mkdir -p $W/out/$tag; tongsuo_pki $W/out/$tag/pki; EXTRA_S=""
  run_case $tag $PORT "$TS_SRV" "timeout 15 $W/gotlcp_keylog_peer -mode client -port $PORT -suite ECC_SM4_${c}_SM3 -keylog client_keylog.txt"; PORT=$((PORT+1))
done
echo MATRIX_DONE
