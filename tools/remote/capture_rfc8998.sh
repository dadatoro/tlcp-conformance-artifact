#!/usr/bin/env bash
# capture_rfc8998.sh —— 采一次 RFC 8998（TLS 1.3 + 国密算法）握手并抓成 pcap。
#
#   bash capture_rfc8998.sh <prefix> <tag> <ciphersuite> <port> <outdir>
#   例：bash capture_rfc8998.sh ~/opt/tongsuo-8.5.0-pre2 gm12 TLS_SM4_GCM_SM3 14601 ~/rfc8998_out
#
# 与 capture_tlcp.sh 的关键差别（都踩过）：
#
# 1) **不能给 `-enable_ntls` / `-ntls`**。那两个开关走的是 TLCP（NTLSv1.1）。
#    RFC 8998 是标准 TLS 1.3 加国密算法，用 `-tls1_3 -ciphersuites <名> -groups SM2`。
# 2) **`-ciphersuites` 而不是 `-cipher`**。TLS 1.3 的套件走独立的配置项，
#    写进 `-cipher` 会被当成 TLS 1.2 套件列表而静默无效。
# 3) **证书必须是 SM2 且用 `-sm3` 签**，否则协商不到 sm2sig_sm3。
#    用被测库自己签，避免 stock OpenSSL 的 SM2 签名互操作问题
#    （实测：OpenSSL 3.0.2 签的 SM2 证书 gmsm 验不过）。
# 4) **TLS 1.3 的 Certificate 消息是加密的**，所以 T0 观测**看不到证书**。
#    这不是缺陷而是协议设计：证书层规则在本剖面必然沉默，由 U 组显式声明。
#    标注时别把"没有证书类结论"当成"证书合规"。
# 5) 抓包同样必须 `dumpcap -i lo -P`（classic pcap；默认 pcapng 与 `any` 的
#    LINUX_SLL 我们的 pcapio 都读不了），并按端口过滤只留这一次握手。
set -u
PREFIX="${1:?prefix}"
TAG="${2:?tag}"
SUITE="${3:?ciphersuite, e.g. TLS_SM4_GCM_SM3}"
PORT="${4:?port}"
OUT="${5:?outdir}"

OSSL="$PREFIX/bin/openssl"
D="$OUT/$TAG"
rm -rf "$D"; mkdir -p "$D/pki"
exec > "$D/capture.log" 2>&1
set -x
test -x "$OSSL" || { echo "FATAL 没有 $OSSL"; exit 2; }
"$OSSL" version

P="$D/pki"
# 每个样本各自签一套独立 CA + 叶证书：否则 X01/X02 会被基准自身的
# 构造方式点燃（同一证书出现在多个端点 / 同一签发者波及面）。
cat > "$P/req.cnf" <<'CNF'
[req]
distinguished_name=dn
prompt=no
[dn]
C=CN
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
CNF
printf 'subjectAltName=DNS:%s\n' "rfc8998-$TAG.test" >> "$P/req.cnf"

"$OSSL" genpkey -algorithm SM2 -out "$P/ca.key"
"$OSSL" req -x509 -new -key "$P/ca.key" -sm3 -days 3650 -config "$P/req.cnf" \
    -extensions v3_ca -subj "/C=CN/O=CryptoImpl-Bench A-P3/CN=$TAG RFC8998 Root CA" \
    -out "$P/ca.crt"
"$OSSL" genpkey -algorithm SM2 -out "$P/srv.key"
"$OSSL" req -x509 -new -key "$P/srv.key" -sm3 -days 825 -config "$P/req.cnf" \
    -extensions leaf -CA "$P/ca.crt" -CAkey "$P/ca.key" \
    -subj "/C=CN/O=CryptoImpl-Bench A-P3/CN=rfc8998-$TAG.test" -out "$P/srv.crt"

dumpcap -i lo -P -q -w "$D/$TAG.pcap" -f "tcp port $PORT" &
DUMP=$!
sleep 2

# `-www` 的理由同 capture_tlcp.sh：后台启动时 stdin 立刻 EOF，
# 不加它服务端会在 SSL_accept 之前退出，现象极像 ClientHello 被拒。
"$OSSL" s_server -accept "$PORT" -naccept 1 -www -tls1_3 \
    -cert "$P/srv.crt" -key "$P/srv.key" \
    -ciphersuites "$SUITE" -groups SM2 \
    -msg -debug -state > "$D/server.txt" 2>&1 < /dev/null &
SRV=$!
sleep 2

echo "GET / HTTP/1.0" | timeout 25 "$OSSL" s_client -connect "127.0.0.1:$PORT" \
    -tls1_3 -ciphersuites "$SUITE" -groups SM2 -CAfile "$P/ca.crt" \
    -msg -debug -state > "$D/client.txt" 2>&1
RC=$?

sleep 2
kill $SRV  2>/dev/null; wait $SRV  2>/dev/null
sleep 1
kill $DUMP 2>/dev/null; wait $DUMP 2>/dev/null

echo "CLIENT_RC=$RC"
echo "=== 协商结果 ==="
grep -m6 -E "^New,|Cipher\s+is|Protocol|Verification" "$D/client.txt" || true
echo "=== 握手报文序列（客户端视角）==="
grep -E "^(>>>|<<<)" "$D/client.txt" | head -30 || true
ls -la "$D"
echo "CAPTURE_DONE $TAG rc=$RC"
