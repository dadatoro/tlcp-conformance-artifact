#!/usr/bin/env bash
# capture_tlcp.sh —— 用指定的 Tongsuo 构建对打一次 TLCP 握手并抓成 pcap。
#
#   bash capture_tlcp.sh <prefix> <sample_tag> <cipher> <port> <outdir> [need_client_cert]
#   例：bash capture_tlcp.sh ~/opt/tongsuo-8.5.0-pre2 gm01 ECC-SM2-SM4-CBC-SM3   14431 ~/tlcp_out 0
#       bash capture_tlcp.sh ~/opt/tongsuo-8.5.0-pre2 gm03 ECDHE-SM2-SM4-CBC-SM3 14433 ~/tlcp_out 1
#
# 三条纪律，都是既有基准踩过坑换来的：
#
# 1) **每个样本各自签一套 CA + 双证书**。否则 X01（同一证书出现在多个端点）
#    与 X02（签发者波及面）会被基准自身的构造方式点燃——那是基准的构造伪影，
#    不是被测实现的缺陷。
# 2) **抓包用 dumpcap -P 存 classic pcap、只抓 lo 上的目标端口**。
#    pcapio 只认 classic pcap 的 ETHERNET/RAW 链路层；抓 `any` 会得到
#    LINUX_SLL(113)，读不了。端口过滤保证样本里只有这一次握手。
# 3) **同时留一份 `-msg -debug` 的文本记录**。它是 pcap 的独立交叉核对源：
#    我们自己的解析器与 Tongsuo 自己的报文打印若对不上，说明有一方错了，
#    而不是默认自己对。
#
# ECDHE 分支要客户端证书：GB/T 38636-2020 §6.4.5.8 "使用 ECDHE 算法时，
# 要求客户端发送证书"，SM2 密钥交换需要双方的静态加密密钥对。
set -u
PREFIX="${1:?prefix}"
TAG="${2:?sample tag}"
CIPHER="${3:?cipher}"
PORT="${4:?port}"
OUT="${5:?outdir}"
NEED_CCERT="${6:-0}"

OSSL="$PREFIX/bin/openssl"
D="$OUT/$TAG"
rm -rf "$D"; mkdir -p "$D/pki"
exec > "$D/capture.log" 2>&1
set -x

test -x "$OSSL" || { echo "FATAL 没有 $OSSL"; exit 2; }
"$OSSL" version

P="$D/pki"
# 用**被测库自己**签发证书：这是真实部署的做法，也避免跨版本 SM2 密钥格式差异
# 把“握手失败”伪装成协议问题。SPKI 的实际编码形式事后用 stock OpenSSL
# 的 asn1parse 独立核对，不靠 x509 -text——后者经 EVP 重新编码后打印，
# 对两种 SPKI 形式没有区分度。
gen_sm2_key() { "$OSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$1"; }

# `make install_sw` 不装 openssl.cnf，而 `req` 必须有配置文件才肯跑。
# 这里给一份最小配置，顺便保证证书内容不受宿主机 /etc/ssl 配置影响——
# 样本的可复现性不能依赖机器上碰巧有什么。
REQ_CNF="$P/req.cnf"
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$REQ_CNF"

mkca() {  # mkca <前缀>
  gen_sm2_key "$P/$1.key" || return 1
  "$OSSL" req -x509 -new -key "$P/$1.key" -sm3 -days 3650 \
      -subj "/C=CN/O=CryptoImpl-Bench A-P2/CN=$TAG $1 TLCP Root CA" \
      -config "$REQ_CNF" -extensions v3_ca -out "$P/$1.crt"
}

# GM/T 0015 表 C.3 / C.4 的精确置位集合（A-X 核对原文后改正过：
# 签名证书要 digitalSignature **与** nonRepudiation；加密证书要
# keyEncipherment / dataEncipherment / keyAgreement **三位全置**）
mkleaf() {  # mkleaf <名字> <CA 前缀> <keyUsage 串> <CN>
  local n="$1" ca="$2" ku="$3" cn="$4"
  gen_sm2_key "$P/$n.key" || return 1
  "$OSSL" req -new -key "$P/$n.key" -sm3 -config "$REQ_CNF" \
      -subj "/C=CN/O=CryptoImpl-Bench A-P2/CN=$cn" -out "$P/$n.csr" || return 1
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,%s\nsubjectAltName=DNS:%s\n' "$ku" "$cn" > "$P/$n.ext"
  "$OSSL" x509 -req -in "$P/$n.csr" -CA "$P/$ca.crt" -CAkey "$P/$ca.key" \
      -CAcreateserial -days 825 -sm3 -extfile "$P/$n.ext" -out "$P/$n.crt"
}

KU_SIGN="digitalSignature,nonRepudiation"
KU_ENC="keyEncipherment,dataEncipherment,keyAgreement"

mkca sca || exit 3
mkleaf ssign sca "$KU_SIGN" "tlcp-srv.$TAG.test" || exit 3
mkleaf senc  sca "$KU_ENC"  "tlcp-srv.$TAG.test" || exit 3

CLIENT_ARGS=()
SERVER_ARGS=()
if [ "$NEED_CCERT" = "1" ]; then
  mkca cca || exit 3
  mkleaf csign cca "$KU_SIGN" "tlcp-cli.$TAG.test" || exit 3
  mkleaf cenc  cca "$KU_ENC"  "tlcp-cli.$TAG.test" || exit 3
  CLIENT_ARGS=(-sign_cert "$P/csign.crt" -sign_key "$P/csign.key"
               -enc_cert  "$P/cenc.crt"  -enc_key  "$P/cenc.key")
  SERVER_ARGS=(-Verify 2 -CAfile "$P/cca.crt")
fi

# ---------------------------------------------------------------- 抓包
dumpcap -i lo -P -q -w "$D/$TAG.pcap" -f "tcp port $PORT" &
DUMP=$!
sleep 2

# ---------------------------------------------------------------- 服务端
# `-www` 不是为了那张状态页，而是**必须**：不加它时 s_server 会从 stdin 读数据，
# 而后台启动时 stdin 立刻 EOF，服务端在 SSL_accept 之前就退出——现象是
# 客户端读到 0 字节、自己写一条 fatal decode_error，很容易被误判成
# “ClientHello 被服务端拒绝”。这是本轮排障花时间最多的一处，记在脚本里。
"$OSSL" s_server -enable_ntls -accept "$PORT" -naccept 1 -www \
    -sign_cert "$P/ssign.crt" -sign_key "$P/ssign.key" \
    -enc_cert  "$P/senc.crt"  -enc_key  "$P/senc.key" \
    "${SERVER_ARGS[@]+"${SERVER_ARGS[@]}"}" -msg -debug -state \
    > "$D/server.txt" 2>&1 < /dev/null &
SRV=$!
sleep 2

# ---------------------------------------------------------------- 客户端
# `-ntls`（"Just use NTLS"）必须加。只给 `-enable_ntls` 时客户端仍会发
# **TLS 1.3 的 ClientHello**，服务端回 fatal decode_error——表面看像"握手失败"，
# 实则根本没走 TLCP。这正是把 LD_LIBRARY_PATH/方法选择这类环境问题
# 误读成协议问题的典型，故记在脚本里。
echo "GET / HTTP/1.0" | timeout 25 "$OSSL" s_client -enable_ntls -ntls -connect "127.0.0.1:$PORT" \
    -cipher "$CIPHER" -CAfile "$P/sca.crt" \
    "${CLIENT_ARGS[@]+"${CLIENT_ARGS[@]}"}" -msg -debug -state \
    > "$D/client.txt" 2>&1
RC=$?

sleep 2
kill $SRV  2>/dev/null; wait $SRV  2>/dev/null
sleep 1
kill $DUMP 2>/dev/null; wait $DUMP 2>/dev/null

echo "CLIENT_RC=$RC"
echo "=== 协商结果 ==="
grep -m6 -E "^New,|Cipher    is|Protocol  :|verify return" "$D/client.txt" || true
echo "=== 握手报文序列（客户端视角） ==="
grep -E "^(>>>|<<<)" "$D/client.txt" | head -40 || true
ls -la "$D"
echo "CAPTURE_DONE $TAG rc=$RC"
