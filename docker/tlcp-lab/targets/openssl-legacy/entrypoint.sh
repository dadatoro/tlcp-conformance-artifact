#!/bin/sh
# 旧版 OpenSSL TLS 1.2 服务端入口（计划 A 对照对）。
#   PORT    监听端口（必填）
#   CIPHER  套件，默认 AES128-SHA
#   PKI     RSA 证书目录，默认 /tmp/pki-tls（被测容器根文件系统只读，只有 /tmp 可写）。
#           每次启动现签自签名 CA + 服务端证书。检查方不校验这张证书：填充对照只关心记录层，
#           s_client 在证书校验失败时默认仍继续握手。
# 这套 RSA PKI 只在实验环境内使用，与 TLCP 的 SM2 PKI（/pki）互不相干。
set -eu
: "${PORT:?PORT 未设置}"
CIPHER="${CIPHER:-AES128-SHA}"
P="${PKI:-/tmp/pki-tls}"

mkdir -p "$P"
if [ ! -f "$P/server.crt" ]; then
  # 1.0.2 的 req 必须有 distinguished_name 段；OPENSSL_CONF=/dev/null 下会报
  # "problems making Certificate Request" 退出。给一份最小配置。
  # 不再丢弃 stderr：失败要能在 docker logs 里看到（此前容器静默退出就是因为 2>/dev/null）。
  printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$P/req.cnf"
  openssl req -config "$P/req.cnf" -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab-tls-ca" \
      -keyout "$P/ca.key" -out "$P/ca.crt"
  openssl req -config "$P/req.cnf" -newkey rsa:2048 -nodes -subj "/CN=localhost" \
      -keyout "$P/server.key" -out "$P/server.csr"
  openssl x509 -req -in "$P/server.csr" -CA "$P/ca.crt" -CAkey "$P/ca.key" \
      -CAcreateserial -CAserial "$P/ca.srl" -days 30 -out "$P/server.crt"
fi

echo "openssl-legacy ${OSSL_VERSION} port=$PORT cipher=$CIPHER"
openssl version
# -www：s_server 后台运行时 stdin 会立即 EOF，不加会在 SSL_accept 前退出
exec openssl s_server -www -accept "$PORT" -tls1_2 -cipher "$CIPHER" \
    -cert "$P/server.crt" -key "$P/server.key"
