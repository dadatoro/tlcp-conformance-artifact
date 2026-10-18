#!/bin/sh
# 旧版 GnuTLS TLS 1.2 服务端入口（计划 A：CVE-2020-13777 对照对）。
#   PORT  监听端口（必填）
#   PKI   证书目录，默认 /tmp/pki-tls（被测容器根文件系统只读，只有 /tmp 可写）；每次启动现签自签名证书。
# gnutls-serv 默认发会话票据（--noticket 才关）。CVE-2020-13777 只影响**首次密钥轮换之前**签发的票据，
# 因此每次启动后最早的若干个连接拿到的票据就是要核验的对象。
set -eu
: "${PORT:?PORT 未设置}"
P="${PKI:-/tmp/pki-tls}"
mkdir -p "$P"
if [ ! -f "$P/server.crt" ]; then
  printf 'cn = localhost\nexpiration_days = 30\ntls_www_server\nencryption_key\nsigning_key\n' > "$P/server.tmpl"
  certtool --generate-privkey --key-type rsa --bits 2048 --outfile "$P/server.key"
  certtool --generate-self-signed --load-privkey "$P/server.key" --template "$P/server.tmpl" --outfile "$P/server.crt"
fi

echo "gnutls-legacy ${GNUTLS_VERSION} port=$PORT"
gnutls-cli --version | head -1
exec gnutls-serv --http --port "$PORT" --x509certfile "$P/server.crt" --x509keyfile "$P/server.key" \
    --priority "NORMAL:-VERS-ALL:+VERS-TLS1.2"
