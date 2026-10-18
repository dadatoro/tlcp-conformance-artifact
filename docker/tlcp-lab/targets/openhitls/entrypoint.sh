#!/bin/sh
# openHiTLS TLCP 服务端入口（ECC 分支，单向认证）。
# apps/src/app_server.c 的主循环在握手失败后 continue，不会退出进程，所以不需要 GmSSL 那种保活循环。
# 证书用 pki-init 生成的 Tongsuo PKI（PEM / PKCS#8）。openHiTLS 能否直接装载 Tongsuo 的 SM2 私钥
# **尚未实测**——冒烟测试第一步验证；不行再像 GmSSL 那样自建。
set -eu
: "${PORT:?PORT 未设置}"
P="${PKI:-/pki}"
i=0; while [ ! -f "$P/.ready" ]; do i=$((i+1)); [ $i -gt 60 ] && { echo "FATAL: PKI 未就绪"; exit 2; }; sleep 1; done
echo "openhitls $(cat /opt/openhitls/COMMIT) port=$PORT"
exec hitls s_server -tlcp -accept "0.0.0.0:$PORT" -CAfile "$P/sca.crt" \
    -tlcp_sign_cert "$P/ssign.crt" -tlcp_sign_key "$P/ssign.key" \
    -tlcp_enc_cert  "$P/senc.crt"  -tlcp_enc_key  "$P/senc.key"
