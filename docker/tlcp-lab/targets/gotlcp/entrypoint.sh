#!/bin/sh
# GoTLCP 被测服务端入口。参数与 run_multi_impl.sh / run_positive_control.sh 一致。
#   BUILD=pristine|faulty|nlen|nocheck
#     pristine 原版（被测）；faulty 填充故障注入阳性对照；
#     nlen 原版 + ASN.1 解析补丁；nocheck = nlen + 去掉 C₁ 曲线校验（两者构成 C₁ 匹配对）
#   MODE=ecc|ecdhe          ecdhe 时加 -request-client-cert（请求但不校验客户端证书）
#   PORT                    监听端口（必填）
set -eu
: "${PORT:?PORT 未设置}"
BUILD="${BUILD:-pristine}"; MODE="${MODE:-ecc}"; P="${PKI:-/pki}"
i=0; while [ ! -f "$P/.ready" ]; do i=$((i+1)); [ $i -gt 60 ] && { echo "FATAL: PKI 未就绪"; exit 2; }; sleep 1; done
case "$BUILD" in
  pristine) BIN=/opt/gotlcp/po_server ;;
  faulty)   BIN=/opt/gotlcp/po_server_faulty ;;
  nlen)     BIN=/opt/gotlcp/po_server_nlen ;;
  nocheck)  BIN=/opt/gotlcp/po_server_nocheck ;;
  lax)      BIN=/opt/gotlcp/po_server_lax ;;
  vercheck)   BIN=/opt/gotlcp/po_server_vercheck ;;    # 2026-11-02 PMS 探针匹配对：补上 client_version 比对
  nolencheck) BIN=/opt/gotlcp/po_server_nolencheck ;;  # 2026-11-02 PMS 探针阳性对照：去掉 48 字节长度检查
  *) echo "FATAL: 未知 BUILD=$BUILD"; exit 2 ;;
esac
EXTRA=""; [ "$MODE" = ecdhe ] && EXTRA="-request-client-cert"
echo "gotlcp v1.5.0 build=$BUILD mode=$MODE port=$PORT"; cat /opt/gotlcp/build_env.txt
# shellcheck disable=SC2086
exec "$BIN" -host 0.0.0.0 -port "$PORT" -sig "$P/ssign.crt,$P/ssign.key" -enc "$P/senc.crt,$P/senc.key" $EXTRA
