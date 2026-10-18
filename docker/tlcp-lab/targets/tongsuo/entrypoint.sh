#!/bin/sh
# Tongsuo TLCP 服务端入口。参数与 tools/padding_oracle/positive_control/run_multi_impl.sh 逐项一致。
#   MODE=ecc    ECC 分支（单向认证）
#   MODE=ecdhe  ECDHE 分支（双向认证，-verify 1 -CAfile cca.crt）
#   PORT        监听端口（必填，各配置用不同端口，便于按端口拆 pcap）
#   PKI         证书目录，默认 /pki（pki-init 服务生成，只读挂载）
set -eu
: "${PORT:?PORT 未设置}"
MODE="${MODE:-ecc}"
P="${PKI:-/pki}"

# 等 pki-init 完成；compose 已用 service_completed_successfully 保证顺序，这里再兜底一次
i=0; while [ ! -f "$P/.ready" ]; do i=$((i+1)); [ $i -gt 60 ] && { echo "FATAL: $P/.ready 60s 内未出现"; exit 2; }; sleep 1; done

SV="-enable_ntls -www -accept $PORT -sign_cert $P/ssign.crt -sign_key $P/ssign.key -enc_cert $P/senc.crt -enc_key $P/senc.key"
case "$MODE" in
  ecc)   EXTRA="" ;;
  ecdhe) EXTRA="-verify 1 -CAfile $P/cca.crt" ;;
  *)     echo "FATAL: 未知 MODE=$MODE"; exit 2 ;;
esac

echo "tongsuo ${TS_VERSION} mode=$MODE port=$PORT"
openssl version
# exec：让 openssl 成为 PID 1，docker stop 的信号直接到它
# shellcheck disable=SC2086
exec openssl s_server $SV $EXTRA
