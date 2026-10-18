#!/usr/bin/env bash
# run_client_secret_cases.sh —— 现场部署模型的样本：只有**我方客户端**（打补丁的 GoTLCP）导出秘密，
# 被测服务端不导任何东西。客户端 keylog 里有 CLIENT_RANDOM / PMS_CLIENT_RANDOM / TLCP_SM2KX_CLIENT_EPHEMERAL。
# 服务端 keylog 仍然导一份（Tongsuo 用 -keylogfile），**只用于实验室交叉核对**，不进现场主路径。
#
#   bash run_client_secret_cases.sh <workdir>
set -u
W="${1:?workdir}"
MATRIX_LIB=1 source "$W/run_keylog_matrix.sh" "$W"
OUTROOT="$W/out_cs"; export OUTROOT
rm -rf "$OUTROOT"; mkdir -p "$OUTROOT"
PORT=15201
GOCLI="$W/gotlcp_keylog_peer -mode client"
for c in ECDHE:CBC ECDHE:GCM ECC:CBC ECC:GCM; do
  kx=${c%%:*}; md=${c##*:}
  # a) 我方 GoTLCP 客户端 → Tongsuo 服务端（跨实现，也是 A/B 角色一致性的实测）
  tag=go_cli_ts_srv_${kx}_${md}; D0=$W/out_cs/$tag; mkdir -p $D0; tongsuo_pki $D0/pki
  EXTRA_S=""; CC=""
  if [ $kx = ECDHE ]; then EXTRA_S="-Verify 2 -CAfile pki/cca.crt"; CC="-sig pki/csign.crt,pki/csign.key -enc pki/cenc.crt,pki/cenc.key"; fi
  run_case $tag $PORT "$TS_SRV" "timeout 15 $GOCLI -port $PORT -suite ${kx}_SM4_${md}_SM3 -keylog client_keylog.txt $CC"
  PORT=$((PORT+1))
  # b) 我方 GoTLCP 客户端 → GoTLCP 服务端（服务端不导 keylog 之外的东西）
  tag=go_cli_go_srv_${kx}_${md}; D0=$W/out_cs/$tag; mkdir -p $D0; tongsuo_pki $D0/pki
  run_case $tag $PORT "$W/gotlcp_keylog_peer -mode server -port $PORT -sig pki/ssign.crt,pki/ssign.key -enc pki/senc.crt,pki/senc.key -keylog server_keylog.txt" \
     "timeout 15 $GOCLI -port $PORT -suite ${kx}_SM4_${md}_SM3 -keylog client_keylog.txt $CC"
  PORT=$((PORT+1))
done
echo CS_DONE
