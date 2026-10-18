#!/usr/bin/env bash
# run_matrix.sh —— 在远端把 A-P2 的真实 TLCP 握手矩阵跑一遍。
#
#   两个 Tongsuo 版本 × {ECC, ECDHE} × {CBC, GCM} = 8 次握手
#
# 为什么两个版本都跑：Issue #838 的偏差在源码层已确认 8.4.0 与 8.5.0-pre2
# **完全相同**（连 master 至今未修），线上字节应当逐字一致。跑两版是为了
# 用观测去**印证**这个源码级判断，而不是只凭读代码下结论——
# 两版字节若不一致，说明我们对构造路径的理解有漏。
set -u
OUT="${1:-$HOME/tlcp_out}"
PORT=14500
for V in 8.5.0-pre2 8.4.0; do
  PFX="$HOME/opt/tongsuo-$V"
  SHORT=$(echo "$V" | tr -d '.-' | sed 's/pre2/p2/')
  for SPEC in "ecc_cbc:ECC-SM2-SM4-CBC-SM3:0" \
              "ecc_gcm:ECC-SM2-SM4-GCM-SM3:0" \
              "ecdhe_cbc:ECDHE-SM2-SM4-CBC-SM3:1" \
              "ecdhe_gcm:ECDHE-SM2-SM4-GCM-SM3:1"; do
    NAME="${SPEC%%:*}"; REST="${SPEC#*:}"; CIPHER="${REST%%:*}"; CC="${REST##*:}"
    TAG="t${SHORT}_${NAME}"
    PORT=$((PORT+1))
    bash "$HOME/tlcp/capture_tlcp.sh" "$PFX" "$TAG" "$CIPHER" "$PORT" "$OUT" "$CC" >/dev/null 2>&1
    RC=$(grep -o 'CAPTURE_DONE .* rc=[0-9]*' "$OUT/$TAG/capture.log" 2>/dev/null | tail -1)
    NEG=$(grep -m1 -E '^New, ' "$OUT/$TAG/client.txt" 2>/dev/null)
    SZ=$(stat -c%s "$OUT/$TAG/$TAG.pcap" 2>/dev/null)
    printf '%-24s %-42s pcap=%sB  %s\n' "$TAG" "${NEG:-握手未完成}" "${SZ:-0}" "$RC"
  done
done
echo MATRIX_DONE
