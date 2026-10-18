#!/bin/bash
# po_multi.sh —— 填充预言机 6 配置 × N 次（论文冻结用，取代 Kali 上的 run_multi_impl.sh + run_positive_control.sh）。
#
#   ssh ... 'setsid bash /repo/docker/tlcp-lab/harness/po_multi.sh [N=2000] > /work/po_multi.log 2>&1 < /dev/null &'
#
# 配置与 v2 冻结的 multi_impl_summary.json 一一对应（标签沿用，便于逐项对账）：
#   ts840_ecc    ts840-ecc          ECC   单向      Tongsuo 8.4.0
#   ts840_ecdhe  ts840-ecdhe        ECDHE 双向      Tongsuo 8.4.0（-verify 1 -CAfile cca.crt）
#   ts850_ecc    ts850-ecc          ECC   单向      Tongsuo 8.5.0-pre2
#   normal       gotlcp-ecc         ECC   单向      GoTLCP v1.5.0 原版
#   go_ecdhe     gotlcp-ecdhe       ECDHE 双向      GoTLCP v1.5.0 原版（-request-client-cert）
#   faulty       gotlcp-faulty-ecc  ECC   单向      GoTLCP 故障注入（阳性对照）
# 客户端一律 harness 里的 Tongsuo 8.4.0 s_client（与 ts840 镜像同一构建），写 keylog 供离线判定。
#
# 与 Kali 版的方法学差异（写进论文）：六个配置**并行**跑（各自独立服务端容器与端口，互不共享状态），
# Kali 版是串行。每次试验是一条独立 TCP 连接，并行不改变单次试验的定义；样本数不足会被下面的下限拦住。
set -u
N="${1:-2000}"
T=/opt/tongsuo/bin/openssl
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo PO_RELAY_PY=/repo/tools/padding_oracle/relay.py
"$T" version | grep -q "Tongsuo 8.4.0" || { echo "FATAL: $T 不是 Tongsuo 8.4.0"; exit 2; }
PO=/repo/tools/padding_oracle
W=/work/po_multi; O=/out/po_multi
rm -rf "$W"; mkdir -p "$W" "$O"
iface_for() { ip route get "$(getent hosts "$1" | awk '{print $1}')" | grep -oP 'dev \K\S+'; }

# tag host port suite 客户端证书目录（- 为不带）
CFG=(
  "ts840_ecc   ts840-ecc         15621 ECC-SM2-SM4-CBC-SM3   -"
  "ts840_ecdhe ts840-ecdhe       15631 ECDHE-SM2-SM4-CBC-SM3 /pki"
  "ts850_ecc   ts850-ecc         15641 ECC-SM2-SM4-CBC-SM3   -"
  "normal      gotlcp-ecc        15661 ECC-SM2-SM4-CBC-SM3   -"
  "go_ecdhe    gotlcp-ecdhe      15651 ECDHE-SM2-SM4-CBC-SM3 /pki"
  "faulty      gotlcp-faulty-ecc 15671 ECC-SM2-SM4-CBC-SM3   -"
)
{ date -u +%FT%TZ; "$T" version; cat /opt/gotlcp/build_env.txt; dumpcap --version | head -1; python3 --version;
  pip list 2>/dev/null | grep -iE "^(cryptography|scipy|numpy) "; echo "N=$N 并行=${#CFG[@]}"; } > "$O/env.txt"

run_cfg() {  # <tag> <host> <port> <suite> <cc> <relay_port>
  local tag=$1 host=$2 port=$3 suite=$4 cc=$5 rp=$6 ifc
  ifc=$(iface_for "$host")
  echo "== $tag 开始 $(date +%T) iface=$ifc"
  dumpcap -i "$ifc" -P -q -w "$W/$tag.pcap" -f "tcp port $port" > "$W/${tag}_dump.log" 2>&1 &
  local DP=$!
  sleep 2
  PO_SERVER_HOST="$host" python3 "$PO/batch_probe.py" "$N" "$T" /pki "$suite" "$port" "$rp" \
      corrupt_last "$W/$tag" "$cc" > "$W/${tag}_batch.log" 2>&1
  sleep 1; kill $DP; wait $DP 2>/dev/null
  python3 "$PO/analyze_batch.py" "$W/$tag.pcap" "$W/${tag}_keylog.txt" "$port" "$W/${tag}_verdict.json" \
      > "$W/${tag}_analyze.log" 2>&1
  echo "== $tag 完成 $(date +%T)：$(tail -1 "$W/${tag}_batch.log")"
}

rp=17000
for line in "${CFG[@]}"; do
  read -r tag host port suite cc <<< "$line"; rp=$((rp + 10))
  run_cfg "$tag" "$host" "$port" "$suite" "$cc" "$rp" &
done
wait

# ---------------------------------------------------------------- 汇总（summarize_multi.py 写死了仓库内输出路径，
# 而 /repo 只读，所以拷一份到工作目录再跑，产物拷回 /out）
mkdir -p "$W/pc/tools/padding_oracle/positive_control/results"
cp "$PO/summarize_multi.py" "$W/pc/tools/padding_oracle/"
V=(); for line in "${CFG[@]}"; do read -r tag _ <<< "$line"; V+=("$W/${tag}_verdict.json"); done
python3 "$W/pc/tools/padding_oracle/summarize_multi.py" "${V[@]}" | tee "$O/summary.txt"
cp "$W/pc/tools/padding_oracle/positive_control/results/multi_impl_summary.json" "$O/"
cp "$W"/*_verdict.json "$W"/*_analyze.log "$W"/*_batch.log "$O/"

# ---------------------------------------------------------------- 样本数下限（每配置 n_ok + n_bad 必须 ≥ 0.99 N）
python3 - "$O/multi_impl_summary.json" "$N" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1])); N = int(sys.argv[2]); bad = 0
for r in rows:
    n = r["n_bad"] + r["n_ok"]; ok = n >= 0.99 * N
    bad += not ok
    print(f"  样本 {r['config']:12s} {n:5d}/{N} {'ok' if ok else 'FAIL_insufficient_samples'}")
print("PO_MULTI_OK" if bad == 0 else f"PO_MULTI_FAIL 样本不足 {bad} 个配置")
PY
echo ALL_DONE
