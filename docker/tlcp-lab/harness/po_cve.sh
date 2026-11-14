#!/bin/bash
# po_cve.sh —— 计划 A：国际 TLS 1.2 实现的历史 CVE 阳性对照（2026-10-02）。
#
#   ssh ... 'setsid bash /repo/docker/tlcp-lab/harness/po_cve.sh [N=2000] > /work/po_cve.log 2>&1 < /dev/null &'
#
# 对照对（同一 Dockerfile、同一配置，只差版本）：
#   ossl102g  ossl102g-tls  15721  OpenSSL 1.0.2g（CVE-2016-2107 受影响）
#   ossl102h  ossl102h-tls  15731  OpenSSL 1.0.2h（CVE-2016-2107 修复）
# 期望：1.0.2g 判出不符合 / 可区分；1.0.2h 判为符合 / 不可区分。任一方向不成立都如实报告，不调参重跑。
#
# 管线与 po_multi.sh 相同（batch_probe → dumpcap → analyze_batch），差别只有三处：
#   PO_PROTO=tls12；客户端用 harness 系统 OpenSSL（3.x，能写 keylog）；套件 AES128-SHA。
# 判定口径沿用两级判定。TLS 1.2 下对应的要求是 RFC 5246 §6.2.3.2 / §7.2.2（填充错误须报 bad_record_mac）。
set -u
N="${1:-2000}"
C=/usr/bin/openssl
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo PO_RELAY_PY=/repo/tools/padding_oracle/relay.py PO_PROTO=tls12
"$C" version | grep -q "^OpenSSL 3\." || { echo "FATAL: $C 不是 OpenSSL 3.x"; exit 2; }
PO=/repo/tools/padding_oracle
W=/work/po_cve; O=/out/po_cve
rm -rf "$W"; mkdir -p "$W" "$O"
iface_for() { ip route get "$(getent hosts "$1" | awk '{print $1}')" | grep -oP 'dev \K\S+'; }

CFG=(
  "ossl102g ossl102g-tls 15721 AES128-SHA"
  "ossl102h ossl102h-tls 15731 AES128-SHA"
)

{ date -u +%FT%TZ; "$C" version; python3 --version; echo "N=$N PO_PROTO=$PO_PROTO";
  for line in "${CFG[@]}"; do read -r tag host port _ <<< "$line";
    printf '%s ' "$tag"; printf 'Q\n' | timeout 8 "$C" s_client -tls1_2 -connect "$host:$port" 2>/dev/null \
      | grep -E "^ *(Protocol|Cipher) *:" | tr -s ' ' | tr '\n' ' '; echo; done; } > "$O/env.txt"

run_cfg() {  # <tag> <host> <port> <suite> <relay_port>
  local tag=$1 host=$2 port=$3 suite=$4 rp=$5 ifc
  ifc=$(iface_for "$host")
  echo "== $tag 开始 $(date +%T) iface=$ifc"
  dumpcap -i "$ifc" -P -q -w "$W/$tag.pcap" -f "tcp port $port" > "$W/${tag}_dump.log" 2>&1 &
  local DP=$!
  sleep 2
  PO_SERVER_HOST="$host" python3 "$PO/batch_probe.py" "$N" "$C" /unused "$suite" "$port" "$rp" \
      corrupt_last "$W/$tag" - > "$W/${tag}_batch.log" 2>&1
  sleep 1; kill $DP; wait $DP 2>/dev/null
  python3 "$PO/analyze_batch.py" "$W/$tag.pcap" "$W/${tag}_keylog.txt" "$port" "$W/${tag}_verdict.json" \
      > "$W/${tag}_analyze.log" 2>&1
  echo "== $tag 完成 $(date +%T)：$(tail -1 "$W/${tag}_batch.log")"
}

rp=17500
for line in "${CFG[@]}"; do
  read -r tag host port suite <<< "$line"; rp=$((rp + 10))
  run_cfg "$tag" "$host" "$port" "$suite" "$rp" &
done
wait

cp "$W"/*_verdict.json "$W"/*_analyze.log "$W"/*_batch.log "$O/" 2>/dev/null

# ---------------------------------------------------------------- 汇总 + 样本下限 + 期望核对
python3 - "$O" "$N" <<'PY'
import json, os, sys
O, N = sys.argv[1], int(sys.argv[2])
expect = {"ossl102g": ("violation", "distinguishable"), "ossl102h": ("conformant", "indistinguishable")}
rows, bad = [], 0
for tag, (e1, e2) in expect.items():
    p = os.path.join(O, f"{tag}_verdict.json")
    if not os.path.exists(p):
        print(f"  {tag:9s} 缺 verdict（看 {tag}_analyze.log）"); bad += 1; continue
    v = json.load(open(p)); n = v["n_pad_ok"] + v["n_pad_bad"]
    enough = n >= 0.99 * N
    match = (v["clause_6_3_3_4_3"], v["verdict"]) == (e1, e2)
    bad += (not enough) + (not match)
    print(f"  {tag:9s} n={n:5d}/{N} 第一级={v['clause_6_3_3_4_3']:10s} 第二级={v['verdict']:17s}"
          f" 期望=({e1},{e2}) {'符合期望' if match else '与期望不符'}{'' if enough else ' 样本不足'}")
    print(f"            填充合法 {v['n_pad_ok']} 次 → {v['pad_ok']}")
    print(f"            填充非法 {v['n_pad_bad']} 次 → {v['pad_bad']}")
    rows.append({"config": tag, **v, "n": n, "expected": [e1, e2], "matches_expectation": match})
json.dump(rows, open(os.path.join(O, "summary.json"), "w"), ensure_ascii=False, indent=1)
print("PO_CVE_OK" if bad == 0 else f"PO_CVE_ATTENTION {bad} 项需看")
PY
echo ALL_DONE
