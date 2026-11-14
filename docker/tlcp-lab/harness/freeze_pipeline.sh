#!/bin/bash
# freeze_pipeline.sh —— 在 tlcp-lab harness 里跑论文冻结所需的全部离线重任务（取代 tools/kali_pipeline.sh）。
#
#   ssh -i "$LAB_SSH_KEY" -p "${LAB_SSH_PORT:-2222}" checker@"$LAB_HOST" \
#       'setsid bash /repo/docker/tlcp-lab/harness/freeze_pipeline.sh > /work/freeze.log 2>&1 < /dev/null &'
#
# 2026-09-30 用户裁定：论文数字统一在 docker 里产出，Kali 虚机退役（专家担心其环境不纯净）。
# 步骤与 kali_pipeline.sh 一一对应：双引擎 → 变异得分 → 合成输入门禁复跑 → 合并 → 消融 → 全量门禁 → 冻结数字。
#
# 纪律：
#   * /repo 是只读挂载，所以先把判定所需目录拷到容器卷 /work/freeze/cib 再跑（也避免 9p 挂载盘拖慢性能测量）。
#   * 跑完只把"结果文件"拷回 /out/freeze/（写回 Windows 项目目录 docker/tlcp-lab/out/freeze/），
#     **不直接覆盖**项目里的 out/paper_numbers.json——那一步要人对账后显式做。
#   * 基准样本作固定输入数据（2026-09-30 用户裁定不重采），这里只重算一切**计算**。
set -u
SHARDS="${SHARDS:-12}"                 # 容器 32 核 / 8 GB；每片一个完整 Python + 规则库，按内存留余量
W=/work/freeze; C=$W/cib; O=/out/freeze
export CIB_VERIFY_CHILD=1 OPENSSL_CONF=/dev/null
# 冻结口径与 v2 相同：**不注册** G22 验签预言机（v2 在 Kali 上也未注册，T21 真实网络段跳过、G22 不开火，
# 检出 57/58）。harness 的登录 profile 会设 CRYPTOIMPL_ORACLE_*_HOST=local，这里显式清掉；
# 预言机的真实验签由 oracle_check.sh 单独验证并单独报告，不混进冻结数字。
unset CRYPTOIMPL_ORACLE_TONGSUO_HOST CRYPTOIMPL_ORACLE_GMSSL_HOST CRYPTOIMPL_ORACLE_OPENHITLS_HOST
step() { echo "== $(date +%T) $*"; }

# ---------------------------------------------------------------- 2026-11-04 管线保护
# 背景：lab 上同一输入偶发段错误、偶发算出不同结论（修订记录第 15 步）。原则：
#   * 只在"被信号杀死"（rc≥128）时重跑，次数记进 $O/signal_retries.txt；正常失败（rc 1/2…）一律立即中止，
#     绝不"重跑到变绿"。
#   * 每一步都看返回码；中止时把已有日志拷回 $O 并以非 0 退出，ALL_DONE 只在全部通过时打印。
#   * 起止各跑一次 detcheck，比较多数摘要。
SIGLOG="$O/signal_retries.txt"
abort() {   # abort 退出码 说明
  echo "!! $2，中止冻结（rc=$1）"
  cp out/pl_*.log out/mutation4/*.log "$O/" 2>/dev/null
  [ -d out/abl ] && cp -r out/abl "$O/abl" 2>/dev/null
  echo "ABORTED rc=$1 $2" > "$O/ABORTED"
  exit "$1"
}
retry_sig() {   # retry_sig 名称 日志 命令...：仅 rc≥128 时重跑，共最多 3 次；返回最后一次的返回码
  local name=$1 log=$2 n rc; shift 2
  for n in 1 2 3; do
    "$@" > "$log" 2>&1; rc=$?
    [ "$rc" -lt 128 ] && return "$rc"
    echo "$(date -u +%FT%TZ) $name 被信号杀死 rc=$rc 第 $n 次" | tee -a "$SIGLOG"
    cp "$log" "$log.sig$n" 2>/dev/null
  done
  return "$rc"
}
detcheck() {   # detcheck 标签：n=10（默认分配器与 malloc 各 10 次），结果与汇总存 $O/detcheck_<标签>
  python3 tools/envcheck/detcheck.py "${DETCHECK_N:-10}" --out "$O/detcheck_$1" > "$O/detcheck_$1.log" 2>&1
  grep -E "^==|DIGEST|CRASH|TIMEOUT|结论摘要" "$O/detcheck_$1.log" | head -12
}
# 多数摘要：两轮合计、只数完成的那些；完成数 <3 或没有严格多数 → 输出空
det_major() {
  python3 - "$O/detcheck_$1/summary.json" <<'EOF'
import json, sys, collections
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(0)
c = collections.Counter()
for k in ("default", "malloc"):
    for line, v in d.get(k, {}).items():
        if line.startswith("DIGEST"):
            c[line] += v
tot = sum(c.values())
if tot >= 3 and c and c.most_common(1)[0][1] * 2 > tot:
    print(c.most_common(1)[0][0])
EOF
}

step "准备副本"
# 2026-11-04：/out/freeze 非空即拒绝（上次的残留会与本次结果混在一起；#2 就留下过 10-17 的旧 paper_numbers）
if [ -n "$(ls -A "$O" 2>/dev/null)" ]; then echo "!! $O 非空，先在宿主机把 out/freeze 改名归档"; exit 9; fi
rm -rf "$W" && mkdir -p "$C" "$O"
( cd /repo && tar cf - --exclude=__pycache__ --exclude=_archive --exclude='out/mutation*' --exclude='out/kg*' \
    --exclude=out/report.html --exclude=out/freeze cryptoimpl rules ontology data samples tools automotive run_demo.py out docker/tlcp-lab/harness ) \
  | tar xf - -C "$C"
cd "$C" || exit 2
: > "$SIGLOG"
{ date -u +%FT%TZ; hostname; python3 --version; souffle --version | grep -m1 Version; sha256sum /usr/local/bin/souffle
  pip list 2>/dev/null | grep -iE "^(cryptography|gmssl|pyyaml|numpy|scipy) "; nproc; free -m | sed -n 2p
  echo "PYTHONMALLOC=${PYTHONMALLOC:-（未设置）}"; } > "$O/env.txt"
cat "$O/env.txt"

step "起始 detcheck（${DETCHECK_N:-10}×2）"
detcheck start
DET0=$(det_major start)
[ -n "$DET0" ] || abort 5 "起始 detcheck 没有严格多数摘要"
echo "   起始多数摘要：$DET0"

step "双引擎：导出 + Soufflé + 逐元组比对"
retry_sig export out/pl_export.log python3 tools/export_souffle.py --export-only || abort $? "导出失败"
rm -rf out/souffle/souffle_output && mkdir -p out/souffle/souffle_output
( cd out/souffle && retry_sig souffle ../pl_souffle.log souffle -F facts -D souffle_output cryptoimpl.dl ) \
  || abort $? "Soufflé 返回非 0"
# 比对对缺失的 csv 只打"跳过"、全缺才返回 1——所以这里先确认 6 个输出都在
for r in finding undetermined not_applicable global_finding confirmed weakness; do
  [ -f "out/souffle/souffle_output/$r.csv" ] || abort 3 "Soufflé 输出缺 $r.csv"
done
wc -l out/souffle/souffle_output/*.csv | tail -1
retry_sig compare out/pl_compare.log python3 tools/export_souffle.py --compare out/souffle/souffle_output
rc=$?; tail -3 out/pl_compare.log
# 2026-10-06：不一致（返回 2）或比对失败即中止冻结。2026-11-04：只有被信号杀死才重跑（retry_sig），rc=2 不重跑。
[ "$rc" -eq 0 ] || abort 3 "双引擎比对返回 $rc"

shards() {   # shards 名称 命令前缀…：并行跑 $SHARDS 片，逐片看返回码；被信号杀死的片单独重跑一次
  local name=$1 k rc bad=""; shift
  local -a pids
  for k in $(seq 0 $((SHARDS - 1))); do
    "$@" "$k" > "out/mutation4/${name}$k.log" 2>&1 & pids[$k]=$!
  done
  for k in $(seq 0 $((SHARDS - 1))); do
    wait "${pids[$k]}"; rc=$?
    if [ "$rc" -ge 128 ]; then
      echo "$(date -u +%FT%TZ) $name 分片 $k 被信号杀死 rc=$rc，单独重跑" | tee -a "$SIGLOG"
      cp "out/mutation4/${name}$k.log" "out/mutation4/${name}$k.log.sig1"
      "$@" "$k" > "out/mutation4/${name}$k.log" 2>&1; rc=$?
    fi
    [ "$rc" -eq 0 ] || bad="$bad $k(rc=$rc)"
  done
  [ -z "$bad" ] || { tail -n 3 out/mutation4/${name}*.log; abort 6 "$name 分片失败：$bad"; }
}
ms_shard() { python3 tools/mutation_score.py --shard "$1/$SHARDS" --out "out/mutation4/s$1.json"; }
mg_shard() { python3 tools/mutation_gates.py --from out/mutation4/k1_full.json --shard "$1/$SHARDS" --out "out/mutation4/gates_$1.jsonl"; }

step "变异得分（$SHARDS 分片并行；每片基线 3 次表决、被杀者复核）"
rm -rf out/mutation4 && mkdir -p out/mutation4
shards s ms_shard
python3 tools/mutation_score.py --merge out/mutation4/s*.json --out out/mutation4/k1_full.json > out/mutation4/merge1.log 2>&1
rc=$?; head -3 out/mutation4/merge1.log
[ "$rc" -eq 0 ] || abort 6 "变异得分合并返回 $rc（分片缺失或各片基线不一致）"

step "合成输入门禁复跑（$SHARDS 分片；未变异基线须全绿、变红者复核）"
shards g mg_shard
python3 tools/mutation_score.py --merge out/mutation4/s*.json --gates out/mutation4/gates_*.jsonl \
    --out out/mutation_score.json > out/mutation4/merge2.log 2>&1
rc=$?; head -3 out/mutation4/merge2.log
[ "$rc" -eq 0 ] || abort 6 "变异得分（含门禁）合并返回 $rc"
grep -h "基线\|复核" out/mutation4/*.log | sort | uniq -c | sort -rn | head -8

step "消融（每项两遍独立进程表决；A2 分 6 片并行、逐行落盘可续跑）"
# 2026-11-04：A2 onto 在 11-03/11-04 三次重冻里全部无声失败（216 次分析在一个进程里跑完才写盘，进程偶发段错误）；
# A4 join_unchecked 一次落进不打印的异常分支。改为：每项在两遍独立进程里各算一次，ablation.py vote 逐项表决，
# 不一致的只补跑那几项（第 3 遍），仍定不下来就中止。out/ablation.json 只由 vote 写。
rm -f out/ablation.json; rm -rf out/abl && mkdir -p out/abl
abl() {   # abl 文件名 参数：仅被信号杀死时续跑（逐行落盘，重跑只补缺的）；连续 3 次无进展则放弃
  local f="out/abl/$1.json" log="out/abl/$1.log" n rc prev=-1 cur stall=0
  for n in $(seq 1 12); do
    ABLATION_OUT="$f" python3 tools/ablation.py "$2" >> "$log" 2>&1; rc=$?
    [ "$rc" -lt 128 ] && return "$rc"
    cur=$(stat -c %s "$f" 2>/dev/null || echo 0)
    echo "$(date -u +%FT%TZ) abl $1 被信号杀死 rc=$rc 第 $n 次（输出 $cur 字节）" | tee -a "$SIGLOG"
    if [ "$cur" = "$prev" ]; then stall=$((stall + 1)); [ "$stall" -ge 3 ] && return "$rc"; else stall=0; fi
    prev=$cur
  done
  return "$rc"
}
ONTO=$(python3 -c "
import sys;sys.path.insert(0,'tools');import ablation as A;t=A.top_relations(1000)
want=['protocol_profile','profile_family','cert','kx_branch','observed','tlcp_cert_role','negotiated_suite','suite',
'negotiated_version','cert_key_usage','cke_layout','cert_key_oid','ext_present','ext_list_incomplete','cert_time_status',
'cert_wildcard_scope','cert_spki_hash','cert_key_anomaly','client_random','downgrade_sentinel','negotiated_group',
'compression_negotiated','cert_sig_hash','cert_self_issued','cert_validity_days','cert_ca_flag','cert_eku','sig_scheme_offered',
'cert_path_status','cert_path_problem','cert_revocation','trust_anchors_configured','session_ticket_key',
'hs_sig','hs_sig_struct','cke_sm2cipher']
print(','.join(w for w in want if w in t))")
[ -n "$ONTO" ] || abort 4 "取本体关系清单失败"
echo "   A2 关系 $(echo "$ONTO" | tr ',' '\n' | wc -l) 个"
# A1/A3/A4：两遍顺序跑（A4 的 join_unchecked 会吃内存，不与别的并行）
for P in 1 2; do
  abl "p${P}_kg" kg || abort $? "ablation kg（第 $P 遍）失败"
  abl "p${P}_tri" trivalent || abort $? "ablation trivalent（第 $P 遍）失败"
  abl "p${P}_dual" dual || abort $? "ablation dual（第 $P 遍）失败"
done
# A2：关系分 6 组 × 2 遍 = 12 个进程并行
mapfile -t CHUNKS < <(python3 -c "import sys;r='$ONTO'.split(',');[print(','.join(r[i::6])) for i in range(6) if r[i::6]]")
pids=(); names=()
for P in 1 2; do
  for k in "${!CHUNKS[@]}"; do
    abl "p${P}_onto$k" "onto:#${CHUNKS[$k]}" & pids+=($!); names+=("p${P}_onto$k")
  done
done
bad=""
for i in "${!pids[@]}"; do wait "${pids[$i]}" || bad="$bad ${names[$i]}(rc=$?)"; done
[ -z "$bad" ] || abort 4 "ablation onto 分片失败：$bad"
python3 tools/ablation.py vote --rels "$ONTO" out/abl/*.json > out/abl/vote1.log 2>&1; rc=$?; cat out/abl/vote1.log
if [ "$rc" -eq 3 ]; then
  echo "$(date -u +%FT%TZ) 消融两遍有不一致项，补跑第 3 遍：$(grep '^NEED' out/abl/vote1.log | tr '\n' ' ')" | tee -a "$SIGLOG"
  k=0
  while read -r _ arg; do
    abl "p3_$k" "$arg" || abort $? "ablation 第 3 遍（$arg）失败"; k=$((k + 1))
  done < <(grep '^NEED' out/abl/vote1.log)
  python3 tools/ablation.py vote --rels "$ONTO" out/abl/*.json > out/abl/vote2.log 2>&1; rc=$?; cat out/abl/vote2.log
fi
[ "$rc" -eq 0 ] || abort 4 "消融表决未定（rc=$rc）"
cat out/abl/*.log > out/pl_abl.log

step "全量门禁"
# verify.py 自带监督进程：仅子进程被信号杀死时重跑并把次数写进 verify.json / 凭证。
# 本脚本开头 export 了 CIB_VERIFY_CHILD=1（其它步骤要用），这里对 verify 单独去掉，让监督进程生效。
env -u CIB_VERIFY_CHILD python3 tools/verify.py > out/pl_verify.log 2>&1; rc=$?; tail -3 out/pl_verify.log
[ "$rc" -eq 0 ] || abort 7 "全量门禁返回 $rc"

step "拷入 docker 版填充预言机结果（po_multi.sh 产出）"
# 2026-11-04：改到门禁之后、冻结之前，冻结只跑一次（原来冻两次，第二次才引用它）
if [ -s /out/po_multi/multi_impl_summary.json ]; then
  cp /out/po_multi/multi_impl_summary.json tools/padding_oracle/positive_control/results/multi_impl_summary.json
else
  echo "!! 没有 /out/po_multi/multi_impl_summary.json：padding_oracle 仍是仓库里的 v2（Kali）结果，先跑 po_multi.sh"
fi

step "冻结数字（--perf：本地盘测端到端 10 次）+ 独立进程复算核对"
rm -f out/paper_numbers.json
retry_sig freeze out/pl_freeze.log python3 tools/freeze_numbers.py --perf; rc=$?; tail -3 out/pl_freeze.log
[ "$rc" -eq 0 ] || abort 8 "freeze_numbers 返回 $rc（1 = 有过期项）"
[ -s out/paper_numbers.json ] || abort 8 "freeze_numbers 未生成 paper_numbers.json"
python3 -c "import json,time,sys;f=json.load(open('out/paper_numbers.json'))['frozen_at'];print('frozen_at',f);sys.exit(0 if f.startswith(time.strftime('%Y-%m-%d')) else 1)" \
  || abort 8 "paper_numbers.json 的 frozen_at 不是今天"
# 再起一个独立进程不带 --perf 复算一次，除 frozen_at/performance 外必须逐键相同；不同则第三次表决
cp out/paper_numbers.json out/paper_numbers.run1.json
pn_same() { python3 - "$1" "$2" <<'EOF'
import json, sys
a, b = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:3])
for d in (a, b):
    d.pop("frozen_at", None); d.pop("performance", None)
diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
print("复算差异键：", diff or "无")
sys.exit(1 if diff else 0)
EOF
}
recheck_pn() {   # recheck_pn 输出名：不带 --perf 复算，结果存为 out/<输出名>
  retry_sig freeze_$1 out/pl_freeze_$1.log python3 tools/freeze_numbers.py || abort 8 "freeze_numbers 复算（$1）返回非 0"
  cp out/paper_numbers.json "out/$1.json"
}
recheck_pn paper_numbers.run2
if ! pn_same out/paper_numbers.run1.json out/paper_numbers.run2.json; then
  echo "$(date -u +%FT%TZ) paper_numbers 第 1/2 次不同，跑第 3 次" | tee -a "$SIGLOG"
  recheck_pn paper_numbers.run3
  pn_same out/paper_numbers.run1.json out/paper_numbers.run3.json || abort 8 "paper_numbers 第 1 次（带 perf）与复算不一致"
fi
cp out/paper_numbers.run1.json out/paper_numbers.json

step "结束 detcheck"
detcheck end
DET1=$(det_major end)
{ echo "start: ${DET0:-（无多数）}"; echo "end:   ${DET1:-（无多数）}"; } | tee "$O/detcheck_verdict.txt"

step "结果拷回 /out/freeze"
cp out/paper_numbers.json out/paper_numbers.run*.json out/verify.json out/mutation_score.json out/ablation.json \
   out/souffle/compare_summary.json out/selftest_certificate.json out/pl_*.log out/mutation4/*.log "$O/" 2>/dev/null
cp -r out/abl "$O/abl" 2>/dev/null
[ -n "$DET1" ] || abort 5 "结束 detcheck 没有严格多数摘要（结果已拷回，但不可用）"
[ "$DET0" = "$DET1" ] || abort 5 "起止 detcheck 多数摘要不同（结果已拷回，但不可用）"
echo "信号重跑记录（空 = 无）："; cat "$SIGLOG"
ls -l "$O"
step "ALL_DONE"
