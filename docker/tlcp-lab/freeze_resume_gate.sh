#!/bin/bash
# freeze_resume_gate.sh —— 冻结管线中止后，从"全量门禁"或"冻结数字"续跑（2026-11-05，重冻 #6）。
#
# 为什么放在 harness/ 之外：harness/*.sh 在 CODE_GLOBS 里，改它会改代码指纹，与已在 /work/freeze/cib
# 里算好的前几步（双引擎、变异得分、合成门禁、消融）不再对应。本脚本不改 freeze_pipeline.sh 一个字节，
# 而是在运行时从它截取：开头的变量与函数定义 + 从续跑点到末尾，原样执行。
#
#   ABORTED rc=7（全量门禁失败）→ 从 step "全量门禁" 续跑
#   ABORTED rc=8（冻结数字失败）→ 从 step "拷入 docker 版填充预言机结果" 续跑（门禁已过，不重跑）；
#                                  先把 /repo 的 tools/freeze_numbers.py 拷进副本（不在 CODE_GLOBS，不影响指纹）
#
# 每次续跑：上一次的 ABORTED 与相关日志改名保留（*.prevN），续跑事实写入 signal_retries.txt——
# 它不是"仅信号重跑"，是人工裁定的续跑，必须如实可见。
set -u
P=/repo/docker/tlcp-lab/harness/freeze_pipeline.sh
C=/work/freeze/cib; O=/out/freeze
[ -d "$C/out/mutation4" ] && [ -s "$C/out/mutation_score.json" ] && [ -s "$C/out/ablation.json" ] \
  || { echo "!! $C 里缺前几步的产物，不能续跑，只能整轮重冻"; exit 2; }
[ -f "$O/ABORTED" ] || { echo "!! $O/ABORTED 不存在，没有可续跑的中止"; exit 2; }
k=1; while [ -e "$O/ABORTED.prev$k" ]; do k=$((k + 1)); done
if grep -q "^ABORTED rc=7 " "$O/ABORTED"; then
  AT='^step "全量门禁"'; WHY="全量门禁返回非 0"
  cp "$O/pl_verify.log" "$O/pl_verify.log.prev$k" 2>/dev/null
elif grep -q "^ABORTED rc=8 " "$O/ABORTED"; then
  AT='^step "拷入 docker 版填充预言机结果'; WHY="冻结数字失败（门禁已通过，不重跑门禁）"
  grep -q "通过 [0-9]* 项，失败 0 项" "$C/out/pl_verify.log" || { echo "!! 副本里的门禁日志不是 0 失败，不能跳过门禁"; exit 2; }
  cp "$O/pl_freeze.log" "$O/pl_freeze.log.prev$k" 2>/dev/null
  cp /repo/tools/freeze_numbers.py "$C/tools/freeze_numbers.py"
else
  echo "!! $O/ABORTED 内容不认识：$(cat "$O/ABORTED")"; exit 2
fi
echo "$(date -u +%FT%TZ) 人工裁定续跑（第 $k 次）：上次中止 = $(cat "$O/ABORTED")；原因 = $WHY；续跑点 = $AT" >> "$O/signal_retries.txt"
mv "$O/ABORTED" "$O/ABORTED.prev$k"
T=/tmp/freeze_tail.sh
a=$(grep -n '^step "准备副本"' "$P" | cut -d: -f1)
b=$(grep -n "$AT" "$P" | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] || { echo "!! 在 freeze_pipeline.sh 里找不到截取点"; exit 2; }
{ sed -n "1,$((a - 1))p" "$P"
  echo 'SIGLOG="$O/signal_retries.txt"'
  echo 'cd "$C" || exit 2'
  echo 'step "续跑：读回起始 detcheck"'
  echo 'DET0=$(det_major start); [ -n "$DET0" ] || abort 5 "起始 detcheck 没有严格多数摘要"; echo "   起始多数摘要：$DET0"'
  sed -n "$b,\$p" "$P"; } > "$T"
echo "== 续跑脚本 $(wc -l < "$T") 行（freeze_pipeline.sh 1–$((a - 1)) + $b–末尾）"
exec bash "$T"
