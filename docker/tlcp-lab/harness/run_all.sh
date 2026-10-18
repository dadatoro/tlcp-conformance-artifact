#!/bin/bash
# tlcp-lab 一键核验（在 harness 里以 checker 身份跑）：
#   ssh -i "$LAB_SSH_KEY" -p "${LAB_SSH_PORT:-2222}" checker@"$LAB_HOST" 'bash /repo/docker/tlcp-lab/harness/run_all.sh'
#
# 依次跑两套，各自把结果写回 docker/tlcp-lab/out/：
#   1 smoke.sh  冒烟：8 端握手 + 填充预言机 N=200（第一级条款符合性）
#   2 c1.sh     C₁ 点校验主动核验：独立演算 / 逐字节自证 / 基线 / 探针矩阵 / Tongsuo 库级三重差分
#
# 退出码 = 两者中任一非 0 则为非 0。日志另存 /work/run_all.log。
# ⚠ smoke.sh 的握手判据 2026-09-30 收紧过（原来只 grep "Cipher is"，漏掉"协商出套件但握手
#   最终以 fatal alert 结束"的假绿），详见 tools/c1_probe/LAB核验记录_2026-09-30.md §7.1。
set -u
H=/repo/docker/tlcp-lab/harness
LOG=/work/run_all.log
: > "$LOG"
run() {  # <标题> <脚本>
  echo; echo "################ $1 ################"
  echo "################ $1 ################" >> "$LOG"
  bash "$H/$2" 2>&1 | tee -a "$LOG"
  local rc=${PIPESTATUS[0]}
  echo "---- $2 退出码 $rc" | tee -a "$LOG"
  return $rc
}
rc=0
run "1/2 冒烟（smoke.sh）" smoke.sh   || rc=1
run "2/2 C₁ 核验（c1.sh）" c1.sh     || rc=1
echo
echo "==== 全部完成：退出码 $rc ===="
echo "    冒烟结果 /out/smoke/summary.json ；C₁ 结果 /out/c1/summary.json"
[ "$rc" = 0 ]
