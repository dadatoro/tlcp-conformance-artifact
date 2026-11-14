#!/bin/bash
# 补测（2026-11-05）一键脚本：在 harness 里以 checker 身份跑，前提是用 compose.retest.yaml 叠加启动
# （ts850-ecc = Tongsuo 8.5.0，gmssl-ecc = GmSSL 3.2.0，/out = docker/tlcp-lab/out_retest_20261105）。
#
#   docker compose -f compose.yaml -f compose.retest.yaml exec -u checker -d harness \
#       bash -c "bash /repo/docker/tlcp-lab/retest_20261105/run_retest.sh > /work/retest.log 2>&1"
#
# 原样调用 harness/ 下已冻结的脚本（一行不改，所以代码指纹不变），只是 /out 指向补测目录：
#   1 smoke.sh          握手冒烟（含两个新版本能否握手、PKI 能否装载）
#   2 msverify_batch.sh 判据 I 闭环
#   3 pms_probe.sh 20   畸形预主密钥
#   4 po_craft.sh 100 100  判据 II 确定性填充用例（段 2 的随机对照只打 lax，N=100 与论文所用一致）
#   5 c1.sh             判据 III C₁ 探针（段 4 的库级差分仍用 harness 自带的 8.4.0；8.5.0 的库级差分在宿主机另跑）
#   6 po_gmssl_window.sh 10s 21 / 30s 20  —— 仅当第 4 步里 gmssl_ecc 仍判 Level 1 违规时才跑（与论文同口径补长窗口）
# 每步记返回码，任何一步失败都不中止后续（补测要看全貌）；最后写 /out/retest_summary.txt。
set -u
H=/repo/docker/tlcp-lab/harness
O=/out
[ -w "$O" ] || { echo "FATAL: /out 不可写"; exit 2; }
# 防呆：确认 /out 不是冻结目录（冻结目录里有 freeze/ 与 c1/summary.json 等历史产物）
if [ -d "$O/freeze" ] || [ -f "$O/build_env.json" ]; then
  echo "FATAL: /out 看起来是冻结的 out/（有 freeze/ 或 build_env.json）——没有叠加 compose.retest.yaml？"; exit 2
fi
S=$O/retest_summary.txt
{ echo "retest start $(date -u +%FT%TZ)"; uname -a; python3 --version; } > "$S"
for h in ts850-ecc gmssl-ecc gotlcp-ecc gotlcp-ecdhe; do
  getent hosts "$h" > /dev/null && echo "reach $h ok" >> "$S" || echo "reach $h FAIL" >> "$S"
done

step() {  # <编号> <脚本及参数...>
  local n=$1; shift
  echo; echo "################ $n: $* ################"
  local t0; t0=$(date +%s)
  bash "$H/$1" "${@:2}" > "/work/retest_$n.log" 2>&1
  local rc=$?
  echo "step $n $* rc=$rc $(( $(date +%s) - t0 ))s" | tee -a "$S"
  cp "/work/retest_$n.log" "$O/retest_$n.log"
}

step 1 smoke.sh
step 2 msverify_batch.sh
step 3 pms_probe.sh 20
step 4 po_craft.sh 100 100
step 5 c1.sh

gm_l1=$(python3 -c "import json; print(json.load(open('$O/po_craft/summary.json'))['results']['gmssl_ecc']['level1'])" 2>/dev/null || echo unknown)
echo "gmssl_ecc level1 after po_craft = $gm_l1" | tee -a "$S"
if [ "$gm_l1" = violation ]; then
  step 6a po_gmssl_window.sh 10s 21
  step 6b po_gmssl_window.sh 30s 20
else
  echo "step 6 skipped (gmssl_ecc level1=$gm_l1)" | tee -a "$S"
fi
echo "retest end $(date -u +%FT%TZ)" >> "$S"
echo; echo "==== 完成，摘要见 /out/retest_summary.txt ===="; cat "$S"
