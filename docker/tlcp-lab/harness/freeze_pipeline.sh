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

step "准备副本"
rm -rf "$W" && mkdir -p "$C" "$O"
( cd /repo && tar cf - --exclude=__pycache__ --exclude=_archive --exclude='out/mutation*' --exclude='out/kg*' \
    --exclude=out/report.html --exclude=out/freeze cryptoimpl rules ontology data samples tools automotive run_demo.py out docker/tlcp-lab/harness ) \
  | tar xf - -C "$C"
cd "$C" || exit 2
{ date -u +%FT%TZ; hostname; python3 --version; souffle --version | grep -m1 Version; sha256sum /usr/local/bin/souffle
  pip list 2>/dev/null | grep -iE "^(cryptography|gmssl|pyyaml|numpy|scipy) "; nproc; free -m | sed -n 2p; } > "$O/env.txt"
cat "$O/env.txt"

step "双引擎：导出 + Soufflé + 逐元组比对"
python3 tools/export_souffle.py --export-only > out/pl_export.log 2>&1
( cd out/souffle && rm -rf souffle_output && mkdir souffle_output && souffle -F facts -D souffle_output cryptoimpl.dl ) > out/pl_souffle.log 2>&1
python3 tools/export_souffle.py --compare out/souffle/souffle_output > out/pl_compare.log 2>&1
rc=$?; tail -3 out/pl_compare.log
# 2026-10-06：不一致（返回 2）或比对失败即中止冻结——此前不看返回码，不一致照样往下冻。
if [ "$rc" -ne 0 ]; then echo "!! 双引擎比对返回 $rc，中止冻结"; cp out/pl_compare.log "$O/" 2>/dev/null; exit 3; fi

step "变异得分（$SHARDS 分片并行）"
rm -rf out/mutation4 && mkdir -p out/mutation4
for k in $(seq 0 $((SHARDS - 1))); do
  python3 tools/mutation_score.py --shard $k/$SHARDS --out out/mutation4/s$k.json > out/mutation4/s$k.log 2>&1 &
done; wait
python3 tools/mutation_score.py --merge out/mutation4/s*.json --out out/mutation4/k1_full.json | head -3

step "合成输入门禁复跑（$SHARDS 分片）"
for k in $(seq 0 $((SHARDS - 1))); do
  python3 tools/mutation_gates.py --from out/mutation4/k1_full.json --shard $k/$SHARDS \
      --out out/mutation4/gates_$k.jsonl > out/mutation4/g$k.log 2>&1 &
done; wait
python3 tools/mutation_score.py --merge out/mutation4/s*.json --gates out/mutation4/gates_*.jsonl \
    --out out/mutation_score.json | head -3

step "消融"
rm -f out/ablation.json
python3 tools/ablation.py kg > out/pl_abl.log 2>&1
python3 tools/ablation.py trivalent >> out/pl_abl.log 2>&1
python3 tools/ablation.py dual >> out/pl_abl.log 2>&1
ONTO=$(python3 -c "
import sys;sys.path.insert(0,'tools');import ablation as A;t=A.top_relations(1000)
want=['protocol_profile','profile_family','cert','kx_branch','observed','tlcp_cert_role','negotiated_suite','suite',
'negotiated_version','cert_key_usage','cke_layout','cert_key_oid','ext_present','ext_list_incomplete','cert_time_status',
'cert_wildcard_scope','cert_spki_hash','cert_key_anomaly','client_random','downgrade_sentinel','negotiated_group',
'compression_negotiated','cert_sig_hash','cert_self_issued','cert_validity_days','cert_ca_flag','cert_eku','sig_scheme_offered',
'cert_path_status','cert_path_problem','cert_revocation','trust_anchors_configured','session_ticket_key',
'hs_sig','hs_sig_struct','cke_sm2cipher']
print(','.join(w for w in want if w in t))")
python3 tools/ablation.py "onto:#$ONTO" >> out/pl_abl.log 2>&1
tail -5 out/pl_abl.log

step "全量门禁"
python3 tools/verify.py > out/pl_verify.log 2>&1; tail -3 out/pl_verify.log

step "冻结数字（--perf：本地盘测端到端 10 次）"
python3 tools/freeze_numbers.py --perf > out/pl_freeze.log 2>&1; tail -3 out/pl_freeze.log

step "拷入 docker 版填充预言机结果（po_multi.sh 产出），重冻一次让 paper_numbers 引用它"
if [ -s /out/po_multi/multi_impl_summary.json ]; then
  cp /out/po_multi/multi_impl_summary.json tools/padding_oracle/positive_control/results/multi_impl_summary.json
  python3 tools/freeze_numbers.py --perf > out/pl_freeze.log 2>&1; tail -3 out/pl_freeze.log
else
  echo "!! 没有 /out/po_multi/multi_impl_summary.json：padding_oracle 仍是仓库里的 v2（Kali）结果，先跑 po_multi.sh"
fi

step "结果拷回 /out/freeze"
cp out/paper_numbers.json out/verify.json out/mutation_score.json out/ablation.json \
   out/souffle/compare_summary.json out/selftest_certificate.json out/pl_*.log "$O/" 2>/dev/null
ls -l "$O"
step "ALL_DONE"
