#!/bin/bash
# oracle_check.sh —— G22 验签预言机在 docker 里真实验签（取代原先经 SSH 调 Kali 上三库 CLI 的做法）。
#
#   ssh ... 'bash /repo/docker/tlcp-lab/harness/oracle_check.sh'
#
# 三个后端（Tongsuo 8.4.0 / GmSSL 3.1.1 / openHiTLS 93c13fa）的 CLI 都从被测镜像逐字节拷进 harness，
# 传输层 host=local 时在本机执行同一段脚本，后端的 CLI 语义与判定逻辑一行未改。
#
# 两段：
#   1 直接调 verify.py 的 T21 门禁（真实网络段不再跳过）
#   2 在 gv01（真实 Tongsuo PKI，签名有效）与 gs08（点编码注入、签名已失效）上看 G22 是否分别 confirmed / finding
# 结果只作"预言机路径可用"的证据，**不进冻结数字**（冻结口径与 v2 一致：不注册预言机，检出 57/58）。
set -u
export OPENSSL_CONF=/dev/null PYTHONPATH=/repo CIB_VERIFY_CHILD=1
export CRYPTOIMPL_ORACLE_TONGSUO_HOST=local   CRYPTOIMPL_ORACLE_TONGSUO_PREFIX=/opt/tongsuo
export CRYPTOIMPL_ORACLE_GMSSL_HOST=local     CRYPTOIMPL_ORACLE_GMSSL_PREFIX=/opt/gmssl
export CRYPTOIMPL_ORACLE_OPENHITLS_HOST=local CRYPTOIMPL_ORACLE_OPENHITLS_PREFIX=/opt/openhitls
O=/out/oracle; W=/work/oracle; rm -rf "$W"; mkdir -p "$O" "$W"
# /repo 只读；verify.py 会写 out/，所以在副本上跑
( cd /repo && tar cf - --exclude=__pycache__ --exclude=_archive --exclude='out/mutation*' --exclude='out/kg*' \
    cryptoimpl rules ontology data samples tools automotive run_demo.py out ) | tar xf - -C "$W"
cd "$W" || exit 2

echo "== 0 三个后端是否可用"
python3 - <<'PY' | tee "$O/backends.txt"
from cryptoimpl.oracle import registry as R
names = R.register_all_from_env()
print("  注册:", names)
for o in R.available_oracles():
    print("  可用:", o.name)
missing = set(names) - {o.name for o in R.available_oracles()}
print("  不可用:", sorted(missing) or "无")
PY

echo; echo "== 1 T21 门禁（真实网络段）"
python3 - <<'PY' | tee "$O/t21.txt"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("v", "tools/verify.py")
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
v.PASS.clear(); v.FAIL.clear()
v.t21_sig_oracle()
print(f"\n  T21：通过 {len(v.PASS)} 项，失败 {len(v.FAIL)} 项")
for f in v.FAIL: print("   FAIL", f)
print("T21_OK" if not v.FAIL and len(v.PASS) > 5 else "T21_FAIL")
PY

echo; echo "== 2 G22 在正反两个样本上（直接走 analyze_pcap，与门禁 run() 同一入口）"
python3 - <<'PY2' | tee "$O/g22.txt"
import os
from cryptoimpl import analyze as A
from cryptoimpl.facts import load_params
from cryptoimpl.oracle import registry as R
R.register_all_from_env()
REG, BUNDLE = load_params(), A.load_rules()
ok = True
# gv01：真实 Tongsuo PKI、签名有效 → 三后端一致 valid → G22 confirmed
# gs08 / gs08b：点编码注入，签名字节已失效 → 三后端一致 invalid → G22 finding
for fn, want in (("gv01_cert_sig_oracle_valid.pcap", "confirmed"),
                 ("gs08_cert_point_anomaly.pcap", "finding"),
                 ("gs08b_cert_point_compressed.pcap", "finding")):
    r = A.analyze_pcap(os.path.join("samples", fn), REG, BUNDLE)
    conf = any(c["rule"] == "G22" for c in r.get("confirmed", []))
    find = any(f["rule"] == "G22" for f in r.get("findings", []))
    got = "confirmed" if conf else ("finding" if find else "none")
    backends = sorted({t[2] for rel, t, _ in r.get("_facts_ev", []) if rel == "cert_sig_oracle"})
    print(f"  {fn:36s} G22={got:9s}（期望 {want:9s}） 后端={backends}")
    ok &= got == want
print("G22_OK" if ok else "G22_FAIL")
PY2
echo ALL_DONE
