#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mutate_judge_point.py —— judge_point 的变异测试：每个变异体在独立副本里跑 test_judge_point.py，必须失败（被杀）。

    python3 mutate_judge_point.py [--jobs 4] [--ossl DIR]
表决纪律：建议独立运行两遍，两遍结论一致才采用（沙箱偶发异常）。
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)

MUTANTS = [
    ("M1 不比对客户端 cls", "    if client_cls == re_cls:\n        return True", "    if True:\n        return True"),
    ("M2 不核对探针公钥", "        if pr[\"pub\"] != pub:", "        if False:"),
    ("M3 1.3 不验 Finished", "                ok = raw[4:] == K.expected_verify_data13(hname, s_hs, transcript)",
     "                ok = True"),
    ("M4 1.2 不验 Finished", "            ok = pt[:4] == b\"\\x14\\x00\\x00\\x0c\" and pt[4:16] == exp", "            ok = True"),
    ("M5 基线未过也判 violation", "            elif ctrl != \"control_passed\":", "            elif False:"),
    ("M6 不看次数", "            elif n_valid < need:", "            elif False:"),
    ("M7 无 h2c 也归因", "                disjoint = h2c_valid and not (sigs & h2c_sigs)",
     "                disjoint = not (sigs & h2c_sigs)"),
    ("M8 忽略无效连接", "            elif n_inv:", "            elif False:"),
    ("M9 1.2 不核对 CKE 公钥", "    if cke[4:] != PC.u8(ep[\"pub\"]):", "    if False:"),
    ("M10 配对不看原版", "                elif vv == \"violation\" and vo != \"violation\":",
     "                elif vv == \"violation\":"),
    ("M11 基线任一 accepted 即通过", "    if js and all(j[\"cls\"] == \"accepted\" for j in js):",
     "    if js and any(j[\"cls\"] == \"accepted\" for j in js):"),
    ("M12 不核对记录秘密", "        if rec is not None and bytes.fromhex(rec) != pr[\"predicted\"]:", "        if False:"),
    ("M13 1.3 不核对 key_share", "    if (g, ep[\"pub\"]) not in _key_share_entries(ext.get(0x0033, b\"\\x00\\x00\")):",
     "    if False:"),
    ("M14 告警码不比对", "    elif r[\"cls\"] not in INVALID and row.get(\"alert\") and r.get(\"alert\") and row[\"alert\"] != r[\"alert\"]:",
     "    elif False:"),
]


def run_one(name, old, new, ossl):
    src = open(os.path.join(HERE, "judge_point.py"), encoding="utf-8").read()
    if src.count(old) != 1:
        return name, "BAD_PATTERN"
    tmp = tempfile.mkdtemp(prefix="mjp_")
    try:
        os.makedirs(os.path.join(tmp, "tools"))
        shutil.copytree(os.path.join(ROOT, "cryptoimpl"), os.path.join(tmp, "cryptoimpl"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        for t in ("h2c", "msverify", "point_probe"):
            shutil.copytree(os.path.join(TOOLS, t), os.path.join(tmp, "tools", t),
                            ignore=shutil.ignore_patterns("__pycache__"))
        p = os.path.join(tmp, "tools", "point_probe", "judge_point.py")
        open(p, "w", encoding="utf-8").write(src.replace(old, new))
        cmd = [sys.executable, os.path.join(tmp, "tools", "point_probe", "test_judge_point.py")]
        if ossl:
            cmd += ["--ossl", ossl]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900,
                           env=dict(os.environ, PYTHONMALLOC="malloc"))
        fails = [ln[5:] for ln in r.stdout.splitlines() if ln.startswith("FAIL ")]
        if r.returncode == 0:
            return name, "SURVIVED"
        if r.returncode < 0 or r.returncode >= 128:
            return name, f"SIGNAL rc={r.returncode}"
        return name, f"killed by {len(fails)}: {fails[:2]}" if fails else f"killed rc={r.returncode} (no FAIL line: {r.stderr[-200:]!r})"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--ossl")
    a = ap.parse_args()
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(lambda m: run_one(*m, a.ossl), MUTANTS))
    for name, st in res:
        print(f"{name}: {st}")
    ok = all(st.startswith("killed by") for _, st in res)
    print("ALL KILLED" if ok else "NOT ALL KILLED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
