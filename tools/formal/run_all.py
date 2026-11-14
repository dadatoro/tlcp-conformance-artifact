#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_all —— 一次跑完 Z3 互斥性、完备性与完备性的阴性对照，写结果 JSON 与文本日志。

2026-11-04 补：10-06 那次产出 out/formal/z3_results_20261006.json 的驱动脚本未入库，
这里按其输出结构重写，先在投稿版规则上复现 10-06 结果，再用于当前规则。

    python3 tools/formal/run_all.py OUT.json [OUT.txt]

* 互斥性：规则集中同时有 finding(S,"R",…) 与 confirmed(S,"R",…) 头的全部规则号
  （与 tools/collect_formal_numbers.py 同一正则）；先无前提求解，sat 时再加该规则的 FD 前提。
* 完备性：z3_complete.COVER 中的全部规则。
* 阴性对照：对有兜底 U 规则的若干判据，去掉兜底后应变为 sat（证明完备性证明确实依赖兜底）。
"""
from __future__ import annotations

import json
import os
import platform
import re
import sys
import time

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fd_assumptions import FDS                          # noqa: E402
from z3_rules import Enc, exclusive, fd_axiom, load_rules  # noqa: E402
import z3_complete as ZC                                 # noqa: E402

CONTROLS = ["G22", "G23", "G20", "G28", "G29"]   # G28/G29：2026-11-04 加


def main() -> int:
    out_json = sys.argv[1]
    out_txt = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(out_json)[0] + ".txt"
    b = load_rules()
    src = b.get("local_src", "") + "\n" + b.get("global_src", "")
    ids = sorted(set(re.findall(r'finding\(S,\s*"([^"]+)"', src)) & set(re.findall(r'confirmed\(S,\s*"([^"]+)"', src)))
    enc = Enc(b["local"])
    lines = [f"exclusivity rule IDs: {len(ids)} {ids}"]
    R = {"z3": z3.get_version_string(), "python": platform.python_version(),
         "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "exclusivity": {}, "completeness": {},
         "negative_controls_completeness": {}}
    bad = 0
    for rid in ids:
        t = time.time()
        r0, _ = exclusive(enc, rid, [])
        ax = [fd_axiom(enc, rel, k, key, val) for rel, k, key, val, dep, _ in FDS if dep == rid]
        r1, _ = exclusive(enc, rid, ax) if ax else (r0, None)
        dt = round(time.time() - t, 2)
        R["exclusivity"][rid] = {"no_fd": str(r0), "fd_axioms": len(ax), "with_fd": str(r1), "s": dt}
        lines.append(f"EXCL {rid}: no-FD {r0}; with {len(ax)} FD {r1}  ({dt:.1f}s)")
        bad += r1 != z3.unsat
    for rid in ZC.COVER:
        t = time.time()
        r, w = ZC.complete(enc, b["onto"], rid)
        dt = round(time.time() - t, 2)
        R["completeness"][rid] = {"result": str(r), "witness": w, "s": dt}
        lines.append(f"COMPL {rid}: {r}  ({dt:.1f}s)" + (f"  witness {w}" if w else ""))
        bad += r != z3.unsat
    for rid in CONTROLS:
        r, w = ZC.complete(enc, b["onto"], rid, drop_fallback=True)
        R["negative_controls_completeness"][rid] = {"dropped": ZC.COVER[rid][3], "result": str(r), "witness": w}
        lines.append(f"CONTROL {rid} without fallback {ZC.COVER[rid][3]}: {r} {w}")
        bad += r != z3.sat
    R["all_as_expected"] = bad == 0
    json.dump(R, open(out_json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    open(out_txt, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print("ALL_AS_EXPECTED" if bad == 0 else f"!! {bad} 项不符合预期")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
