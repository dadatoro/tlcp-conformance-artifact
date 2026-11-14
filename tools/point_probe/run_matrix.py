#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_matrix.py —— 对一个目标按 (群 × 模式 × 次数) 跑 probe_client，写 JSON Lines（交接 #13）。

    python3 run_matrix.py HOST PORT --version 13 --groups secp256r1,x25519 --out probe.jsonl [--n-order2 20] [--sni NAME]

每个群跑：none ×n_none、h2c ×n_h2c；Weierstrass 加 order2 ×n_order2、offcurve ×n_off；Montgomery 加 lowu（每个低阶 u 各 n_lowu_each 次）。
idx 在每个 (群, 模式) 内从 0 递增，judge 据此重算探针。只写数据，不下结论。
"""
from __future__ import annotations

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import pointprobe as PP  # noqa: E402
import probe_client as PC  # noqa: E402


def plan(group: int, a) -> list:
    fam, key, _ = PP.group_info(group)
    out = [("none", a.n_none), ("h2c", a.n_h2c)]
    if fam == "weierstrass":
        out += [("order2", a.n_order2), ("offcurve", a.n_off)]
    else:
        out += [("lowu", a.n_lowu_each * len(PP.EC.MONTGOMERY_LOW_ORDER_U[key]))]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--version", type=int, choices=(12, 13), required=True)
    ap.add_argument("--groups", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--n-none", type=int, default=3)
    ap.add_argument("--n-h2c", type=int, default=3)
    ap.add_argument("--n-order2", type=int, default=20)
    ap.add_argument("--n-off", type=int, default=5)
    ap.add_argument("--n-lowu-each", type=int, default=1)
    ap.add_argument("--sni")
    ap.add_argument("--timeout", type=float, default=5.0)
    a = ap.parse_args(argv)
    with open(a.out, "a", encoding="utf-8") as f:
        for gname in a.groups.split(","):
            g = PP.GROUP_BY_NAME[gname]
            for mode, n in plan(g, a):
                cnt = {}
                for i in range(n):
                    r = PC.probe_once(a.host, a.port, a.version, g, mode, i, sni=a.sni, timeout=a.timeout)
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
                    f.flush()
                    k = r.get("cls") + (f":{r['alert']}" if r.get("alert") else "")
                    cnt[k] = cnt.get(k, 0) + 1
                print(f"{gname} tls1{a.version - 10} {mode} n={n}: {cnt}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
