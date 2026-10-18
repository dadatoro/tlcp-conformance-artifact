#!/usr/bin/env python3
"""summarize_multi.py —— 把各实现/分支的两级判定结果并成一张表（论文用）。

    python3 summarize_multi.py positive_control/results/*_verdict.json

统计口径（刻意保守，写进论文时照抄）：
  * 第一级（§6.3.3.4.3 条款符合性）只用"填充非法"组。n 次里 k 次响应不是
    fatal/bad_record_mac，给出违规率的 Clopper–Pearson 95% 上界。k=0 时上界 ≈ 3.69/n
    （精确值 1 − 0.025^(1/n)）。这是"本批试验能排除到多低的违规率"，不是"违规率为 0"。
  * 第二级（可区分性）只报填充合法组的次数 m 与两组众数响应是否相同。m 通常只有个位数，
    **不给概率上界**：它回答的是"逐字节解密所需的那条分支上，服务端的响应是否与其它情形相同"，
    样本量本身就说明了它的强度。
"""
from __future__ import annotations
import json
import os
import sys


def cp_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """Clopper–Pearson 单侧上界的双侧 95% 版本（k=0 时有闭式）。"""
    if n == 0:
        return 1.0
    if k == 0:
        return 1 - (alpha / 2) ** (1 / n)
    if k == n:
        return 1.0
    try:
        from scipy.stats import beta
        return float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    except ImportError:
        return float("nan")


def main() -> int:
    rows = []
    for p in sys.argv[1:]:
        v = json.load(open(p, encoding="utf-8"))
        tag = os.path.basename(p).replace("_verdict.json", "")
        bad = v["pad_bad"]
        n_bad = v["n_pad_bad"]
        k_dev = n_bad - bad.get("alert:fatal/bad_record_mac", 0)
        rows.append({"config": tag, "n_bad": n_bad, "dev": k_dev,
                     "ub95": cp_upper(k_dev, n_bad), "level1": v["clause_6_3_3_4_3"],
                     "n_ok": v["n_pad_ok"], "ok_resp": v["pad_ok"], "level2": v["verdict"]})
    print(f"{'配置':16s} {'非法组 n':>8s} {'偏离 k':>6s} {'违规率 95%上界':>14s} {'第一级':12s} "
          f"{'合法组 m':>8s} {'第二级':28s}")
    for r in rows:
        print(f"{r['config']:16s} {r['n_bad']:8d} {r['dev']:6d} {r['ub95']:13.3%}  {r['level1']:12s} "
              f"{r['n_ok']:8d} {r['level2']:28s}")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "positive_control", "results",
                       "multi_impl_summary.json")
    json.dump(rows, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"\n→ {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
