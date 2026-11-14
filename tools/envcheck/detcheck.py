#!/usr/bin/env python3
"""detcheck.py —— 真实分析流程的确定性与崩溃率统计（2026-11-04）。

    python3 tools/envcheck/detcheck.py [次数=30] [--out 目录]     # 工作目录须含 cryptoimpl/ 与 samples/

每次起一个新进程跑 analyze_dir('samples')，对全部结论算摘要，并报告：
  崩溃：返回码与 stderr 末行；
  结论摘要种类：>1 种即"同一输入算出不同结论"，并列出少数派与多数派逐行的差异；
  输入摘要：分析结束后重读全部 pcap、ground_truth 与判据/代码文件的摘要。若少数派的输入摘要也不同，
    问题在读文件这一侧（挂载盘）；若输入相同而结论不同，问题在计算这一侧（解释器、库或硬件）。
默认分配器与 PYTHONMALLOC=malloc 各跑一轮。摘要只有 1 种也只说明这些次没观察到差异。
不在 selftest.CODE_GLOBS 内，不影响代码指纹；只往 --out 指定的目录写文件。
"""
import argparse
import collections
import json
import os
import subprocess
import sys
import tempfile

CHILD = r"""
import sys, os, json, hashlib, glob
sys.path.insert(0, os.getcwd())
from cryptoimpl.analyze import analyze_dir
b = analyze_dir('samples')
rows = []
for r in b['results']:
    for k in ('findings', 'confirmed', 'weaknesses'):
        rows += [(r['session'], k, f['rule'], str(f.get('subject')), str(f.get('detail'))) for f in r.get(k, [])]
    rows += [(r['session'], 'u', u.get('scope'), u.get('reason')) for u in r['undetermined']]
rows += [('g', g['rule'], tuple(g.get('sessions', []))) for g in b['global']['findings']]
rows = sorted(map(str, rows))
h = hashlib.sha256()
for pat in ('samples/*.pcap', 'samples/ground_truth.json', 'rules/*', 'ontology/*.yaml', 'data/*.json', 'cryptoimpl/**/*.py'):
    for p in sorted(glob.glob(pat, recursive=True)):
        if os.path.isfile(p):
            h.update(p.encode()); h.update(open(p, 'rb').read())
json.dump(rows, open(sys.argv[1], 'w'), ensure_ascii=False)
print('DIGEST', len(rows), hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:16], 'INPUT', h.hexdigest()[:16])
"""


def round_(label, extra_env, n, tmp, tag):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONMALLOC"}
    env.update(extra_env)
    seen, stderrs, keep = collections.Counter(), [], {}
    for i in range(n):
        path = os.path.join(tmp, f"{tag}_{i}.json")
        try:
            r = subprocess.run([sys.executable, "-B", "-c", CHILD, path], env=env, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            seen["TIMEOUT 300s"] += 1
            continue
        line = next((l for l in r.stdout.splitlines() if l.startswith("DIGEST")), None)
        if r.returncode == 0 and line:
            seen[line] += 1
            keep.setdefault(line, path)
        else:
            seen[f"CRASH rc={r.returncode}"] += 1
            tail = (r.stderr.strip().splitlines() or ["(无 stderr)"])[-1]
            stderrs.append(f"rc={r.returncode}: {tail[:200]}")
    print(f"== {label} x{n}")
    for k, v in seen.most_common():
        print(f"  {v:4d}  {k}")
    for s in stderrs:
        print(f"  崩溃 {s}")
    digests = [k for k, _ in seen.most_common() if k.startswith("DIGEST")]
    if len(digests) > 1:
        base = set(json.load(open(keep[digests[0]], encoding="utf-8")))
        for d in digests[1:]:
            other = set(json.load(open(keep[d], encoding="utf-8")))
            print(f"  -- 差异 {d}")
            for x in sorted(base - other)[:15]:
                print(f"     多数派有：{x[:220]}")
            for x in sorted(other - base)[:15]:
                print(f"     少数派有：{x[:220]}")
    return digests, dict(seen)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("n", nargs="?", type=int, default=30)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    tmp = a.out or tempfile.mkdtemp(prefix="detcheck_")
    os.makedirs(tmp, exist_ok=True)
    print("工作目录", os.getcwd(), "| 结果文件", tmp)
    d1, s1 = round_("默认分配器", {}, a.n, tmp, "default")
    d2, s2 = round_("PYTHONMALLOC=malloc", {"PYTHONMALLOC": "malloc"}, a.n, tmp, "malloc")
    d = d1 + d2
    # 2026-11-04：机器可读汇总，供 freeze_pipeline.sh 起止对比（按"多数摘要"判，不按"有无少数派"判）
    with open(os.path.join(tmp, "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"cwd": os.getcwd(), "n": a.n, "default": s1, "malloc": s2}, f, ensure_ascii=False, indent=1)
    kinds = {x.split("INPUT")[0] for x in d}
    inputs = {x.split("INPUT")[1] for x in d}
    print(f"结论摘要 {len(kinds)} 种，输入摘要 {len(inputs)} 种")
    return 2 if len(kinds) > 1 or len(inputs) > 1 else 0


if __name__ == "__main__":
    sys.exit(main())
