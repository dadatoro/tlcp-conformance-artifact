#!/usr/bin/env python3
"""armcheck.py —— 崩溃与静默差异的对照实验（2026-11-04）。

    cd <含 cryptoimpl/ 与 samples/ 的目录>; python3 -B <本文件> [轮数=40] [--out 目录]

崩溃率随时间变化（同日 5/25 → 0/190），分批跑不同配置的结果不能比较。所以这里每轮**交替**跑三组，
每个进程固定到轮换的一个逻辑 CPU，工作量调到大致相当：

  pure      只跑 Datalog 重放。事实与规则预先存盘，进程内断言没有加载 cryptography / cffi / yaml
  imported  同上，但先加载并实际调用 cryptography、libyaml（解析一张证书、一段 YAML）
  full      完整 analyze_dir

怎么读：
  pure 也崩或出现不同摘要 → 不是这些 C 扩展的问题，问题在 CPython 本身或更底层（虚拟化、驱动、CPU）。
  只有 imported/full 出问题 → 嫌疑转向 C 扩展或其调用路径。
  崩溃集中在少数 vCPU → 线索，但 vCPU 不固定对应物理核，不能据此判定某颗物理核有问题。
某组没出问题只代表这些次没观察到；崩溃很少时不要下结论。
不在 selftest.CODE_GLOBS 内，不影响指纹；只写 --out 目录。
"""
import argparse
import collections
import glob
import json
import os
import pickle
import re
import subprocess
import sys
import tempfile

DUMP = r"""
import sys, os, pickle, glob
sys.path.insert(0, os.getcwd())
from cryptoimpl.analyze import load_rules, load_params
from cryptoimpl.facts import extract
reg, b = load_params(), load_rules()
S = [[(r, tuple(t)) for r, t, _ in extract(p, reg).facts] for p in sorted(glob.glob('samples/*.pcap'))]
pickle.dump({'S': S, 'rules': b['local']}, open(sys.argv[1], 'wb'))
print('OK')
"""

REPLAY = r"""
import sys, os, pickle, hashlib, json, glob
sys.path.insert(0, os.getcwd())
arm, path, repeat = sys.argv[1], sys.argv[2], int(sys.argv[3])
if arm == 'imported':
    import yaml
    from cryptography import x509
    yaml.load('a: [1, 2]', Loader=yaml.CSafeLoader)
    for p in sorted(glob.glob('samples/pki_trust/anchors/*'))[:8]:
        x509.load_pem_x509_certificate(open(p, 'rb').read()).subject
from cryptoimpl.datalog import Engine
d = pickle.load(open(path, 'rb'))
if arm == 'pure':
    bad = {'_cffi_backend', 'yaml', 'cryptography', 'yaml._yaml'} & set(sys.modules)
    assert not bad, bad
out = []
for _ in range(repeat):
    res = []
    for facts in d['S']:
        e = Engine()
        for r, t in facts:
            e.add_fact(r, t)
        e.run(d['rules'])
        res.append([sorted(map(str, e.query(q))) for q in ('finding', 'confirmed', 'undetermined')])
    out.append(hashlib.sha256(json.dumps(res).encode()).hexdigest()[:16])
print('DIGEST', ','.join(sorted(set(out))))
"""

FULL = r"""
import sys, os, json, hashlib
sys.path.insert(0, os.getcwd())
from cryptoimpl.analyze import analyze_dir
b = analyze_dir('samples')
rows = []
for r in b['results']:
    for k in ('findings', 'confirmed', 'weaknesses'):
        rows += [(r['session'], k, f['rule'], str(f.get('subject')), str(f.get('detail'))) for f in r.get(k, [])]
    rows += [(r['session'], 'u', u.get('scope'), u.get('reason')) for u in r['undetermined']]
print('DIGEST', hashlib.sha256(json.dumps(sorted(map(str, rows))).encode()).hexdigest()[:16])
"""


def run(code, args, cpu, timeout=300):
    def pin():
        if cpu is not None:
            os.sched_setaffinity(0, {cpu})
    try:
        return subprocess.run([sys.executable, "-B", "-X", "faulthandler", "-c", code] + args, capture_output=True,
                              text=True, timeout=timeout, preexec_fn=pin)
    except subprocess.TimeoutExpired:
        return None


def top_frame(stderr):
    """faulthandler 的最内层帧，以及 stderr 末行（异常类型）。"""
    m = re.search(r'File "([^"]+)", line (\d+) in (\S+)', stderr)
    frame = f"{os.path.basename(m.group(1))}:{m.group(2)} {m.group(3)}" if m else ""
    last = (stderr.strip().splitlines() or [""])[-1][:110]
    ext = re.search(r"Extension modules: (.*)", stderr)
    return frame, last, (ext.group(1)[:90] if ext else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rounds", nargs="?", type=int, default=40)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    tmp = a.out or tempfile.mkdtemp(prefix="armcheck_")
    os.makedirs(tmp, exist_ok=True)
    pkl = os.path.join(tmp, "facts.pkl")
    for _ in range(8):
        r = run(DUMP, [pkl], None)
        if r and r.returncode == 0:
            break
    else:
        sys.exit("事实导出连续失败")
    cpus = sorted(os.sched_getaffinity(0))
    # 让 pure/imported 的单次耗时接近 full，否则暴露时间不同，崩溃率不能比
    t = subprocess.run([sys.executable, "-B", "-c", "import time,subprocess,sys;"
                        f"t=time.time();r=subprocess.run([sys.executable,'-B','-c',{FULL!r}],capture_output=True);print(time.time()-t)"],
                       capture_output=True, text=True).stdout.strip()
    t0 = subprocess.run([sys.executable, "-B", "-c", "import time,subprocess,sys;"
                         f"t=time.time();r=subprocess.run([sys.executable,'-B','-c',{REPLAY!r},'pure',{pkl!r},'1'],capture_output=True);print(time.time()-t)"],
                        capture_output=True, text=True).stdout.strip()
    repeat = max(1, round(float(t or 3) / max(float(t0 or 0.2), 0.05)))
    print(f"工作目录 {os.getcwd()} | Python {sys.version.split()[0]} | {len(cpus)} 个 vCPU | 单次 full≈{t}s，replay≈{t0}s，重放倍数 {repeat}")
    stats = {x: collections.Counter() for x in ("pure", "imported", "full")}
    frames = {x: collections.Counter() for x in stats}
    by_cpu, ei = collections.Counter(), 0
    for _ in range(a.rounds):
        for arm in stats:
            cpu = cpus[ei % len(cpus)]; ei += 1
            r = run(FULL, [], cpu) if arm == "full" else run(REPLAY, [arm, pkl, str(repeat)], cpu)
            line = next((l for l in r.stdout.splitlines() if l.startswith("DIGEST")), None) if r else None
            if r is None:
                stats[arm]["TIMEOUT"] += 1
            elif r.returncode == 0 and line:
                stats[arm][line] += 1
            else:
                stats[arm][f"CRASH rc={r.returncode}"] += 1
                by_cpu[cpu] += 1
                frames[arm][top_frame(r.stderr)[:2]] += 1
    res = {}
    for arm, c in stats.items():
        print(f"== {arm}")
        for k, v in c.most_common():
            print(f"  {v:4d}  {k[:100]}")
        for (fr, last), v in frames[arm].most_common(6):
            print(f"       崩溃点×{v}  {fr} | {last}")
        res[arm] = dict(c)
    print("崩溃按 vCPU：", dict(sorted(by_cpu.items())) or "无")
    json.dump({"stats": res, "by_cpu": by_cpu}, open(os.path.join(tmp, "armcheck.json"), "w"), ensure_ascii=False, indent=1)
    print("结果文件", tmp)


if __name__ == "__main__":
    main()
