#!/usr/bin/env python3
"""mutation_gates.py —— 把 mutation_score.py 未在 K1 下杀掉的变异体，逐个过一遍 verify.py 的规则敏感门禁。

    python3 tools/mutation_gates.py --shard k/n --out out/mutation/g<k>.json

为什么需要：mutation_score.py 的 K1 只跑 samples/ 上的 analyze_dir + score。
但 verify.py 里 T2–T6、T12、T15–T19 等门禁会在运行时**自造合成输入**（伪造扩展、
截断快照、损坏证书、乱序重组……），它们能杀掉的变异体在 samples/ 上看不出来。
不把它们算进来，K1 就低估了"verify.py 会不会红"。

只跑规则敏感的门禁（改规则可能让它们变红的那些）；与规则无关的门禁
（证书字段与 openssl 交叉、PRF 向量、纯密码实现、msverify、填充预言机工具、
上电自检、变异得分自身）不跑——跑了也不会因规则变异而变红，只会拖慢。
"""
from __future__ import annotations
import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import mutation_score as MS  # noqa: E402

GATES = ["t2_version_spoof", "t3_cert_corrupt", "t4_snaplen", "t5_reorder", "t6_record_split",
         "t9_ontology_gate", "t10_cross_session", "t12_profile_isolation", "t13_params_tier",
         "t15_cert_sensitivity", "t16_tlcp_kx_rules", "t17_absence_semantics",
         "t18_weakness_semantics", "t19_point_curve_validity", "t21_sig_oracle",
         # 2026-10-03：T28 运行时构造 U32（注入恒 unavailable 的验签后端）；T29 守 G23–G27 的剖面守卫
         "t28_fd_assumptions", "t29_new_rule_guards"]

WORKER = r"""
import sys, json, os, io, contextlib, importlib.util
root, gates = sys.argv[1], sys.argv[2].split(",")
os.chdir(root); sys.argv = ["v"]
spec = importlib.util.spec_from_file_location("v", os.path.join(root, "tools", "verify.py"))
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
for line in sys.stdin:
    job = json.loads(line)
    p = os.path.join(root, "rules", job["file"])
    open(p, "w", encoding="utf-8").write(job["text"])
    # verify.py 在导入时执行 BUNDLE = load_rules()，T2–T6 等经 run() 走的门禁用的是
    # 导入那一刻的规则。不在这里重载，变异体对它们根本不生效（首轮 419 个全部如此，
    # 探针"删 P01 而 T2 不红"暴露了这一点）。加载失败按"门禁变红"记。
    try:
        v.BUNDLE = v.load_rules()
        v.REG = v.load_params()
    except Exception as e:
        print(json.dumps({"i": job["i"], "red": ["LOAD " + type(e).__name__]}), flush=True)
        open(p, "w", encoding="utf-8").write(job["orig"])
        continue
    red = []
    for g in gates:
        v.PASS.clear(); v.FAIL.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                getattr(v, g)()
            except Exception as e:
                v.FAIL.append(f"EXC {type(e).__name__}")
        if v.FAIL:
            red.append(g)
    open(p, "w", encoding="utf-8").write(job["orig"])
    v.BUNDLE = v.load_rules()
    print(json.dumps({"i": job["i"], "red": red}), flush=True)
"""


def make_copy() -> str:
    tmp = tempfile.mkdtemp(prefix="mutgate_")
    for d in ("cryptoimpl", "rules", "ontology", "data", "samples", "automotive"):
        if os.path.isdir(os.path.join(ROOT, d)):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d),
                            ignore=shutil.ignore_patterns("__pycache__", "_archive"))
    os.makedirs(os.path.join(tmp, "tools"))
    os.makedirs(os.path.join(tmp, "out"))
    for f in os.listdir(os.path.join(ROOT, "tools")):
        if f.endswith(".py"):
            shutil.copy(os.path.join(ROOT, "tools", f), os.path.join(tmp, "tools", f))
    # 2026-10-03：判定链（cryptoimpl/hssig.py 握手验签）引用 tools/msverify 的纯 Python SM2/SM3。
    # 首次重冻漏拷，副本里全部 TLCP 会话"分析失败"，变异对着一份坏基线比较，K1 虚高到 100%。
    shutil.copytree(os.path.join(ROOT, "tools", "msverify"), os.path.join(tmp, "tools", "msverify"),
                    ignore=shutil.ignore_patterns("__pycache__", "remote"), dirs_exist_ok=True)
    shutil.copytree(os.path.join(ROOT, "tools", "formal"), os.path.join(tmp, "tools", "formal"),
                    ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)   # T28 读 fd_assumptions
    return tmp


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="src", default=os.path.join(ROOT, "out", "mutation_score.json"))
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--out", required=True, help="jsonl，追加写入，可断点续跑")
    ap.add_argument("--budget", type=int, default=0, help="本次最多跑几个（配合续跑用）")
    a = ap.parse_args()
    k, n = map(int, a.shard.split("/"))

    d = json.load(open(a.src, encoding="utf-8"))
    todo = {r["idx"] for r in d["all"] if r["result"] in ("survived", "killed_regress", "killed_gate")}
    muts = []
    for i, m in enumerate(MS.all_mutants()):
        if i in todo and i % n == k:
            m["idx"] = i
            muts.append(m)
    origs = {fn: open(os.path.join(ROOT, "rules", fn), encoding="utf-8").read() for fn in MS.RULE_FILES}

    # 断点续跑：结果按行追加写入 a.out（jsonl），已完成的 idx 直接跳过。
    # 工具调用有约 180 s 的硬上限，一个分片跑不完时反复调用同一条命令即可。
    done = {}
    if os.path.exists(a.out):
        for line in open(a.out, encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                done[r["i"]] = r["red"]
    muts = [m for m in muts if m["idx"] not in done]
    if a.budget:
        muts = muts[:a.budget]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    sink = open(a.out, "a", encoding="utf-8")
    tmp = make_copy()
    try:
        pending = [{"i": m["idx"], "file": m["file"], "text": m["text"], "orig": origs[m["file"]]}
                   for m in muts]
        tries = {}
        while pending:
            # 逐行流式读：communicate() 要等整批跑完才返回，被外部超时杀掉时一条都落不了盘
            # （首版实测：一整轮 68 个结果全丢）。每完成一个变异体就写一行。
            import threading
            # 每个分片的门禁 worker 用自己的 TMPDIR（兜底：门禁里若还有写固定文件名的，
            # 也不会与其它并行分片撞车）。2026-09-30 为此多杀 2 个变异体，见 verify.py T15 注释。
            wenv = dict(os.environ, TMPDIR=os.path.join(tmp, ".tmp"))
            os.makedirs(wenv["TMPDIR"], exist_ok=True)
            p = subprocess.Popen([sys.executable, "-u", "-c", WORKER, tmp, ",".join(GATES)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
                                 env=wenv)
            feed = "".join(json.dumps(j) + "\n" for j in pending)
            threading.Thread(target=lambda: (p.stdin.write(feed), p.stdin.close()), daemon=True).start()
            for line in p.stdout:
                r = json.loads(line)
                done[r["i"]] = r["red"]
                sink.write(line if line.endswith("\n") else line + "\n"); sink.flush()
            p.wait()
            for fn in MS.RULE_FILES:
                shutil.copy(os.path.join(ROOT, "rules", fn), os.path.join(tmp, "rules", fn))
            rest = [j for j in pending if j["i"] not in done]
            if rest and p.returncode != 0:
                h = rest[0]["i"]
                tries[h] = tries.get(h, 0) + 1
                if tries[h] >= 2:
                    done[h] = ["CRASH"]
                    sink.write(json.dumps({"i": h, "red": ["CRASH"]}) + "\n"); sink.flush()
                    rest = rest[1:]
            pending = rest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    sink.close()
    left = len([i for i in todo if i % n == k]) - len(done)
    killed = sum(1 for r in done.values() if r and r != ["CRASH"])
    print(f"分片 {a.shard}：已完成 {len(done)}，剩余 {left}，门禁变红 {killed}，崩溃 {sum(1 for r in done.values() if r == ['CRASH'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
