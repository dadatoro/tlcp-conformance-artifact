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
    # 同一 idx 可能有两行：首轮结果，以及复核后的终判行（带 runs）；以最后一行为准。
    done, final = {}, set()
    if os.path.exists(a.out):
        for line in open(a.out, encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                done[r["i"]] = r["red"]
                if "runs" in r:
                    final.add(r["i"])
    muts = [m for m in muts if m["idx"] not in done]
    if a.budget:
        muts = muts[:a.budget]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    sink = open(a.out, "a", encoding="utf-8")
    killed = lambda red: bool(red) and red != ["CRASH"]
    tmp = make_copy()
    try:
        # 2026-11-04：基线。未变异规则上这些门禁必须全绿，否则"变红"不能归因于变异。
        # 此前没有这一步：任一门禁在未变异规则上偶发或确定性变红，全部候选都会被记成 killed_gate。
        # 每次用新 worker；崩溃不算票，直到全绿或变红有一方得 2 票（最多 5 次），须全绿胜出。
        bj = {"i": -1, "file": MS.RULE_FILES[0], "text": origs[MS.RULE_FILES[0]], "orig": origs[MS.RULE_FILES[0]]}
        bruns = []
        while len(bruns) < 5 and _vote(bruns) is None:
            bruns.append(_drive(tmp, [bj], lambda i, red, line: None)[-1])
            if len(bruns) == 1 and bruns[0] == []:
                break
        print(f"分片 {a.shard} 基线（未变异规则）门禁：{bruns}")
        if not (bruns == [[]] or _vote(bruns) is False):
            print("!! 基线门禁未以全绿胜出，拒绝计算")
            return 2

        pending = [{"i": m["idx"], "file": m["file"], "text": m["text"], "orig": origs[m["file"]]}
                   for m in muts]

        def first(i, red, line):
            done[i] = red
            sink.write(line if line.endswith("\n") else line + "\n"); sink.flush()
        _drive(tmp, pending, first)

        # 2026-11-04：复核。偶发异常只会让门禁"变红"，不会让红的变绿，所以只复核变红的：
        # 新 worker 再跑；崩溃不算票，直到"变红"或"全绿"一方得 2 票（总计最多 5 次）。
        # 全绿胜出按未杀计；始终无 2 票记 unstable，也按未杀计（保守，K1 只会偏低）。
        left_main = len([i for i in todo if i % n == k]) - len(done)
        cand = [i for i, red in done.items() if killed(red) and i not in final] if left_main == 0 else []
        if cand:
            cs = set(cand)
            jobs = {i: {"i": i, "file": m["file"], "text": m["text"], "orig": origs[m["file"]]}
                    for i, m in enumerate(MS.all_mutants()) if i in cs}
            runs = {i: [done[i]] for i in cand}
            todo_c = list(cand)
            while todo_c:
                r = _drive(tmp, [jobs[i] for i in todo_c], lambda i, red, line: None)
                for i in todo_c:
                    runs[i].append(r.get(i, ["CRASH"]))
                todo_c = [i for i in todo_c if _vote(runs[i]) is None and len(runs[i]) < 5]
            flipped = unst = 0
            for i in cand:
                v = _vote(runs[i])
                if v is True:
                    reds = [set(x) for x in runs[i] if killed(x)]
                    rec = {"i": i, "red": sorted(set.intersection(*reds)) or done[i], "runs": runs[i]}
                else:
                    rec = {"i": i, "red": [], "runs": runs[i]} | ({"unstable": True} if v is None else {})
                    flipped += v is False
                    unst += v is None
                done[i] = rec["red"]
                sink.write(json.dumps(rec) + "\n"); sink.flush()
            print(f"分片 {a.shard} 复核 {len(cand)} 个变红的：改判未杀 {flipped}，无 2 票（按未杀计）{unst}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    sink.close()
    left = len([i for i in todo if i % n == k]) - len(done)
    nk = sum(1 for r in done.values() if killed(r))
    print(f"分片 {a.shard}：已完成 {len(done)}，剩余 {left}，门禁变红 {nk}，崩溃 {sum(1 for r in done.values() if r == ['CRASH'])}")
    return 0


def _vote(runs):
    """True = "变红"得 2 票；False = "全绿"得 2 票；None = 都不够。CRASH 不算票。"""
    red = sum(1 for r in runs if r and r != ["CRASH"])
    green = sum(1 for r in runs if r == [])
    return True if red >= 2 else False if green >= 2 else None


def _drive(tmp, pending, on_result) -> dict:
    """在常驻 worker 里顺序跑 pending；worker 意外退出则从断点重启，同一个崩两次记 CRASH。
    每出一个结果就回调 on_result(i, red, 原始行)，返回 {i: red}。"""
    import threading
    out, tries = {}, {}
    while pending:
        # 逐行流式读：communicate() 要等整批跑完才返回，被外部超时杀掉时一条都落不了盘
        # （首版实测：一整轮 68 个结果全丢）。每完成一个变异体就写一行。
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
            out[r["i"]] = r["red"]
            on_result(r["i"], r["red"], line)
        p.wait()
        for fn in MS.RULE_FILES:
            shutil.copy(os.path.join(ROOT, "rules", fn), os.path.join(tmp, "rules", fn))
        rest = [j for j in pending if j["i"] not in out]
        if rest and p.returncode != 0:
            h = rest[0]["i"]
            tries[h] = tries.get(h, 0) + 1
            if tries[h] >= 2:
                out[h] = ["CRASH"]
                on_result(h, ["CRASH"], json.dumps({"i": h, "red": ["CRASH"]}))
                rest = rest[1:]
        pending = rest
    return out


if __name__ == "__main__":
    sys.exit(main())
