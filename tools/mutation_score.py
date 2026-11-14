#!/usr/bin/env python3
"""mutation_score.py —— 判据变异得分：把规则改坏一处，门禁能不能发现。

    python3 tools/mutation_score.py [--limit N] [--out out/mutation_score.json]

"182 项门禁全过"是一句不可证伪的话；这个脚本把它变成一个可测量、也可能不好看的数。

做法：对 rules/*.dl 逐条语句施加变异算子，每个变异体在仓库的**临时副本**上
（真仓库一个字节都不动）跑完整的 analyze_dir + score，与未变异基线逐样本比对。

  killed_load   加载期门禁拒绝（本体元数/类型、变量安全性、分层、条款溯源……）
  killed_score  基准判定变了（任一样本的 finding / weakness / confirmed 集合，
                或检出率、标注外命中、expected_absent/confirmed 任一计数）
  survived      以上都没变——这条变异没有任何门禁守着

survived 不等于 bug：可能是语义等价变异（例如删掉一个被别的字面量蕴含的条件），
也可能是真的没人守。脚本只负责把它们列出来，逐条裁定是人的事。

变异算子（对每条 %@ 标注的语句）：
  DEL   删除整条语句
  DROP  删除规则体中的一个正字面量（逐个）
  NEG   把一个否定字面量 !p(...) 改成 p(...)
  CONST 把规则体里的一个字符串常量换成 "__MUT__"
  INT   把规则体里的一个整数常量 +1

范围声明：只变异规则文件。本体、条款库、参数封闭集的变异不在本脚本内
（本体门禁另有 T9，条款溯源另有 T20 的 28 项变异）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE_FILES = ("rules.dl", "gm.dl", "pki.dl", "global.dl")


# ---------------------------------------------------------------- 语句切分与变异

def statements(text: str):
    """产出 (起始行, 结束行, 规则 ID, 语句原文)。与 datalog.parse_program 的切分一致。"""
    lines = text.splitlines(keepends=True)
    pending, ann, start, buf = None, None, None, []
    for i, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith("%@"):
            pending, ann = s[2:].strip(), i
            continue
        code = _strip_comment(raw)
        if not code.strip():
            if buf:
                buf.append(raw)
            continue
        if start is None:
            start = i
        buf.append(raw)
        if code.strip().endswith("."):
            # ann：该语句的 %@ 标注行。DEL 必须连标注一起删——只删语句会让标注
            # 挂到下一条语句上，被"规则头 ID 与标注不符"的门禁拦下，
            # 那算的是标注错位而不是"删掉这条规则被发现了"，会虚增得分。
            yield (ann if ann is not None else start), start, i, pending, "".join(buf)
            pending, ann, start, buf = None, None, None, []


def _strip_comment(line: str) -> str:
    out, q = [], False
    for ch in line:
        if ch == '"':
            q = not q
        if ch == "%" and not q:
            break
        out.append(ch)
    return "".join(out)


def split_body(body: str) -> list:
    """按顶层逗号切规则体（括号与引号内的逗号不切）。"""
    parts, depth, q, cur = [], 0, False, ""
    for ch in body:
        if ch == '"':
            q = not q
        elif not q and ch == "(":
            depth += 1
        elif not q and ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def mutants_of(stmt: str):
    code = " ".join(_strip_comment(l) for l in stmt.splitlines()).strip()
    if ":-" not in code:
        yield "DEL", "", "删除事实语句"
        return
    head, body = code.split(":-", 1)
    body = body.rstrip().rstrip(".")
    lits = split_body(body)
    yield "DEL", "", "删除整条规则"
    for i, lit in enumerate(lits):
        rest = lits[:i] + lits[i + 1:]
        if not lit.startswith("!") and rest:
            yield "DROP", f"{head}:- {', '.join(rest)}.\n", f"删除字面量 {lit[:40]}"
        if lit.startswith("!"):
            flipped = lits[:i] + [lit[1:].strip()] + lits[i + 1:]
            yield "NEG", f"{head}:- {', '.join(flipped)}.\n", f"去掉否定 {lit[:40]}"
    for m in re.finditer(r'"[^"]*"', body):
        nb = body[:m.start()] + '"__MUT__"' + body[m.end():]
        yield "CONST", f"{head}:- {nb}.\n", f"常量 {m.group(0)[:30]} → \"__MUT__\""
    for m in re.finditer(r"(?<![\w\"])(\d+)(?![\w\"])", body):
        nb = body[:m.start()] + str(int(m.group(1)) + 1) + body[m.end():]
        yield "INT", f"{head}:- {nb}.\n", f"整数 {m.group(1)} → {int(m.group(1)) + 1}"


def all_mutants():
    out = []
    for fn in RULE_FILES:
        text = open(os.path.join(ROOT, "rules", fn), encoding="utf-8").read()
        lines = text.splitlines(keepends=True)
        for a0, s, e, rid, stmt in statements(text):
            for op, repl, desc in mutants_of(stmt):
                cut = a0 if op == "DEL" else s
                new = "".join(lines[:cut]) + repl + "".join(lines[e + 1:])
                out.append({"file": fn, "rule": rid or f"L{s + 1}", "op": op,
                            "desc": desc, "text": new})
    return out


# ---------------------------------------------------------------- 在临时副本里求值

WORKER = r"""
import sys, json, os, hashlib
root = sys.argv[1]
sys.path.insert(0, root)
from cryptoimpl import analyze as A
def sig(is_base=False):
    try:
        b = A.analyze_dir(os.path.join(root, "samples"))
    except Exception as e:
        return {"load": type(e).__name__ + ": " + str(e)[:120]}
    bad = [r["session"] for r in b["results"] if r.get("error")]
    if is_base and bad:                        # 只查基线：坏基线上的比较没有意义（副本缺依赖等），直接中止
                                               # 变异体自身引起的样本异常仍按原口径落在 killed_score
        return {"load": "副本中样本分析失败：" + ",".join(bad[:3])}
    sb = A.score(b)
    per = []
    for r in b["results"]:
        per.append([r["session"], sorted({f["rule"] for f in r["findings"]}),
                    sorted({f["rule"] for f in r.get("weaknesses", [])}),
                    sorted({c["rule"] for c in r.get("confirmed", [])})])
    g = sorted({f["rule"] for f in b["global"]["findings"]})
    keys = ("tp","fn","extra","absent_violated","confirmed_missing",
            "confirmed_absent_violated","weak_missing","weak_extra")
    # K2：与 tools/regress.py 的 snapshot 同口径的六类全输出（含 undetermined / not_applicable /
    # 常驻能力声明 / global.raw 与 subject/detail）。K1 只看规则 ID 集合，U 组规则只产出
    # undetermined/not_applicable，于是在 K1 下几乎全部"存活"——那是比对盲区，不是门禁缺口。
    full = {"f": [], "w": [], "c": [], "u": [], "n": []}
    for r in b["results"]:
        s = r["session"]
        full["f"] += [[s, f["rule"], f.get("subject",""), f.get("detail","")] for f in r["findings"]]
        full["w"] += [[s, f["rule"], f.get("subject",""), f.get("detail","")] for f in r.get("weaknesses",[])]
        full["c"] += [[s, c["rule"], c.get("reason","")] for c in r.get("confirmed",[])]
        full["u"] += [[s, u.get("scope",""), u.get("reason","")]
                      for u in r.get("undetermined",[]) + r.get("constant_limits",[])]
        full["n"] += [[s, x.get("scope",""), x.get("reason","")] for x in r.get("not_applicable",[])]
    full = {k: sorted(map(json.dumps, v)) for k, v in full.items()}
    full["g"] = sorted(json.dumps(list(x)) for x in b["global"]["raw"])
    return {"counts": {k: sb[k] for k in keys}, "global": g,
            "digest": hashlib.sha256(json.dumps([per, g]).encode()).hexdigest(),
            "full": hashlib.sha256(json.dumps(full, sort_keys=True).encode()).hexdigest()}
for line in sys.stdin:
    job = json.loads(line)
    if job.get("file"):
        with open(os.path.join(root, "rules", job["file"]), "w", encoding="utf-8") as f:
            f.write(job["text"])
    out = sig(job.get("i") == -1)
    if job.get("file"):
        with open(os.path.join(root, "rules", job["file"]), "w", encoding="utf-8") as f:
            f.write(job["orig"])
    print(json.dumps({"i": job["i"], **out}), flush=True)
"""


def make_copy() -> str:
    tmp = tempfile.mkdtemp(prefix="mutscore_")
    for d in ("cryptoimpl", "rules", "ontology", "data", "samples"):
        shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d),
                        ignore=shutil.ignore_patterns("__pycache__", "_archive"))
    # 2026-10-03：判定链（cryptoimpl/hssig.py 握手验签）引用 tools/msverify 的纯 Python SM2/SM3。
    # 首次重冻漏拷，副本里全部 TLCP 会话"分析失败"，变异对着一份坏基线比较，K1 虚高到 100%。
    shutil.copytree(os.path.join(ROOT, "tools", "msverify"), os.path.join(tmp, "tools", "msverify"),
                    ignore=shutil.ignore_patterns("__pycache__", "remote"), dirs_exist_ok=True)
    return tmp


def run_jobs(tmp: str, jobs: list) -> dict:
    """单个常驻 worker 顺序处理；worker 意外退出（沙箱偶发段错误）则从断点重启，
    崩溃的那一个重试一次，仍崩则记为 crash（不计入得分）。"""
    done, tries = {}, {}
    pending = list(jobs)
    while pending:
        p = subprocess.Popen([sys.executable, "-c", WORKER, tmp], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        feed = "".join(json.dumps(j) + "\n" for j in pending)
        out, _ = p.communicate(feed)
        for line in out.splitlines():
            r = json.loads(line)
            done[r["i"]] = r
        # 恢复副本里可能被改坏的规则文件
        for fn in RULE_FILES:
            shutil.copy(os.path.join(ROOT, "rules", fn), os.path.join(tmp, "rules", fn))
        rest = [j for j in pending if j["i"] not in done]
        if rest and p.returncode != 0:
            head = rest[0]["i"]
            tries[head] = tries.get(head, 0) + 1
            if tries[head] >= 2:
                done[head] = {"i": head, "crash": True}
                rest = rest[1:]
        pending = rest
    return done


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="随机抽样 N 个变异体（0 = 全部）")
    ap.add_argument("--seed", type=int, default=20260929)
    ap.add_argument("--out", default=os.path.join(ROOT, "out", "mutation_score.json"))
    ap.add_argument("--shard", default="", help="k/n：只跑第 k 片（共 n 片），便于分批/并行")
    ap.add_argument("--merge", nargs="+", default=None,
                    help="合并若干分片结果 JSON 后退出（同一 idx 以后出现者为准）")
    ap.add_argument("--gates", nargs="*", default=[], help="合并时并入 mutation_gates.py 的 jsonl 结果")
    ap.add_argument("--only-survivors", default="", help="只重跑某次结果里的存活者")
    ap.add_argument("--baseline-runs", type=int, default=3, help="基线独立求值次数，取严格多数（2026-11-04）")
    a = ap.parse_args()

    if a.merge:
        return merge(a.merge, a.out, a.gates)

    muts = all_mutants()
    for i, m in enumerate(muts):
        m["idx"] = i                       # 全局编号：分片与合并的对账依据
    if a.limit and a.limit < len(muts):
        muts = random.Random(a.seed).sample(muts, a.limit)
    if a.only_survivors:
        keep = {r["idx"] for r in json.load(open(a.only_survivors, encoding="utf-8"))["survivors"]}
        muts = [m for m in muts if m["idx"] in keep]
    if a.shard:
        k, n = map(int, a.shard.split("/"))
        muts = [m for m in muts if m["idx"] % n == k]
    origs = {fn: open(os.path.join(ROOT, "rules", fn), encoding="utf-8").read() for fn in RULE_FILES}

    t0 = time.time()
    tmp = make_copy()
    try:
        # 2026-11-04：基线多次表决。lab 上同一输入偶发算出不同结论（修订记录第 15 步）；
        # 单次基线若恰好出错，要么整片返回 2，要么（静默差异）把整片变异体判成 killed_*。
        # 每次基线用新的 worker 进程（独立解释器），取严格多数；没有多数就拒绝计算。
        # 有少数派时最多追加到 baseline_runs+2 次，仍须严格过半（崩溃与加载失败也算在分母里）。
        votes = [run_jobs(tmp, [{"i": -1}])[-1] for _ in range(max(1, a.baseline_runs))]
        while True:
            tally_b = {}
            for v in votes:
                tally_b.setdefault(_sig(v), []).append(v)
            top_sig, top = max(tally_b.items(), key=lambda kv: len(kv[1]))
            ok = len(top) * 2 > len(votes) and top_sig[0] == "ok"
            if ok or len(votes) >= max(1, a.baseline_runs) + 2:
                break
            votes.append(run_jobs(tmp, [{"i": -1}])[-1])
        if not ok:
            print(f"基线 {len(votes)} 次无可用多数：{[_sig(v)[:2] for v in votes]}")
            return 2
        base = top[0]
        base_info = {"runs": len(votes), "agree": len(top), "digest": base["digest"], "full": base["full"],
                     "minority": [list(_sig(v)[:2]) for v in votes if _sig(v) != top_sig]}
        if base_info["minority"]:
            print(f"⚠ 基线 {len(votes)} 次中 {len(votes) - len(top)} 次与多数不同：{base_info['minority']}")
        # 基线必须与 ground truth 完全一致，否则"变异体的判定变了"无从谈起。
        # 2026-10-03 前只查 load/crash：副本缺依赖时基线 fn>0 照样被当成有效基线。
        off = {k: v for k, v in base["counts"].items() if k != "tp" and v}
        if off:
            print(f"基线与期望结论不一致，拒绝计算变异得分：{off}")
            return 2
        jobs = [{"i": i, "file": m["file"], "text": m["text"], "orig": origs[m["file"]]}
                for i, m in enumerate(muts)]
        res = run_jobs(tmp, jobs)
        # 2026-11-04：复核。偶发异常只会让结果"与基线不同"（被误判为 killed_*），不会让它恰好等于基线，
        # 所以只复核被杀的：在新 worker 里再算一次，签名相同才采信；不同则继续独立求值，
        # 直到某个签名得 2 票（崩溃不算票，总计最多 5 次），仍不够记为 unstable（与 crash 一样不进分母）。
        verdict = {i: _classify(res[i], base) for i in res}
        recheck = [j for j in jobs if verdict[j["i"]].startswith("killed")]
        res2 = run_jobs(tmp, recheck) if recheck else {}
        mism = [j for j in recheck if _sig(res2[j["i"]]) != _sig(res[j["i"]])]
        # 两次不同者继续追加独立求值，直到某个非崩溃签名得到 2 票；崩溃不算票；总次数上限 5。
        runs = {j["i"]: [res[j["i"]], res2[j["i"]]] for j in mism}
        todo = list(mism)
        for _ in range(3):
            if not todo:
                break
            more = run_jobs(tmp, todo)
            for j in todo:
                runs[j["i"]].append(more[j["i"]])
            todo = [j for j in todo if not _two_votes(runs[j["i"]])]
        unstable = 0
        for j in mism:
            i = j["i"]
            w = _two_votes(runs[i])
            if w:
                res[i] = w
            else:
                res[i] = {"i": i, "unstable": True, "runs": [list(_sig(r)[:2]) for r in runs[i]]}
                unstable += 1
        base_info.update({"rechecked": len(recheck), "recheck_mismatch": len(mism), "unstable": unstable})
        if mism:
            print(f"⚠ 复核 {len(recheck)} 个被杀变异体，{len(mism)} 个两次结果不同（追加求值后仍无 2 票、记 unstable 的 {unstable} 个）")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    rows, tally = [], {}
    for i, m in enumerate(muts):
        r = res[i]
        k = _classify(r, base)
        rows.append({k2: m[k2] for k2 in ("idx", "file", "rule", "op", "desc")} | {"result": k,
                    "load_error": r.get("load", "")} | ({"runs": r["runs"]} if r.get("unstable") else {}))
    summary = summarize(rows, time.time() - t0, a)
    summary["baseline"] = base_info
    write_and_print(summary, rows, a.out)
    return 0


def _sig(r) -> tuple:
    """一次求值结果的签名：用于基线表决与复核比对。"""
    if r.get("crash"):
        return ("crash", "")
    if r.get("unstable"):
        return ("unstable", "")
    if "load" in r:
        return ("load", r["load"])
    return ("ok", r["digest"], r["full"], json.dumps(r["counts"], sort_keys=True))


def _two_votes(runs):
    """返回得到至少 2 票的非崩溃结果（有则唯一取先到者），否则 None。"""
    c = {}
    for r in runs:
        s = _sig(r)
        if s[0] in ("crash", "unstable"):
            continue
        c.setdefault(s, []).append(r)
        if len(c[s]) >= 2:
            return c[s][0]
    return None


def _classify(r, base) -> str:
    if r.get("crash"):
        return "crash"
    if r.get("unstable"):
        return "unstable"
    if "load" in r:
        return "killed_load"
    if r["digest"] != base["digest"] or r["counts"] != base["counts"]:
        return "killed_score"          # K1：基准标注判定变了（verify.py 会红）
    if r["full"] != base["full"]:
        return "killed_regress"        # K2：只有 regress 全输出比对能发现（verify.py 不会红）
    return "survived"


def summarize(rows, elapsed, a=None):
    tally = {}
    for r in rows:
        tally.setdefault(r["op"], {}).setdefault(r["result"], 0)
        tally[r["op"]][r["result"]] += 1
    n = sum(1 for r in rows if r["result"] not in ("crash", "unstable"))
    cnt = lambda k: sum(1 for r in rows if r["result"] == k)
    k1 = cnt("killed_load") + cnt("killed_score") + cnt("killed_gate")
    k2 = k1 + cnt("killed_regress")
    return {"mutants": len(rows), "evaluated": n, "killed": k2,
            "killed_load": cnt("killed_load"), "killed_score": cnt("killed_score"),
            "killed_regress": cnt("killed_regress"), "killed_gate": cnt("killed_gate"),
            "survived": cnt("survived"), "crash": cnt("crash"), "unstable": cnt("unstable"),
            # 两个得分分开报，绝不合并：
            #   K1 = verify.py 门禁（加载期 + 基准标注）会发现的比例
            #   K2 = 再加上 regress.py 全输出比对（只说"变了"，不说"对不对"）
            "score_k1_gates": round(k1 / n, 4) if n else 0.0,
            "score_k2_with_regress": round(k2 / n, 4) if n else 0.0,
            "by_operator": tally,
            "elapsed_s": round(elapsed, 1),
            "sampled": bool(a and a.limit), "seed": a.seed if a else None}


def rules_digest() -> str:
    """得分的有效性取决于**规则 + 基准**两样：规则定变异全集，基准定谁能杀掉变异体。

    首版只摘规则文本——于是补了 6 个样本、得分已经变了，T26 仍报"新鲜"（2026-09-29 实测）。
    现在同时摘 ground_truth.json 与全部样本 pcap 的内容。"""
    h = hashlib.sha256()
    for fn in RULE_FILES:
        h.update(open(os.path.join(ROOT, "rules", fn), "rb").read().replace(b"\r\n", b"\n"))
    sd = os.path.join(ROOT, "samples")
    h.update(open(os.path.join(sd, "ground_truth.json"), "rb").read().replace(b"\r\n", b"\n"))
    for f in sorted(os.listdir(sd)):
        if f.endswith(".pcap"):
            h.update(f.encode() + b"\0" + hashlib.sha256(open(os.path.join(sd, f), "rb").read()).digest())
    return h.hexdigest()


def write_and_print(summary, rows, out):
    summary["rules_digest"] = rules_digest()
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "survivors": [r for r in rows if r["result"] == "survived"],
                   "all": rows}, f, ensure_ascii=False, indent=2)
    s = summary
    print(f"变异体 {s['mutants']}（有效 {s['evaluated']}，崩溃 {s['crash']}，不稳定 {s.get('unstable', 0)}），用时 {s['elapsed_s']} s")
    print(f"加载期 {s['killed_load']} + 基准判定 {s['killed_score']} + 合成输入门禁 {s.get('killed_gate', 0)}"
          f" + 仅回归比对 {s['killed_regress']}，"
          f"存活 {s['survived']}")
    print(f"K1 门禁变异得分 {s['score_k1_gates']:.1%}；K2 含回归比对 {s['score_k2_with_regress']:.1%}")
    for op, t in sorted(s["by_operator"].items()):
        print(f"  {op:6s} " + "  ".join(f"{k}={v}" for k, v in sorted(t.items())))
    print(f"存活清单与逐条结果：{out}")


def merge(paths, out, gates=()) -> int:
    rows, el, bases, rc = {}, 0.0, {}, 0
    rech = {"rechecked": 0, "recheck_mismatch": 0, "unstable": 0, "baseline_minority": 0}
    for p in paths:
        d = json.load(open(p, encoding="utf-8"))
        el += d["summary"]["elapsed_s"]
        b = d["summary"].get("baseline")
        if b:
            bases.setdefault((b.get("digest"), b.get("full")), []).append(os.path.basename(p))
            for k in ("rechecked", "recheck_mismatch", "unstable"):
                rech[k] += b.get(k, 0)
            rech["baseline_minority"] += len(b.get("minority", []))
        for r in d["all"]:
            rows[r["idx"]] = r
    # 2026-11-04：各分片的基线是各自独立求出的，必须完全相同——否则说明某片的基线本身算错了。
    if len(bases) > 1:
        print(f"⚠ 各分片基线摘要不一致，合并结果不可用（返回 1）：{ {k[0][:12] + '/' + k[1][:12]: v for k, v in bases.items()} }")
        rc = 1
    # 同一 idx 的门禁结果以最后一行为准（mutation_gates.py 复核后会追加带 runs 的终判行）
    glast = {}
    for gp in gates:
        for line in open(gp, encoding="utf-8"):
            if line.strip():
                g = json.loads(line)
                glast[g["i"]] = g
    for i, g in glast.items():
        r = rows.get(i)
        if r and g["red"] and g["red"] != ["CRASH"] and r["result"] in ("survived", "killed_regress"):
            r["result"] = "killed_gate"
            r["gates_red"] = g["red"]
    expect = len(all_mutants())
    rows = [rows[i] for i in sorted(rows)]
    if len(rows) != expect:
        print(f"⚠ 合并后 {len(rows)} 个，全集应为 {expect} 个——有分片缺失")
        rc = 1
    s = summarize(rows, el)
    s["baseline"] = {"shards_agree": len(bases) == 1, "digest": next(iter(bases))[0] if len(bases) == 1 else None,
                     "full": next(iter(bases))[1] if len(bases) == 1 else None,
                     "shards_with_baseline": sum(len(v) for v in bases.values()), **rech}
    write_and_print(s, rows, out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
