#!/usr/bin/env python3
"""ablation.py —— 四项消融：去掉某个组件，看哪类问题从"会被发现"变成"静默错误"。

    python3 tools/ablation.py [kg|onto|trivalent|dual|all]   # 结果写 out/ablation.json

  A1 kg        关闭跨会话图谱（不做全局求值）→ X 组结论损失多少
  A2 onto      关闭本体加载期门禁，向事实流注入谓词名/元数/值域错误 → 静默漏报多少
  A3 trivalent 把 undetermined 折叠成"未见异常"（二值）→ 多少会话被误报为干净
  A4 dual      给轻量引擎注入求值缺陷 → 基准标注抓到几个、Soufflé 逐元组比对抓到几个

第五项（去掉字节证据、比较人工复核时间）需要测评人员参与的用户实验，本脚本不做，
论文中只作为待做项声明。

每项消融都与**同一版本**的基线比较（analyze_dir + score），不与历史数字比较。
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from cryptoimpl import analyze as A          # noqa: E402
from cryptoimpl import datalog as D          # noqa: E402
from cryptoimpl import ontology as O         # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
# 2026-11-04：输出路径可由环境变量改写，供 freeze_pipeline 多遍独立求值后表决（见 vote()）
OUT = os.environ.get("ABLATION_OUT") or os.path.join(ROOT, "out", "ablation.json")


def sb_key(sb: dict) -> dict:
    keys = ("tp", "fn", "extra", "absent_violated", "confirmed_missing",
            "confirmed_absent_violated", "weak_missing", "weak_extra")
    return {k: sb[k] for k in keys} | {"global_missed": sb["global_missed"]}


def baseline():
    b = A.analyze_dir(SAMPLES)
    return b, A.score(b)


# ---------------------------------------------------------------- A1 图谱
def a1_kg(b, sb):
    """跨会话规则只在全局图上求值。关掉它 = 每个会话各自孤立求值 global.dl。

    不是简单地"把 X 组结果清空"——那是同义反复。这里在**单会话**事实上跑全局规则，
    证明这些结论在原理上需要多会话对齐，而不是被我们人为关掉的。"""
    rb = A.load_rules()
    per_session = set()
    for r in b["results"]:
        g = A.analyze_global([r], rb)
        per_session |= {f["rule"] for f in g["findings"]}
    full = {f["rule"] for f in b["global"]["findings"]}
    return {"global_rules_expected": sb["global_expected"],
            "with_kg": sorted(full), "per_session_only": sorted(per_session),
            "lost": sorted(full - per_session),
            "global_findings_with_kg": len(b["global"]["findings"]),
            "raw_tuples_with_kg": len(b["global"]["raw"])}


# ---------------------------------------------------------------- 共用：全输出摘要
def full_digest(b) -> str:
    import hashlib
    rows = []
    for r in b["results"]:
        s = r["session"]
        rows += [("f", s, f["rule"], str(f["subject"]), str(f["detail"])) for f in r["findings"]]
        rows += [("w", s, f["rule"], str(f["subject"])) for f in r.get("weaknesses", [])]
        rows += [("c", s, c["rule"], c["reason"]) for c in r.get("confirmed", [])]
        rows += [("u", s, u["scope"], u["reason"])
                 for u in r["undetermined"] + r.get("constant_limits", [])]
        rows += [("n", s, x["scope"], x["reason"]) for x in r.get("not_applicable", [])]
    rows += [("g",) + tuple(map(str, t)) for t in b["global"]["raw"]]
    return hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest()


# ---------------------------------------------------------------- A2 本体门禁
def top_relations(n=8):
    """规则体里被引用最多的抽取层关系（改坏它们影响面最大）。"""
    import re
    import collections
    rb = A.load_rules()
    derived = {r.head.rel for r in rb["local"] + rb["global"]}
    cnt = collections.Counter()
    for r in rb["local"] + rb["global"]:
        for item in r.body:
            if item[0] in ("pos", "neg") and item[1].rel not in derived:
                cnt[item[1].rel] += 1
    return [rel for rel, _ in cnt.most_common(n)]


def corrupt(kind: str, rel: str):
    """返回一个包装后的 extract：只改名为 rel 的事实。"""
    real = A.extract

    def fx(path, registry):
        x = real(path, registry)
        out = []
        for f in x.facts:
            r, tup, ev = f
            if r == rel:
                if kind == "rename":                   # 谓词名拼写错误
                    r = rel + "_"
                elif kind == "arity":                  # 少写一个参数
                    tup = tuple(tup)[:-1]
                elif kind == "domain":                 # 值域越界：整数→字符串，字符串→大写
                    t = list(tup)
                    v = t[-1]
                    t[-1] = str(v) if isinstance(v, int) else str(v).upper() + "_X"
                    tup = tuple(t)
            out.append((r, tup, ev))
        x.facts = out
        return x
    return fx


def a2_onto(b, sb, rels=None, kinds=("rename", "arity", "domain"), done=(), on_row=None):
    """done：已完成的 (relation, corruption)，跳过；on_row：每完成一行回调（用于逐行落盘、断点续跑）。

    2026-11-04：原来 36 个关系 × 3 × 2 = 216 次 analyze_dir 在一个进程里跑完才写盘。lab 上进程偶发段错误，
    11-03/11-04 三次重冻这一项全部无声失败（0 行、27 行、连崩 3 次），旧管线不看返回码，一直没发现。"""
    base_full, base_sb = full_digest(b), sb_key(sb)
    rels = rels or top_relations()
    rows = []
    for rel in rels:
        for kind in kinds:
            if (rel, kind) in done:
                continue
            row = {"relation": rel, "corruption": kind}
            for gate in (True, False):
                A.extract, orig = corrupt(kind, rel), A.extract
                oc, oe = O.Ontology.check_facts, O.Ontology.check_emitted_kinds
                if not gate:
                    O.Ontology.check_facts = lambda self, *a, **k: None
                    O.Ontology.check_emitted_kinds = lambda self, *a, **k: None
                try:
                    bb = A.analyze_dir(SAMPLES)
                finally:
                    A.extract = orig
                    O.Ontology.check_facts, O.Ontology.check_emitted_kinds = oc, oe
                errs = sum(1 for r in bb["results"] if r.get("error"))
                sbb = sb_key(A.score(bb))
                if errs:
                    v = "blocked"                      # 加载期报错，样本判"分析失败"——响亮
                elif sbb != base_sb:
                    v = "caught_by_labels"             # 基准标注发现了
                elif full_digest(bb) != base_full:
                    v = "silent"                       # 结论变了，但没有任何断言发现
                else:
                    v = "no_effect"
                row["gate_on" if gate else "gate_off"] = v
                if gate:
                    row["errors_gate_on"] = errs
            rows.append(row)
            print(f"  {rel:28s} {kind:7s} 门禁开={row['gate_on']:16s} 门禁关={row['gate_off']}",
                  flush=True)
            if on_row:
                on_row(row)
    return rows


# ---------------------------------------------------------------- A3 三值
def a3_trivalent(b):
    """二值系统只有"有告警 / 未见异常"。把 undetermined 折叠掉之后，哪些会话会被报成干净？

    只看**判定性**的不可判定（constant_limits 是常驻能力声明，与样本无关，不计）。
    另单列证书组：C-group 不可判定而无证书告警的会话，在二值系统里就是"证书合规"。"""
    rows = []
    for r in b["results"]:
        if r["findings"] or not r["undetermined"]:
            continue
        rows.append({"session": r["session"],
                     "scopes": sorted({u["scope"] for u in r["undetermined"]}),
                     "reasons": sorted({u["reason"][:40] for u in r["undetermined"]})})
    cert_false = [x for x in rows if "C-group" in x["scopes"]]
    clean_now = sum(1 for r in b["results"] if not r["findings"] and not r["undetermined"])
    return {"sessions_total": len(b["results"]),
            "clean_with_trivalent": clean_now,
            "false_clean_if_binary": len(rows),
            "of_which_cert_group": len(cert_false),
            "sessions": rows}


# ---------------------------------------------------------------- A4 双引擎
# 对 datalog.py 做源码级替换，注入一个求值缺陷，exec 成独立模块，只把它的 Engine
# 换进 analyze——规则解析仍用原版 parse_program，保证两边吃的是同一份规则对象。
BUGS = {
    "neg_ignored": ("if not any(True for _ in self._match(atom, env)):",
                    "if True:",
                    "否定字面量被忽略（恒为真）"),
    "neg_inverted": ("if not any(True for _ in self._match(atom, env)):",
                     "if any(True for _ in self._match(atom, env)):",
                     "否定语义取反"),
    "no_stratify": ("for stratum in stratify(body_rules):",
                    "for stratum in [body_rules]:",
                    "不分层：全部规则在同一轮不动点里求值"),
    "one_iteration": ("            else:\n                raise DatalogError(\"超过最大迭代轮数，可能存在非终止递归\")",
                      "            else:\n                pass",
                      "每层只迭代一轮且不报错（不动点未收敛）"),
    "join_unchecked": ("                        if e[t] != v:\n                            ok = False; break",
                       "                        pass",
                       "重复变量不做相等约束（连接条件失效）"),
    "lt_as_le": ('"<": lambda a, b: a < b,', '"<": lambda a, b: a <= b,',
                 "比较运算 < 实现成 <="),
    # 以下两个只改元组内容、不改"哪条规则开火"，基准标注（按规则 ID 集合计分）原理上看不见
    "head_swap": ("                        tup = tuple(env.get(t, t) if isinstance(t, Var) else t\n"
                  "                                    for t in rule.head.terms)",
                  "                        tup = tuple(env.get(t, t) if isinstance(t, Var) else t\n"
                  "                                    for t in rule.head.terms)\n"
                  "                        if rule.head.rel == 'finding' and len(tup) == 4:\n"
                  "                            tup = (tup[0], tup[1], tup[3], tup[2])",
                  "finding 规则头投影时把 subject 与 detail 两列写反"),
    "undet_dropped": ("                for rule in stratum:\n"
                      "                    for env, support, negs in self._solve(rule.body, 0, {}, [], []):",
                      "                for rule in stratum:\n"
                      "                    if rule.head.rel == 'undetermined' and rule.rid.endswith(('3', '4')):\n"
                      "                        continue\n"
                      "                    for env, support, negs in self._solve(rule.body, 0, {}, [], []):",
                      "编号以 3/4 结尾的 undetermined 规则被跳过（部分边界声明静默丢失）"),
}


def buggy_engine(name: str):
    import types
    src = open(D.__file__, encoding="utf-8").read()
    old, new, _ = BUGS[name]
    if src.count(old) != 1:
        raise RuntimeError(f"{name}：注入锚点出现 {src.count(old)} 次")
    m = types.ModuleType(f"datalog_{name}")
    sys.modules[m.__name__] = m          # dataclass 装饰器要从 sys.modules 里找所属模块
    exec(compile(src.replace(old, new), f"<datalog:{name}>", "exec"), m.__dict__)
    # 规则对象由原版 parse_program 产出，里面的变量是原模块的 Var。新模块重新定义了一个
    # 同名 Var 类，`isinstance(t, Var)` 于是恒假——变量永不绑定、什么都推不出来，六个缺陷
    # 引擎的输出全部为空，"Soufflé 比对差异 = 全部元组数"。那不是检出，是量具坏了
    # （首轮实测）。让新模块沿用原模块的数据类，只替换求值逻辑。
    for cls in ("Var", "Atom", "Rule", "DatalogError"):
        setattr(m, cls, getattr(D, cls))
    m.__dict__.update({c: getattr(D, c) for c in ("Var", "Atom", "Rule", "DatalogError")})
    if name == "one_iteration":
        orig = m.Engine._run_impl_body
        m.Engine._run_impl_body = lambda self, rules, max_iter=100: orig(self, rules, 1)
    return m.Engine


BUG_TIMEOUT_S = 60


def a4_dual(b, sb, only=None):
    import export_souffle as ES
    sdir = os.path.join(ROOT, "out", "souffle", "souffle_output")
    theirs = {rel: ES._read_csv(os.path.join(sdir, f"{rel}.csv")) for rel in ES.OUTPUTS}
    mine0 = ES._ours(b)
    base_same = all(mine0.get(r, set()) == theirs[r] for r in ES.OUTPUTS)
    base_sb = sb_key(sb)
    rows = []
    for name, (_, _, desc) in BUGS.items():
        if only and name not in only:
            continue
        orig = A.Engine
        A.Engine = buggy_engine(name)
        t0 = time.time()
        import signal

        class _TO(BaseException):        # 不是 Exception：analyze_pcap 的 except Exception 不得把超时吞成"单样本失败"后继续
            pass

        def _alarm(*_):
            raise _TO()
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(BUG_TIMEOUT_S)
        try:
            bb = A.analyze_dir(SAMPLES)
            crashed = sum(1 for r in bb["results"] if r.get("error"))
        except _TO:
            # 连接约束一失效，规则体变成笛卡尔积——不是静默错误，而是求值不终止。
            # 这类缺陷会以"超时/资源耗尽"的形式暴露，单列，不算"比对抓到"也不算"漏掉"。
            A.Engine = orig
            signal.alarm(0)
            rows.append({"bug": name, "desc": desc, "timeout_s": BUG_TIMEOUT_S,
                         "outcome": "nonterminating"})
            print(f"  {name:15s} 超过 {BUG_TIMEOUT_S} s 未完成（组合爆炸），单列", flush=True)
            # 2026-11-03：lab 重冻 #2 在这一行之后进程无声消失（无 traceback、后三条缺陷未跑、ablation.json 没写），
            # 而 40 分钟前同一代码在重冻 #1 正常。SIGALRM 在 analyze_dir 深处任意位置打断后解释器状态不可信。
            # 对策：每条缺陷跑完就把部分结果落盘，后面即使死了也不丢；freeze_pipeline 再检查键是否齐全。
            _checkpoint(rows, base_same)
            continue
        except Exception as e:
            bb, crashed = None, f"{type(e).__name__}: {str(e)[:200]}"
        finally:
            signal.alarm(0)
            A.Engine = orig
        if bb is None:
            # 2026-11-04：原来这里既不打印也不记异常——11-04 重冻 join_unchecked 落到这里，日志里整行消失。
            rows.append({"bug": name, "desc": desc, "labels": "crash", "souffle": "crash", "error": crashed})
            print(f"  {name:15s} 异常：{crashed}", flush=True)
            _checkpoint(rows, base_same)
            continue
        mine = ES._ours(bb)
        diff = {r: len(mine.get(r, set()) ^ theirs[r]) for r in ES.OUTPUTS}
        n_out = sum(len(v) for v in mine.values())
        # 量具自检：缺陷引擎若一条结论都产不出来，说明注入把引擎整个弄坏了（或量具本身坏了），
        # 这种"全部不一致"不能算作双引擎检出了这个缺陷
        if n_out == 0:
            rows.append({"bug": name, "desc": desc, "degenerate": True})
            print(f"  {name:15s} ⚠ 缺陷引擎零输出——量具退化，不计入", flush=True)
            continue
        row = {"bug": name, "desc": desc,
               "labels_catch": sb_key(A.score(bb)) != base_sb,
               "souffle_catch": any(diff.values()),
               "souffle_diff_by_relation": {k: v for k, v in diff.items() if v},
               "sessions_errored": crashed, "elapsed_s": round(time.time() - t0, 1)}
        rows.append(row)
        print(f"  {name:15s} 标注发现={row['labels_catch']!s:5s} Soufflé 比对发现={row['souffle_catch']!s:5s}"
              f" {row['souffle_diff_by_relation']}", flush=True)
        _checkpoint(rows, base_same)
    return {"baseline_identical_to_souffle": base_same, "bugs": rows}


def _checkpoint(rows, base_same):
    """A4 每条缺陷跑完就把部分结果合并写进 out/ablation.json（按缺陷名合并，与 main 的分批逻辑一致），标 partial。"""
    out = OUT
    res = json.load(open(out, encoding="utf-8")) if os.path.exists(out) else {}
    prev = {x["bug"]: x for x in res.get("A4_dual", {}).get("bugs", [])}
    prev.update({x["bug"]: x for x in rows})
    res["A4_dual"] = {"baseline_identical_to_souffle": base_same,
                      "bugs": [prev[k] for k in BUGS if k in prev], "partial": True}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(res, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- 多遍表决（2026-11-04）
def vote(argv) -> int:
    """python3 tools/ablation.py vote [--rels a,b,c] 文件...

    每个文件是一遍独立进程的结果（ABLATION_OUT 指定，可只含部分键）。逐项表决：
    _baseline、A1_kg、A3_trivalent 整体；A4 按缺陷名（忽略 elapsed_s）；A2 按 (关系, 注入类型)
    比 gate_on/gate_off/errors_gate_on。某项得到 2 票即定；全部定了才写 OUT 并返回 0，
    否则逐行打印 NEED <ablation.py 参数>，返回 3，由调用方补跑一遍再表决。"""
    rels = []
    if argv[:1] == ["--rels"]:
        rels, argv = [r for r in argv[1].split(",") if r], argv[2:]
    docs = [json.load(open(p, encoding="utf-8")) for p in argv if os.path.exists(p)]
    canon = lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False)
    won, need, split = {}, [], []

    def pick(key, cands):
        c = {}
        for x in cands:
            c.setdefault(canon(x[0]), []).append(x[1])
        for k, v in c.items():
            if len(v) >= 2:
                if len(c) > 1:
                    split.append(key)
                return v[0]
        if len(c) > 1:
            split.append(key)
        return None

    for key in ("_baseline", "A1_kg", "A3_trivalent"):
        won[key] = pick(key, [(d[key], d[key]) for d in docs if key in d])
    for name, need_arg in (("A1_kg", "kg"), ("A3_trivalent", "trivalent")):
        if won[name] is None:
            need.append(need_arg)
    bugs, nb = [], []
    for name in BUGS:
        rows = [x for d in docs for x in d.get("A4_dual", {}).get("bugs", []) if x["bug"] == name]
        w = pick("A4:" + name, [({k: v for k, v in x.items() if k != "elapsed_s"}, x) for x in rows])
        (bugs.append(w) if w else nb.append(name))
    bis = pick("A4:baseline", [(d["A4_dual"]["baseline_identical_to_souffle"],) * 2 for d in docs if "A4_dual" in d])
    if nb or bis is None:
        need.append("dual:" + ",".join(nb or BUGS))
    a2, nr = [], set()
    for rel in rels:
        for kind in ("rename", "arity", "domain"):
            rows = [x for d in docs for x in d.get("A2_onto", []) if (x["relation"], x["corruption"]) == (rel, kind)]
            w = pick(f"A2:{rel}/{kind}", [({k: x.get(k) for k in ("gate_on", "gate_off", "errors_gate_on")}, x)
                                          for x in rows])
            (a2.append(w) if w else nr.add(rel))
    if nr:
        need.append("onto:#" + ",".join(r for r in rels if r in nr))
    if won["_baseline"] is None:
        need.append("kg")
    print(f"表决：{len(docs)} 个文件；两遍不一致的项 {len(split)} 个：{split[:20]}")
    if need:
        for n in dict.fromkeys(need):
            print("NEED", n)
        return 3
    res = {"_baseline": won["_baseline"], "A1_kg": won["A1_kg"], "A3_trivalent": won["A3_trivalent"],
           "A4_dual": {"baseline_identical_to_souffle": bis, "bugs": bugs, "partial": False},
           "_vote": {"files": [os.path.basename(p) for p in argv], "split_items": split}}
    if rels:
        res["A2_onto"] = a2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(res, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"→ {OUT}（A2 {len(a2)} 行，A4 {len(bugs)} 条）")
    return 0


# ---------------------------------------------------------------- 入口
def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which == "vote":
        return vote(sys.argv[2:])
    out = OUT
    res = json.load(open(out, encoding="utf-8")) if os.path.exists(out) else {}
    b, sb = baseline()
    # 2026-11-04：基线必须与 ground truth 一致（同 mutation_score），否则所有消融结论都是对着坏基线比的
    off = {k: v for k, v in sb_key(sb).items() if k != "tp" and v}
    if off:
        print(f"基线与期望结论不一致，拒绝计算：{off}")
        return 2
    res["_baseline"] = {"sessions": len(b["results"]), "tp": sb["tp"], "fn": sb["fn"],
                        "extra": sb["extra"], "recall": sb["recall"],
                        "global_detected": sb["global_detected"]}
    if which in ("kg", "all"):
        print("[A1 图谱]"); res["A1_kg"] = a1_kg(b, sb); print(" ", {k: v for k, v in res["A1_kg"].items()})
    if which in ("trivalent", "all"):
        print("[A3 三值]"); r = a3_trivalent(b); res["A3_trivalent"] = r
        print(f"  二值下误报为干净 {r['false_clean_if_binary']} 个会话（证书组 {r['of_which_cert_group']}）"
              f"；三值下干净 {r['clean_with_trivalent']} / {r['sessions_total']}")
    if which.startswith("onto"):
        # onto:<关系序号起>:<止>  便于在 180 s 上限内分批跑
        # onto:<lo>:<hi> 取区间；onto:@i,j,k 取指定序号（分层抽样：头/中/尾各 8 个）
        allr = top_relations(1000)
        spec = which.split(":", 1)[1] if ":" in which else "0:8"
        if spec.startswith("@"):
            rels = [allr[int(i)] for i in spec[1:].split(",")]
        elif spec.startswith("#"):
            # 按关系名指定：新增谓词会改变按引用次数的排名，按序号选会悄悄换掉抽样对象
            rels = [r for r in spec[1:].split(",") if r in allr]
        else:
            lo, hi = spec.split(":")
            rels = allr[int(lo):int(hi)]
        print(f"[A2 本体门禁] {rels}")
        res.setdefault("A2_onto", [])
        done = {(x["relation"], x["corruption"]) for x in res["A2_onto"]}
        def _save(row):                     # 逐行落盘：进程被杀后重跑同一命令只补缺的
            res["A2_onto"].append(row)
            json.dump(res, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        a2_onto(b, sb, rels, done=done, on_row=_save)
    if which in ("dual", "all") or which.startswith("dual:"):
        only = which.split(":", 1)[1].split(",") if ":" in which else None
        print("[A4 双引擎]")
        r = a4_dual(b, sb, only)
        prev = {x["bug"]: x for x in res.get("A4_dual", {}).get("bugs", [])}
        prev.update({x["bug"]: x for x in r["bugs"]})           # 分批跑：按缺陷名合并
        r["bugs"] = [prev[k] for k in BUGS if k in prev]
        r["partial"] = False
        if os.path.exists(out):                       # 取回 _checkpoint 期间写入的其它键
            res = {**json.load(open(out, encoding="utf-8")), **{k: v for k, v in res.items() if k != "A4_dual"}}
        res["A4_dual"] = r
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(res, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"→ {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
