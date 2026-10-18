#!/usr/bin/env python3
"""export_souffle.py — 导出 Soufflé 可直接执行的程序与事实，并做双引擎比对。

为什么要有这一步
----------------
演示用的自研求值器保证了"零依赖、开箱即跑"，但生产版本的主引擎应当是
Soufflé（编译到 C++，百万级事实亚秒收敛）。二者必须语义等价，否则
"演示里是对的，上生产就变了"。因此：

  1. `.decl` 的类型直接由 **本体** 推出（number / symbol），不手写；
  2. 规则文本按 Soufflé 语法做注释风格转换后原样输出——规则逻辑不重写，
     两个引擎跑的是同一套规则；
  3. 事实以 TSV 落盘，单会话与跨会话规则合并在一个程序里求值。

最后一点是有意为之：单会话规则的每条体部都以会话变量 S 连接，
所以把全体会话的事实并在一起求值，结果与逐会话求值完全一致。
这让"本地规则 + 全局规则"可以是同一个 Soufflé 程序。

本机若装有 souffle，脚本会实际跑一遍并与自研引擎逐条比对 finding 关系；
若没有，则退化为导出自洽性校验（.decl 元数与事实列数一致），
并打印在有 Soufflé 的机器上复现的命令。

跨机器工作流（例如 Windows 上跑分析、Kali 虚拟机里跑 Soufflé）：

    # 机器 A（有本项目）
    python3 tools/export_souffle.py            # 产出 out/souffle/
    # 机器 B（有 souffle），把 out/souffle/ 拷过去
    souffle -F facts -D out cryptoimpl.dl
    # 把 out/*.csv 拷回机器 A
    python3 tools/export_souffle.py --compare path/to/souffle_out
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from cryptoimpl import ontology as onto_mod
from cryptoimpl.analyze import analyze_dir, load_rules
from cryptoimpl.oracle import registry as oracle_registry

# M5/G22 共用的验签预言机：按环境变量注册（未设置就静默跳过，不是报错）。
# 不这样做的话，即使调用方已经配置好 `CRYPTOIMPL_ORACLE_*_HOST`，导出与
# 双引擎比对用的都是"没有任何预言机跑过"的事实集，`cert_sig_oracle` 这张
# 新事实表在两边都是空的——比对全绿，但绿得没有意义（见 registry.py 里
# `register_all_from_env` 的说明）。
oracle_registry.register_all_from_env()

OUT = os.path.join(ROOT, "out", "souffle")
FACTS = os.path.join(OUT, "facts")

# ⚠ 由规则推导出的关系**一律不得作为 .input**。
#
# 这个集合原先是手工维护的硬编码列表，A-P1 新增 `cert_enc_usage` /
# `cert_eku_server_ok` 两个中间视图时没有同步更新，于是它们同时被声明成
# `.input` 和被规则推导。当时两个 .facts 文件恰好是空的，结果没错——
# **但这是运气，不是正确性**：只要我们的引擎哪天往那里写了非空内容，
# Soufflé 就会被我们自己的答案预置，双引擎比对当场变成自我确认，
# 而且全绿。典型的"门禁看起来在工作、其实没在工作"。
#
# 改为从本体的 `kind` 推导。本体是可执行契约，这种表不该靠人记。
def derived_relations(onto) -> set:
    return {p.name for p in onto.predicates.values() if p.kind == "derived"}


OUTPUTS = ["finding", "undetermined", "not_applicable", "global_finding",
           "confirmed", "weakness"]


def to_souffle_syntax(src: str) -> str:
    """把我们的注释风格转成 Soufflé 的。规则本体一个字不改。"""
    lines = []
    for raw in src.splitlines():
        s = raw.strip()
        if s.startswith("%@"):
            lines.append("// rule-id: " + s[2:].strip())
        elif s.startswith("%"):
            lines.append("//" + s[1:])
        elif "%" in raw and '"' not in raw:
            code, _, cmt = raw.partition("%")
            lines.append(code.rstrip() + ("   // " + cmt.strip() if cmt.strip() else ""))
        else:
            lines.append(raw)
    return "\n".join(lines)


def _read_csv(path: str) -> set:
    """读 Soufflé 的输出（默认是 TSV，扩展名却叫 .csv）。"""
    rows = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            rows.add(tuple(line.split("\t")))
    return rows


def _ours(b: dict) -> dict:
    """把自研引擎的结论整理成与 Soufflé 输出同构的元组集合。"""
    out = {
        "finding": {(f["session"], f["rule"], str(f["subject"]), str(f["detail"]))
                    for r in b["results"] for f in r["findings"]},
        "undetermined": {(r["session"], u["scope"], u["reason"])
                         for r in b["results"]
                         for u in (r["undetermined"] + r.get("constant_limits", []))},
        "not_applicable": {(r["session"], u["scope"], u["reason"])
                           for r in b["results"] for u in r.get("not_applicable", [])},
        "global_finding": set(),
        # 阴性结论也必须参与双引擎比对：它是"规则前提链可达"的正面证据，
        # 若只比 finding，V 规则在另一个引擎上集体失效也看不出来。
        "confirmed": {(r["session"], c["rule"], c["reason"])
                      for r in b["results"] for c in r.get("confirmed", [])},
        # 合规但弱同理。它与 finding 元数相同、语义正交，若漏掉这一类，
        # "G15/G16 在 Soufflé 上根本没点亮"这种失效不会被任何比对发现。
        "weakness": {(f["session"], f["rule"], str(f["subject"]), str(f["detail"]))
                     for r in b["results"] for f in r.get("weaknesses", [])},
    }
    # 跨会话结论在报告里按 (规则, 主键) 聚合过，但比对必须用 **未聚合的原始元组**：
    # 按"会话 × 取值"反推会得到笛卡尔积，凭空造出根本不存在的差异。
    for t in b.get("global", {}).get("raw", []):
        out["global_finding"].add(tuple(str(v) for v in t))
    return out


def compare(souffle_dir: str) -> int:
    """把 Soufflé 的输出与自研引擎逐条比对。

    比对的是 **结论集合本身**，不是数量——数量相同而内容不同是最容易蒙混过关的情形。
    """
    print(f"· 分析样本（自研引擎）…")
    b = analyze_dir(os.path.join(ROOT, "samples"))
    ours = _ours(b)

    report, all_ok = {}, True
    for rel in OUTPUTS:
        path = os.path.join(souffle_dir, f"{rel}.csv")
        if not os.path.exists(path):
            print(f"  [跳过] {rel}：{path} 不存在")
            continue
        theirs = _read_csv(path)
        mine = ours.get(rel, set())
        only_mine, only_theirs = mine - theirs, theirs - mine
        ok = not only_mine and not only_theirs
        all_ok = all_ok and ok
        report[rel] = {"ours": len(mine), "souffle": len(theirs),
                       "only_ours": sorted(map(list, only_mine))[:20],
                       "only_souffle": sorted(map(list, only_theirs))[:20],
                       "identical": ok}
        print(f"  [{'一致' if ok else '不一致'}] {rel:16s} "
              f"自研 {len(mine):4d} 条 / Soufflé {len(theirs):4d} 条")
        for t in sorted(only_mine)[:5]:
            print(f"      仅自研引擎有：{t}")
        for t in sorted(only_theirs)[:5]:
            print(f"      仅 Soufflé 有：{t}")

    if not report:
        print("· 未找到任何 Soufflé 输出（期望 finding.csv 等文件）")
        return 1
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "compare_summary.json"), "w", encoding="utf-8") as f:
        # 2026-10-06：记录本次比对所依据的判据指纹与基准指纹。T31 据此判定比对结果是否过期——
        # 没有它，一份旧的 identical=true 会在规则改动后继续被当作"双引擎一致"的证据。
        from cryptoimpl import selftest as _ST
        json.dump({"identical": all_ok, "relations": report,
                   "criteria_fingerprint": _ST.criteria_fingerprint()["digest"],
                   "benchmark_fingerprint": _ST.benchmark_fingerprint()["digest"]}, f,
                  ensure_ascii=False, indent=2)
    print(f"\n· 双引擎{'完全一致' if all_ok else '存在差异'}，"
          f"详情写入 out/souffle/compare_summary.json")
    return 0 if all_ok else 2


def main() -> int:
    export_only = "--export-only" in sys.argv
    if "--compare" in sys.argv:
        i = sys.argv.index("--compare")
        target = sys.argv[i + 1] if len(sys.argv) > i + 1 else OUT
        if os.path.isfile(target):          # 允许直接指向 finding.csv
            target = os.path.dirname(target)
        return compare(target)

    os.makedirs(FACTS, exist_ok=True)
    onto = onto_mod.load()
    bundle = load_rules()
    print("· 分析样本以收集事实 …")
    b = analyze_dir(os.path.join(ROOT, "samples"))

    # ---- 收集全体会话的基事实
    facts: dict = {}
    for r in b["results"]:
        for rel, tup, _ev in r.get("_facts_ev", []):
            facts.setdefault(rel, set()).add(tuple(tup))
    # 策略事实写在规则文件里，由 Soufflé 自己读，不导出

    DERIVED = derived_relations(onto)
    used = set(facts) | DERIVED
    # 规则里引用到但本批样本没有产生的关系，也要声明并给空事实文件，
    # 否则 Soufflé 会因为找不到输入而报错——空关系与"没有这条关系"是两回事
    for r in bundle["local"] + bundle["global"]:
        for it in [("pos", r.head)] + [(k, a) for k, a in
                                       [(i[0], i[1]) for i in r.body
                                        if i[0] in ("pos", "neg")]]:
            used.add(it[1].rel)
    policy = {p.name for p in onto.predicates.values() if p.kind == "policy"}
    inputs = sorted((used - DERIVED - policy) & set(onto.predicates))

    # 护栏：没有任何关系可以既是 .input 又被规则推导。
    # 违反它，Soufflé 会被我们自己引擎的结论预置，比对随即失去意义。
    heads = {r.head.rel for r in bundle["local"] + bundle["global"]}
    both = sorted(set(inputs) & heads)
    if both:
        raise SystemExit(
            f"导出中止：关系 {both} 既被声明为 .input 又被规则推导。\n"
            f"Soufflé 会把输入事实与规则推导结果取并集，于是我们引擎的答案\n"
            f"会成为对方的前提——双引擎比对将变成自我确认。\n"
            f"请把它们在本体里标为 kind: derived。")

    # ---- 写 .facts
    written = {}
    for rel in inputs:
        path = os.path.join(FACTS, f"{rel}.facts")
        rows = sorted(facts.get(rel, ()), key=lambda t: tuple(map(str, t)))
        with open(path, "w", encoding="utf-8") as f:
            for t in rows:
                f.write("\t".join(str(v).replace("\t", " ").replace("\n", " ")
                                  for v in t) + "\n")
        written[rel] = len(rows)

    # ---- 写 .dl
    decls = [f"// 由 {os.path.basename(__file__)} 自动生成；类型来自 "
             f"ontology/cryptoproto-onto.yaml（本体 v{onto.version}）",
             "// 单会话规则与跨会话规则合并在同一程序中求值：",
             "// 单会话规则的每条体部都以会话变量连接，因此把全体会话的事实",
             "// 并在一起求值，与逐会话求值结果完全一致。", ""]
    for rel in sorted(used & set(onto.predicates)):
        decls.append(onto_mod.souffle_decl(onto.predicates[rel]))
    decls.append("")
    for rel in inputs:
        decls.append(f'.input {rel}')
    decls.append("")
    for rel in OUTPUTS:
        decls.append(f'.output {rel}')
    decls.append("")

    program = "\n".join(decls) + "\n" \
        + to_souffle_syntax(bundle["local_src"]) + "\n\n" \
        + to_souffle_syntax(bundle["global_src"]) + "\n"
    dl_path = os.path.join(OUT, "cryptoimpl.dl")
    with open(dl_path, "w", encoding="utf-8") as f:
        f.write(program)

    print(f"· 导出完成：{dl_path}")
    print(f"  {len(inputs)} 个输入关系，事实合计 {sum(written.values())} 条，"
          f"输出关系 {', '.join(OUTPUTS)}")

    # ---- 自洽性校验：.decl 元数必须与事实列数一致
    problems = []
    for rel, n in written.items():
        if not n:
            continue
        arity = onto.predicates[rel].arity
        with open(os.path.join(FACTS, f"{rel}.facts"), encoding="utf-8") as f:
            for i, line in enumerate(f):
                cols = line.rstrip("\n").split("\t")
                if len(cols) != arity:
                    problems.append(f"{rel}.facts 第 {i+1} 行有 {len(cols)} 列，"
                                    f"声明为 {arity} 元")
                    break
    if problems:
        print("· 自洽性校验未通过：")
        for p in problems:
            print("   -", p)
        return 1
    print("· 自洽性校验通过：所有事实文件的列数与 .decl 元数一致")

    # ---- 有 Soufflé 就实际跑一遍并比对
    exe = None if export_only else shutil.which("souffle")
    ours = {(f["session"], f["rule"], str(f["subject"]), str(f["detail"]))
            for r in b["results"] for f in r["findings"]}
    summary = {"exported_relations": len(inputs),
               "exported_facts": sum(written.values()),
               "our_findings": len(ours), "souffle": bool(exe)}

    if export_only:
        print("· 仅导出模式：不在本机执行 souffle（由调用方负责远程执行与比对）")
        summary["note"] = "仅导出"
    elif not exe:
        print("\n· 本机未安装 souffle，已跳过实际比对。")
        print("  在装有 Soufflé 的机器上复现：")
        print(f"    cd {os.path.relpath(OUT, ROOT)} && "
              f"souffle -F facts -D . cryptoimpl.dl")
        print("  再把 souffle 的输出目录拷回来比对：")
        print("    python3 tools/export_souffle.py --compare <souffle 输出目录>")
        summary["note"] = "未安装 souffle，仅完成导出与自洽性校验"
    else:
        print("\n· 检测到 souffle，执行双引擎比对 …")
        subprocess.run([exe, "-F", FACTS, "-D", OUT, dl_path], check=True)
        rc = compare(OUT)
        summary["identical"] = (rc == 0)

    with open(os.path.join(OUT, "export_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
