#!/usr/bin/env python3
"""mutation_triage.py —— 把 mutation_score.py 的存活者按**可机械核验的原因**分类。

    python3 tools/mutation_triage.py [out/mutation_score.json]

分类只用能从基线运行结果直接查证的事实，不靠读规则猜：

  T1 语句未被考到   删掉这条语句（%@ 标注的单个子句）本身都没有任何门禁发现——
                    它身上的任何变异都必然存活。可能是从未点亮，也可能与同 ID 的
                    另一子句完全重叠。缺的是**点亮它的样本**，不是更严的断言。
  T2 策略常量无样本 被删的是策略事实（弱算法表、阈值表的一行），且其常量在全部样本的
                    基础事实里一次都没出现——没有样本用到 MD5 签名，删掉 weak_sig_hash("MD5")
                    自然无人发现。缺的是**携带该常量的样本**。
  T3 剖面门控无反例 删的是剖面门控字面量（protocol_profile / profile_family），规则仍在
                    产出——说明没有"剖面外但其余前提全满足"的样本去考验这道门。缺的是
                    **跨剖面的 expected_absent 反例**。这类最值得补：剖面隔离是本方法的承重结构。
  T4 规则在产出但变异无差别  其余存活者：规则在工作，但基准里没有能区分"原规则"与
                    "变异规则"的样本。可能是语义等价变异（被删的条件被别的条件蕴含），
                    也可能是判别性样本不足。**只有这一类需要人逐条裁定**。
"""
from __future__ import annotations
import collections
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
PROFILE_LIT = re.compile(r"\b(protocol_profile|profile_family)\(")


def baseline():
    from cryptoimpl.analyze import analyze_dir
    b = analyze_dir(os.path.join(ROOT, "samples"))
    produced = set()
    consts = set()
    for r in b["results"]:
        for k in ("findings", "weaknesses", "confirmed"):
            produced |= {x["rule"] for x in r.get(k, [])}
        for k in ("undetermined", "not_applicable", "constant_limits"):
            produced |= {x.get("rule", "") for x in r.get(k, [])}
            produced |= {x.get("scope", "") for x in r.get(k, [])}
        for rel, args in r.get("facts", []):
            consts |= {str(v) for v in args}
    produced |= {g[1] if len(g) > 1 else "" for g in b["global"]["raw"]}
    produced |= {f["rule"] for f in b["global"]["findings"]}
    return produced, consts


def base_id(rid: str) -> str:
    """D02b → D02；G07c → G07。同一规则的多个子句共享结论 ID。"""
    m = re.match(r"([A-Z]+\d+)", rid or "")
    return m.group(1) if m else (rid or "")


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "mutation_score.json")
    d = json.load(open(path, encoding="utf-8"))
    S = d["survivors"]
    produced, consts = baseline()
    del_survived = {(x["file"], x["rule"]) for x in S if x["op"] == "DEL"}

    cls = collections.OrderedDict((k, []) for k in ("T1", "T2", "T3", "T4"))
    heads = {}
    for fn in ("rules.dl", "gm.dl", "pki.dl", "global.dl"):
        for i, ln in enumerate(open(os.path.join(ROOT, "rules", fn), encoding="utf-8")):
            m = re.match(r'\s*\w+\(\s*\w+\s*,\s*"([A-Z]+\d+\w*)"', ln)
            if m:
                heads[(fn, f"L{i + 1}")] = m.group(1)
    for r in S:
        rid = r["rule"] or ""
        if rid.startswith("L") and (r["file"], rid) in heads:
            r["rule_resolved"] = heads[(r["file"], rid)] + "(续)"
        desc = r["desc"]
        if rid.startswith("L") and r["op"] == "DEL":
            # 策略事实：取出被删语句里的常量，看样本事实里有没有
            src = open(os.path.join(ROOT, "rules", r["file"]), encoding="utf-8").read().splitlines()
            ln = int(rid[1:]) - 1
            stmt = src[ln] if 0 <= ln < len(src) else ""
            cs = re.findall(r'"([^"]*)"|\b(\d+)\b', stmt.split("%")[0])
            cs = [a or b for a, b in cs]
            r["stmt"] = stmt.strip()[:80]
            # 只有纯事实（无 :-）才是策略表的一行；无 %@ 标注的多行规则同样落在 L 号下，
            # 不能按策略常量处理（首跑把 confirmed(S,"G11",…) :- … 误归进 T2）
            if ":-" not in stmt:
                if cs and not any(c in consts for c in cs):
                    cls["T2"].append(r)
                else:
                    cls["T4"].append(r)
                continue
        # 以"删掉这条语句本身也没人发现"为 T1 的判据：逐语句（D02 与 D02b 分开），
        # 不依赖从结论反查规则 ID（U 组结论只带 scope 不带规则 ID，反查会误判）
        if (r["file"], rid) in del_survived:
            cls["T1"].append(r); continue
        if r["op"] == "DROP" and PROFILE_LIT.search(desc):
            cls["T3"].append(r); continue
        cls["T4"].append(r)

    out = {k: v for k, v in cls.items()}
    n = len(S)
    print(f"存活 {n} 个，分类：")
    names = {"T1": "整条语句删掉也无人发现（缺点亮样本或子句冗余）", "T2": "策略常量无样本携带",
             "T3": "剖面门控无跨剖面反例", "T4": "规则在产出但变异无差别（需人裁定）"}
    for k, v in out.items():
        rules = collections.Counter(x.get("rule_resolved") or base_id(x["rule"]) for x in v)
        print(f"  {k} {names[k]}：{len(v)} 个，涉及 {len(rules)} 条规则")
        print("       " + "、".join(f"{r}×{c}" for r, c in rules.most_common(14)))
    with open(os.path.join(ROOT, "out", "mutation_triage.json"), "w", encoding="utf-8") as f:
        json.dump({"names": names, "classes": out}, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
