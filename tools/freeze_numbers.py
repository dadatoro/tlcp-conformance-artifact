#!/usr/bin/env python3
"""freeze_numbers.py —— 论文里出现的每个数字都从这里出，不手抄。

    python3 tools/freeze_numbers.py            # 写 out/paper_numbers.json 并打印
    python3 tools/freeze_numbers.py --perf     # 另把仓库拷到 /tmp（本地盘）测 10 次端到端耗时

所有数字取自**当前工作区的同一版本**：判据库指纹写进输出，第三方可重算核对。
凡依赖离线长任务的结果（变异得分、双引擎、填充预言机、消融）一律核对其新鲜度，
过期即在输出中显式标注 stale，不静默沿用。
"""
from __future__ import annotations

import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
OUT = os.path.join(ROOT, "out")


def j(path):
    p = os.path.join(OUT, path)
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None


def perf(n=10):
    """把判定所需的目录拷到本地盘再测。挂载盘上每次文件操作约 15 ms，会把端到端
    放大数倍（2026-09-29 实测 529 ms → ~2 s，工具内部 extract+reason 仍约 281 ms）。"""
    tmp = tempfile.mkdtemp(prefix="perf_")
    try:
        for d in ("cryptoimpl", "rules", "ontology", "data", "samples"):
            # 排除私钥目录与原始采集，但**保留 pki_trust/**（信任锚与吊销源是判定输入）——
            # 首版写 "pki*" 把 pki_trust 一并排除，路径验证全部落到"未配置信任锚"，子进程报错
            # 只在 samples/ 下排除私钥目录（ignore_patterns 按名匹配，会误伤 cryptoimpl/pki 包本身）
            skip = {"__pycache__", "_archive"} | ({"pki", "pki_gm", "pki_path"} if d == "samples" else set())
            shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d),
                            ignore=lambda _dir, names: [n for n in names
                                                        if n in skip or n.startswith("_raw_")])
        # 2026-10-03：握手验签（cryptoimpl/hssig.py）引用 tools/msverify 的纯 Python SM2/SM3——
        # 首次重冻没拷它，副本里全部 TLCP 会话 ModuleNotFoundError，被 analyze_pcap 吞成"分析失败、
        # 0 条事实"，性能数字因此无效（base_facts 7316 vs 实际 11823），而门禁全绿（门禁跑在完整仓库上）
        shutil.copytree(os.path.join(ROOT, "tools", "msverify"), os.path.join(tmp, "tools", "msverify"),
                        ignore=shutil.ignore_patterns("__pycache__", "remote"))
        code = r"""
import sys, time, json, statistics
sys.path.insert(0, sys.argv[1])
from cryptoimpl.analyze import analyze_dir
analyze_dir(sys.argv[1] + "/samples")          # 预热：导入、YAML 解析缓存
wall, ext, rea, glo = [], [], [], []
for _ in range(int(sys.argv[2])):
    t = time.perf_counter(); b = analyze_dir(sys.argv[1] + "/samples"); wall.append((time.perf_counter() - t) * 1000)
    ext.append(sum(r["stats"]["extract_ms"] for r in b["results"]))
    rea.append(sum(r["stats"]["reason_ms"] for r in b["results"]))
    glo.append(b["global"]["stats"]["reason_ms"])
err = [r["session"] for r in b["results"] if r.get("error")]
if err:                                        # 性能只对"分析成功"的运行有意义：任何样本失败即中止
    sys.exit("性能副本中有样本分析失败（副本缺依赖？）：" + ", ".join(err[:5]))
print(json.dumps({"wall": wall, "extract": ext, "reason": rea, "global_reason": glo,
                  "sessions": len(b["results"]),
                  "base_facts": sum(r["stats"]["base_facts"] for r in b["results"]),
                  "derived_facts": sum(r["stats"]["derived_facts"] for r in b["results"])}))
"""
        # 2026-11-05：性能子进程被信号杀死（重冻 #6 实测 rc=-11）时重跑，最多 3 次，次数记进结果；
        # 正常失败（rc>0，如样本分析失败）不重跑。
        sig_retries = 0
        for _ in range(3):
            r = subprocess.run([sys.executable, "-c", code, tmp, str(n)], capture_output=True, text=True)
            if r.returncode >= 0:
                break
            sig_retries += 1
            print(f"[perf] 性能测量子进程被信号 {-r.returncode} 杀死，重跑（第 {sig_retries} 次）", file=sys.stderr)
        if r.returncode or not r.stdout.strip():
            raise RuntimeError(f"性能测量子进程失败 rc={r.returncode}: {r.stderr[-400:]}")
        d = json.loads(r.stdout.strip().splitlines()[-1])
        ms = lambda xs: {"mean": round(statistics.mean(xs), 1), "std": round(statistics.stdev(xs), 1),
                         "min": round(min(xs), 1), "max": round(max(xs), 1)}
        import platform
        return {"runs": n, "warmup": 1, "disk": "local (/tmp copy)", "signal_retries": sig_retries,
                "end_to_end_ms": ms(d["wall"]), "extract_ms": ms(d["extract"]),
                "reason_single_session_ms": ms(d["reason"]), "reason_global_ms": ms(d["global_reason"]),
                "sessions": d["sessions"], "base_facts": d["base_facts"], "derived_facts": d["derived_facts"],
                "machine": {"python": platform.python_version(), "cpu_count": os.cpu_count(),
                            "platform": platform.platform(),
                            "cpu": (open("/proc/cpuinfo").read().split("model name")[1].split("\n")[0]
                                    .strip(" :\t") if os.path.exists("/proc/cpuinfo") else "?")}}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    import collections
    from cryptoimpl import analyze as A, kg as KG, selftest as ST
    import mutation_score as MS
    import export_souffle as ES

    b = A.analyze_dir(os.path.join(ROOT, "samples"))
    sb = A.score(b)
    rb = A.load_rules()
    onto = rb["onto"]
    meta = {k: v for k, v in rb["meta"].items() if not k.startswith("_")}
    res = b["results"]
    fired = ({f["rule"] for r in res for f in r["findings"]}
             | {f["rule"] for r in res for f in r.get("weaknesses", [])}
             | {f["rule"] for f in b["global"]["findings"]})
    clauses_ref = {c for m in meta.values() for c in m.get("clauses", [])}
    g = KG.build(res, b["global"]["findings"], b["ontology"], b["rule_meta"]).stats()
    gt = json.load(open(os.path.join(ROOT, "samples", "ground_truth.json"), encoding="utf-8"))
    prov = collections.Counter()
    for k, v in gt.items():
        if k.startswith("_") or not isinstance(v, dict):
            continue
        prov["injection/derived" if (v.get("injection") or "derived" in str(v.get("provenance", "")))
             else "synthetic_handshake" if v.get("synthetic") else "real_handshake"] += 1

    N = {"criteria_fingerprint": ST.criteria_fingerprint()["digest"],
         "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    N["benchmark"] = {"sessions": len(res), "by_provenance": dict(prov),
                      "profiles": dict(collections.Counter(v.get("profile", "tls") for k, v in gt.items()
                                                           if not k.startswith("_") and isinstance(v, dict)))}
    N["criteria"] = {"rules": len(meta), "rule_clauses": sum(1 for r in rb["local"] + rb["global"] if r.body),
                     "ontology_classes": len(onto.classes), "ontology_predicates": len(onto.predicates),
                     "clause_library": len(onto.clauses), "clauses_referenced_by_rules": len(clauses_ref)}
    N["detection"] = {"findings": sum(len(r["findings"]) for r in res),
                      "weaknesses": sum(len(r.get("weaknesses", [])) for r in res),
                      "confirmed": sum(len(r.get("confirmed", [])) for r in res),
                      "undetermined": sum(len(r["undetermined"]) for r in res),
                      "global_findings": len(b["global"]["findings"]), "global_raw": len(b["global"]["raw"]),
                      "labelled_tp": sb["tp"], "fn": sb["fn"], "out_of_label": sb["extra"],
                      "recall": sb["recall"], "absent_ok": sb["absent_ok"],
                      "confirmed_ok": sb["confirmed_ok"], "confirmed_absent_ok": sb["confirmed_absent_ok"],
                      "rules_fired": len(fired & set(meta)), "rules_total": len(meta),
                      "rules_never_fired": sorted(set(meta) - fired)}
    N["knowledge_graph"] = g

    v = j("verify.json")
    cert = ST.read_certificate() or {}
    N["self_check"] = {"gates_passed": v and v["passed"], "gates_failed": v and v["failed"],
                       "certificate_valid": cert.get("criteria_fingerprint") == N["criteria_fingerprint"]}

    m = j("mutation_score.json")
    if m:
        s = m["summary"]
        fresh = s.get("rules_digest") == MS.rules_digest()
        # 2026-10-06 修：原来按 (file, rule) 建 dict，同一规则号下有多条子句时只留最后一条的结果——
        # U32 两条子句一条存活、一条被检出，存活的那条被覆盖，"删掉不被察觉的子句"少报 1（13→14）。
        # 现在按子句逐条配对：同一 (file, rule) 下"删除整条规则"变异体的生成顺序与 statements() 的顺序一致。
        import collections as _C
        del_rule = _C.defaultdict(list)
        for r in sorted(m["all"], key=lambda r: r["idx"]):
            if r["op"] == "DEL" and r["desc"] == "删除整条规则":
                del_rule[(r["file"], r["rule"])].append(r["result"])
        unex = []
        for fn in MS.RULE_FILES:
            seen = _C.Counter()
            for a0, st, e, rid, txt in MS.statements(open(os.path.join(ROOT, "rules", fn), encoding="utf-8").read()):
                if ":-" not in " ".join(MS._strip_comment(l) for l in txt.splitlines()):
                    continue
                key = (fn, rid or f"L{st + 1}")
                k = seen[key]; seen[key] += 1
                outcomes = del_rule.get(key, [])   # 别叫 res：会覆盖外层的会话结果 res（10-06 踩过）
                if k < len(outcomes) and outcomes[k] == "survived":
                    unex.append(key[1] if len(outcomes) == 1 else f"{key[1]}#{k + 1}")
        N["mutation"] = {"fresh": fresh, "mutants": s["mutants"], "crash": s["crash"],
                         "unstable": s.get("unstable", 0), "baseline": s.get("baseline"),   # 2026-11-04
                         "k1": s["score_k1_gates"], "k2": s["score_k2_with_regress"],
                         "killed_load": s["killed_load"], "killed_score": s["killed_score"],
                         "killed_gate": s.get("killed_gate", 0), "killed_regress": s["killed_regress"],
                         "survived": s["survived"], "unexercised_rule_clauses": len(unex),
                         "unexercised": unex}

    c = j("souffle/compare_summary.json")
    if c:
        ours = ES._ours(b)
        counts_now = {r: len(ours.get(r, ())) for r in ES.OUTPUTS}
        counts_then = {r: x["ours"] for r, x in c["relations"].items()}
        N["dual_engine"] = {"identical": c["identical"], "tuples": counts_then,
                            "fresh": counts_now == counts_then}

    po = os.path.join(ROOT, "tools", "padding_oracle", "positive_control", "results", "multi_impl_summary.json")
    if os.path.exists(po):
        N["padding_oracle"] = json.load(open(po, encoding="utf-8"))

    a = j("ablation.json")
    if a:
        rows = list({(r["relation"], r["corruption"]): r for r in a.get("A2_onto", [])}.values())
        N["ablation"] = {
            "baseline_sessions": a["_baseline"]["sessions"],
            "fresh": a["_baseline"]["sessions"] == len(res),
            "A1_kg_lost_rules": a["A1_kg"]["lost"], "A1_kg_single_session_capable": a["A1_kg"]["per_session_only"],
            "A2_onto_injections": len(rows),
            "A2_gate_on": dict(collections.Counter(r["gate_on"] for r in rows)),
            "A2_gate_off": dict(collections.Counter(r["gate_off"] for r in rows)),
            "A2_silent_even_with_gate": sorted({(r["relation"], r["corruption"]) for r in rows if r["gate_on"] == "silent"}),
            "A3_false_clean_if_binary": a["A3_trivalent"]["false_clean_if_binary"],
            "A3_of_which_cert_group": a["A3_trivalent"]["of_which_cert_group"],
            "A3_clean_with_trivalent": a["A3_trivalent"]["clean_with_trivalent"],
            "A4_bugs": [{k: x.get(k) for k in ("bug", "labels_catch", "souffle_catch", "outcome")}
                        for x in a["A4_dual"]["bugs"]]}

    if "--perf" in sys.argv:
        N["performance"] = perf()

    stale = [k for k in ("mutation", "dual_engine", "ablation") if N.get(k) and not N[k].get("fresh", True)]
    N["stale"] = stale
    json.dump(N, open(os.path.join(OUT, "paper_numbers.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2, default=list)
    print(json.dumps(N, ensure_ascii=False, indent=1, default=list)[:6000])
    if stale:
        print(f"\n⚠ 以下结果已过期，须重跑后再冻结：{stale}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
