#!/usr/bin/env python3
"""run_demo.py — 一键演示入口。

用法：
    python3 run_demo.py                     # 分析 samples/ 下的全部基准样本
    python3 run_demo.py path/to/your.pcap   # 分析任意一份 pcap
    python3 run_demo.py --regen             # 重新采集样本后再分析
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from cryptoimpl import kg as KG
from cryptoimpl.analyze import (analyze_dir, analyze_global, analyze_pcap,
                                load_rules, score)
from cryptoimpl.facts import load_params
from cryptoimpl.report import render
from cryptoimpl import selftest as ST

OUT = os.path.join(ROOT, "out")


def main() -> int:
    args = sys.argv[1:]
    os.makedirs(OUT, exist_ok=True)

    if not os.path.exists(os.path.join(ROOT, "data", "params.json")):
        print("· 生成参数封闭集 …")
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_registry.py")],
                       check=True)

    if "--regen" in args:
        print("· 重新采集真实握手样本（openssl s_server / s_client）…")
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_samples.py")],
                       check=True)
        args = [a for a in args if a != "--regen"]

    if "--verify" in args:
        print("· 运行全量自检门禁（通过则签发自检凭证）…")
        # 不再以 check=False 吞掉结果：门禁是否通过由凭证体现，下面的上电自检会核对
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify.py")])
        args = [a for a in args if a != "--verify"]

    # ---- 手动触发全量自检（2026-10-03）：只跑上电自检全集并打印逐项，不分析、不出报告 ----
    if "--selftest" in args:
        try:
            st = ST.power_on_self_test(allow_uncalibrated="--allow-uncalibrated" in args)
            for it in st["items"]:
                print(f"  {'✓' if it['ok'] else '✗'} {it['name']}" + (f"：{it['detail']}" if it["detail"] else ""))
            f = st["full_rule_selftest"]
            print(f"· 自检通过（{st['state']}）：{f['rules']} 条规则 × {f['sessions']} 会话；"
                  f"判据指纹 {st['criteria_fingerprint'][:16]}…  基准指纹 {st['benchmark_fingerprint'][:16]}…  "
                  f"代码指纹 {st['code_fingerprint'][:16]}…"
                  f"（{st['elapsed_ms']:.0f} ms）")
            return 0
        except ST.SelfTestFailure as e:
            for name, detail in e.failures:
                print(f"  ✗ {name}\n      {detail}")
            return 2

    # ---- 上电自检：失败即进入错误状态，不生成报告、不输出任何结论 ----
    allow_uncal = "--allow-uncalibrated" in args
    args = [a for a in args if a != "--allow-uncalibrated"]
    try:
        st = ST.power_on_self_test(allow_uncalibrated=allow_uncal)
    except ST.SelfTestFailure as e:
        print("\n✗ 上电自检失败，工具进入错误状态：不生成报告，不输出任何检测结论。\n")
        for name, detail in e.failures:
            print(f"  ✗ {name}\n      {detail}")
        print("\n修复后重试；若只是判据改动后尚未重新校准，先运行 python3 tools/verify.py。"
              "\n开发调试可加 --allow-uncalibrated（报告将标记为未校准，不得作为检查结论）。")
        return 2
    mark = "⚠ 未校准" if st["state"] != "operational" else "✓"
    print(f"· 上电自检 {mark}  判据库指纹 {st['criteria_fingerprint'][:16]}…  代码指纹 {st['code_fingerprint'][:16]}…  "
          f"（{st['elapsed_ms']:.0f} ms）")

    pcaps = [a for a in args if a.endswith(".pcap")]
    t0 = time.perf_counter()

    if pcaps:
        registry = load_params()
        rb = load_rules()
        results = [analyze_pcap(p, registry, rb) for p in pcaps]
        glob = analyze_global(results, rb)
        bundle = {"results": results,
                  "global": {"findings": glob["findings"], "stats": glob["stats"],
                             "raw": glob["raw"], "expected_rules": []},
                  "ground_truth": {}, "rule_meta": rb["meta"],
                  "rule_count": len({k for k in rb["meta"] if not k.startswith("_")}),
                  "clause_count": len(rb["local"]) + len(rb["global"]),
                  "program": rb["local_src"], "global_program": rb["global_src"],
                  "ontology": rb["onto"],
                  "params_provenance": registry["_sources"],
                  "params_derivations": registry["_derivations"]}
    else:
        bundle = analyze_dir(os.path.join(ROOT, "samples"))
    bundle["selftest"] = st

    sb = score(bundle)
    wall = time.perf_counter() - t0

    print()
    print(f"{'样本':30s} {'协商版本':8s} {'检出':28s} 说明")
    print("─" * 110)
    for r in bundle["results"]:
        seen, ids = set(), []
        for f in r["findings"]:                      # 同一规则多次命中只列一次
            if f["rule"] not in seen:
                seen.add(f["rule"]); ids.append(f["rule"])
        n_extra = len(r["findings"]) - len(ids)
        got = (",".join(ids) + (f"(+{n_extra})" if n_extra else "")) or "—"
        desc = bundle["ground_truth"].get(r["session"], {}).get("description", "")
        print(f"{r['session']:30s} {r['summary'].get('negotiated_version', '—'):8s} "
              f"{got:28s} {desc}")

    n_find = sum(len(r["findings"]) for r in bundle["results"])
    n_weak = sum(len(r.get("weaknesses", [])) for r in bundle["results"])
    print("─" * 110)
    gfs = bundle["global"]["findings"]
    print(f"会话 {len(bundle['results'])} 个，检出 {n_find} 条单会话缺陷 + "
          f"{len(gfs)} 条跨会话结论，规则集 {bundle['rule_count']} 条")
    # 另起一行而不是加进上面那句：两类结论的分母是分开的，摘要行也分开写。
    if n_weak:
        wr = sorted({f["rule"] for r in bundle["results"]
                     for f in r.get("weaknesses", [])})
        print(f"另有 {n_weak} 条『合规但安全属性弱』结论（{'/'.join(wr)}）"
              f"——符合 GB/T 38636 表 2，**不计入下方检出率**")
    for g in gfs:
        print(f"    [跨会话] {g['rule']} {g['title']}："
              f"{len(g['sessions'])} 个会话 · key={str(g['key'])[:36]}")
    if bundle["ground_truth"]:
        print(f"对标注缺陷：命中 {sb['tp']}，漏检 {sb['fn']}，"
              f"标注外命中 {sb['extra']}，检出率 {sb['recall']*100:.1f}%")
        print(f"跨会话规则：期望 {sb['global_expected']}，检出 {sb['global_detected']}"
              + (f"，漏 {sb['global_missed']}" if sb['global_missed'] else ""))
    print(f"总耗时 {wall*1000:.0f} ms（含 I/O）")

    vpath = os.path.join(OUT, "verify.json")
    verify = None
    if os.path.exists(vpath):
        with open(vpath, encoding="utf-8") as f:
            verify = json.load(f)

    # 知识图谱：把全体会话的事实按实体对齐，导出并可视化
    graph = KG.build(bundle["results"], bundle["global"]["findings"],
                     bundle["ontology"], bundle["rule_meta"])
    kg_paths = graph.export(os.path.join(OUT, "kg"))

    spath = os.path.join(OUT, "souffle", "export_summary.json")
    souffle = None
    if os.path.exists(spath):
        with open(spath, encoding="utf-8") as f:
            souffle = json.load(f)
    # 双引擎比对结果（可能来自另一台装有 Soufflé 的机器）
    cpath = os.path.join(OUT, "souffle", "compare_summary.json")
    if os.path.exists(cpath):
        with open(cpath, encoding="utf-8") as f:
            souffle = dict(souffle or {}, compare=json.load(f))

    html_path = os.path.join(OUT, "report.html")
    render(bundle, sb, html_path, verify, kg=graph, kg_paths=kg_paths,
           souffle=souffle)
    with open(os.path.join(OUT, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({"selftest": {k: v for k, v in st.items() if k != "criteria_files"},
                   "criteria_files": st["criteria_files"],
                   "results": [{k: v for k, v in r.items() if k != "facts"}
                               for r in bundle["results"]],
                   "scoreboard": sb}, f, ensure_ascii=False, indent=2)
    print(f"\n图谱：{graph.stats()['nodes']} 节点 / {graph.stats()['edges']} 边，"
          f"导出 {', '.join(os.path.basename(p) for p in kg_paths.values())}")
    print(f"报告：{html_path}")
    print(f"结构化结果：{os.path.join(OUT, 'findings.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
