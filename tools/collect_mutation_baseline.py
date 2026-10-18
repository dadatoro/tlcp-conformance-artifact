#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""collect_mutation_baseline.py —— 提取"补缺前"基准的变异得分，供论文 §9.4 对照。

补缺前基准：freeze_20260930_baseline（变异驱动补样本之前的最后一次冻结）
补缺后基准：当前 out/mutation_score.json
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 1. 补缺前（freeze_20260930_baseline）
baseline_path = os.path.join(ROOT, "docker/tlcp-lab/out/freeze_20260930_baseline/mutation_score.json")
with open(baseline_path, encoding="utf-8") as f:
    baseline = json.load(f)

pre = baseline["summary"]
baseline_k1 = pre["score_k1_gates"]
baseline_k2 = pre["score_k2_with_regress"]
baseline_mutants = pre["mutants"]
baseline_survived = pre["survived"]

# 2. 补缺后（当前）
current_path = os.path.join(ROOT, "out/mutation_score.json")
with open(current_path, encoding="utf-8") as f:
    current = json.load(f)

post = current["summary"]
current_k1 = post["score_k1_gates"]
current_k2 = post["score_k2_with_regress"]
current_mutants = post["mutants"]
current_survived = post["survived"]

out = {
    "baseline_before_补缺": {
        "k1": baseline_k1,
        "k2": baseline_k2,
        "mutants": baseline_mutants,
        "survived": baseline_survived,
        "date": "2026-09-30",
        "desc": "变异驱动补样本之前的最后一次冻结"
    },
    "current_after_补缺": {
        "k1": current_k1,
        "k2": current_k2,
        "mutants": current_mutants,
        "survived": current_survived,
        "desc": "补样本后当前冻结版本"
    },
    "delta": {
        "k1_improvement": round((current_k1 - baseline_k1) * 100, 2),  # 百分点
        "k2_improvement": round((current_k2 - baseline_k2) * 100, 2),
        "mutants_added": current_mutants - baseline_mutants
    }
}

os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
with open(os.path.join(ROOT, "out", "mutation_baseline_compare.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2, ensure_ascii=False)

print(f"补缺前 K1={baseline_k1:.1%}, K2={baseline_k2:.1%}（{baseline_mutants} 个变异体）")
print(f"补缺后 K1={current_k1:.1%}, K2={current_k2:.1%}（{current_mutants} 个变异体）")
print(f"提升：K1 +{out['delta']['k1_improvement']:.2f}pp, K2 +{out['delta']['k2_improvement']:.2f}pp")
print(f"已写入 out/mutation_baseline_compare.json")
