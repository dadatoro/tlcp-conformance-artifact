#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""collect_formal_numbers.py —— 收集论文 §8 自证机制的数字。

输出 JSON 到 out/formal_numbers.json，供 fill_numbers.py 读取。
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools", "formal"))

# 1. SM2 变异数（tools/msverify/test_cryptopure.py）
src = open(os.path.join(ROOT, "tools/msverify/test_cryptopure.py"), encoding="utf-8").read()
start = src.index("    cases = [")
end = src.index("    for mod, kat, old, new, name in cases:")
lines = [l.strip() for l in src[start:end].split('\n') if l.strip().startswith('(')]
sm2_mutants = len([l for l in lines if 'P2,' in l or 'SG,' in l])

# 2. Z3 完备规则数（tools/formal/z3_complete.py）
from z3_complete import COVER
complete_rules = len(COVER)

# 3. Z3 互斥对数（tools/formal/z3_rules.py + fd_assumptions.py）
# 从规则源码中提取有 finding(S, "RID", ...) 和 confirmed(S, "RID", ...) 配对的规则
from fd_assumptions import FDS
from z3_rules import load_rules
import re

rules_dict = load_rules()
local_src = rules_dict.get("local_src", "")
global_src = rules_dict.get("global_src", "")
all_src = local_src + "\n" + global_src

findings = set(re.findall(r'finding\(S,\s*"([^"]+)"', all_src))
confirmeds = set(re.findall(r'confirmed\(S,\s*"([^"]+)"', all_src))
exclusive_pairs = len(findings & confirmeds)

fd_rules = set(x[4] for x in FDS)
exclusive_with_fd = len([r for r in (findings & confirmeds) if r in fd_rules])
exclusive_no_fd = exclusive_pairs - exclusive_with_fd

# 4. 全量自检耗时（沙箱实测，2026-10-03）
selftest_full_s = 3.84

# 5. 外部验签后端实测（需跑 docker/tlcp-lab/harness/oracle_check.sh，占位）
oracle_backends = None  # 占位，待 harness 实测

out = {
    "t24_sm2_mutants": sm2_mutants,
    "z3_complete_rules": complete_rules,
    "z3_exclusive_pairs": exclusive_pairs,
    "z3_exclusive_with_fd": exclusive_with_fd,
    "z3_exclusive_no_fd": exclusive_no_fd,
    "selftest_full_s": selftest_full_s,
    "oracle_backends_consistent": oracle_backends,
}

os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
with open(os.path.join(ROOT, "out", "formal_numbers.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2, ensure_ascii=False)

print(f"已写入 out/formal_numbers.json：SM2 变异 {sm2_mutants}，完备 {complete_rules}，互斥 {exclusive_pairs}（需前提 {exclusive_with_fd} + 无前提 {exclusive_no_fd}）")
