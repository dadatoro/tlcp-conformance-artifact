#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""collect_oracle_check.py —— 提取外部验签后端实测结果，供论文 §9.2 引用。

    python3 tools/collect_oracle_check.py

输入：docker/tlcp-lab/out/oracle/g22.txt（oracle_check.sh 的输出）
输出：out/oracle_check_summary.json
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INPUT = os.path.join(ROOT, "docker/tlcp-lab/out/oracle/g22.txt")
OUTPUT = os.path.join(ROOT, "out/oracle_check_summary.json")

with open(INPUT, encoding="utf-8") as f:
    lines = f.readlines()

# 解析每个测试用例
cases = []
backends = set()
all_consistent = True

for line in lines:
    line = line.strip()
    # 匹配格式：filename  G22=xxx（期望 xxx） 后端=[...]
    m = re.match(r"(\S+\.pcap)\s+G22=(\w+)\s*（期望\s*(\w+)\s*）\s*后端=\[(.+)\]", line)
    if m:
        filename, got, expected, backend_str = m.groups()
        backend_list = [b.strip().strip("'\"") for b in backend_str.split(",")]
        cases.append({
            "sample": filename,
            "expected": expected,
            "result": got,
            "match": got == expected,
            "backends": backend_list,
        })
        backends.update(backend_list)
        if got != expected:
            all_consistent = False

# 提取唯一的后端版本
backend_versions = sorted(backends)

result = {
    "all_consistent": all_consistent,
    "test_cases": len(cases),
    "backends": backend_versions,
    "backend_count": len(backend_versions),
    "cases": cases,
    "summary_zh": f"三个密码库后端（{', '.join(b.split('-')[0].title() + ' ' + b.split(':')[1] for b in backend_versions)}）"
                  f"在 {len(cases)} 个测试样本上的 G22 判定逐项一致" if all_consistent else "判定不一致",
}

os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
with open(OUTPUT, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(f"✓ 测试用例：{len(cases)} 个")
print(f"✓ 后端数量：{len(backend_versions)} 个")
print(f"✓ 一致性：{'全部一致' if all_consistent else '存在不一致'}")
print(f"✓ 后端版本：{', '.join(backend_versions)}")
print(f"\n已写入 {OUTPUT}")
