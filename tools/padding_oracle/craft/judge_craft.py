#!/usr/bin/env python3
"""judge_craft.py —— 确定性填充用例的两级判定 + 判据门禁（退出码把关）。

    python3 judge_craft.py <结果目录> <配置文件> <R> <summary.json>

结果目录里每个 <tag>_<case>.txt 含 R 行 `POCRAFT case=… hs=… resp=… close=…`。
配置文件每行 `<tag> <role>`，role ∈ neg | faulty | lax | target：
    neg     阴性对照（GoTLCP 原版）：全部畸形用例必须 conformant 且 indistinguishable
    faulty  阳性对照（填充错报 decryption_failed）：必须 violation 且 distinguishable
    lax     阳性对照（只看长度字节）：padcontent 必须被收下 → violation
    target  被测实现：只报告结论，门禁只卡样本完整与基线可用（结论本身是测量结果，不是门禁）

判定（GB/T 38636—2020 §6.3.3.4.3）：
    第一级（条款符合性）：每个畸形用例（mac/padcontent/padlen/padmac）的 R 次响应都必须是
        fatal bad_record_mac（alert:20）。被收下（data / timeout 不报错）也算违规——这正是宽松检查。
    第二级（可区分性）：四个畸形用例的 (resp, close) 签名集合是否完全相同。
    maxpad（合法的最大填充）只记录，不进判定：标准没有规定接收方对大填充的处理。
    none 是基线：必须 R 次都被收下，否则该目标的判定作废（inconclusive）。
"""
import collections
import json
import pathlib
import re
import sys

BAD = ["mac", "padcontent", "padlen", "padmac"]
CASES = ["none"] + BAD + ["maxpad"]
LINE = re.compile(r"^POCRAFT case=(\S+) hs=(\S+) resp=(\S+) close=(\S+)$")
ACCEPTED = {"data", "timeout"}


def load(d: pathlib.Path, tag: str, case: str):
    p = d / f"{tag}_{case}.txt"
    rows = []
    if p.exists():
        for ln in p.read_text(errors="replace").splitlines():
            m = LINE.match(ln.strip())
            if m and m.group(1) == case:
                rows.append(m.groups()[1:])
    return rows


def judge(d, tag, R):
    out = {"cases": {}, "complete": True}
    for c in CASES:
        rows = load(d, tag, c)
        hs_ok = [r for r in rows if r[0] == "ok"]
        dist = collections.Counter(f"{r[1]}/{r[2]}" for r in hs_ok)
        out["cases"][c] = {"n": len(rows), "hs_ok": len(hs_ok), "dist": dict(dist)}
        if len(rows) != R or len(hs_ok) != R:
            out["complete"] = False
    cs = out["cases"]
    base_ok = all(k.split("/")[0] in ACCEPTED for k in cs["none"]["dist"]) and cs["none"]["hs_ok"] == R
    out["baseline_accepted"] = base_ok
    if not (out["complete"] and base_ok):
        out["level1"] = out["level2"] = "inconclusive"
        return out
    viol = {c: sum(v for k, v in cs[c]["dist"].items() if k.split("/")[0] != "alert:20") for c in BAD}
    out["violations"] = viol
    out["level1"] = "violation" if any(viol.values()) else "conformant"
    sigs = {c: frozenset(cs[c]["dist"]) for c in BAD}
    out["level2"] = "indistinguishable" if len(set(sigs.values())) == 1 else "distinguishable"
    out["maxpad"] = cs["maxpad"]["dist"]
    return out


def main():
    d, cfg, R, summ = pathlib.Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
    roles = [ln.split() for ln in open(cfg) if ln.strip() and not ln.startswith("#")]
    res, fails = {}, []

    def need(ok, desc):
        print(f"  [{'ok  ' if ok else 'FAIL'}] {desc}")
        if not ok:
            fails.append(desc)

    for tag, role in roles:
        r = judge(d, tag, R)
        r["role"] = role
        res[tag] = r
        print(f"{tag:14s} {role:7s} 完整={r['complete']} 基线={r['baseline_accepted']} "
              f"L1={r['level1']} L2={r['level2']} 违规={r.get('violations')}")
        for c in CASES:
            print(f"    {c:10s} {r['cases'][c]['dist']}")
    print("\n== 判据门禁")
    for tag, r in res.items():
        need(r["complete"], f"{tag}：{len(CASES)} 个用例各 {R} 次、握手全部成功")
        need(r["baseline_accepted"], f"{tag}：基线 none 被正常收下")
        role = r["role"]
        if role == "neg":
            need(r["level1"] == "conformant" and r["level2"] == "indistinguishable", f"{tag}：阴性对照合规且不可区分")
        elif role == "faulty":
            need(r["level1"] == "violation" and r["level2"] == "distinguishable", f"{tag}：★ 阳性对照（报错不同）判违规且可区分")
        elif role == "lax":
            need(r.get("violations", {}).get("padcontent") == R, f"{tag}：★ 阳性对照（宽松检查）padcontent {R} 次全被收下")
            need(all(r.get("violations", {}).get(c) == 0 for c in ("mac", "padlen", "padmac")),
                 f"{tag}：宽松对照只在 padcontent 上偏离（其余三类仍报 bad_record_mac）")
    json.dump({"R": R, "results": res, "gate_failures": fails}, open(summ, "w"), ensure_ascii=False, indent=1)
    print("PO_CRAFT_OK" if not fails else f"PO_CRAFT_FAIL {len(fails)} 项")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()