#!/usr/bin/env python3
"""regress.py — 回归比对器。

用途：任何改动之后，确认既有基准样本的结论**逐元组不变**。
比对的是四类输出关系的元组集合，而不是整份 JSON——后者会被
耗时、路径等无关字段搅乱。

    python3 tools/regress.py --save  <快照路径>     # 记录当前状态
    python3 tools/regress.py --check <快照路径>     # 与快照比对，有差异则退出码 2
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptoimpl import analyze  # noqa: E402


def snapshot() -> dict:
    bundle = analyze.analyze_dir(os.path.join(ROOT, "samples"))
    # ⚠ 这张表必须覆盖**全部**结论关系。原先只有四类，漏了 confirmed——
    # 于是"某条阴性规则在改动后不再点亮"这种回归，回归比对器一声不吭。
    # 2026-09-26 补齐 confirmed 与新增的 weakness。
    # 判断标准很简单：export_souffle.OUTPUTS 里有几类，这里就得有几类。
    out = {"finding": [], "undetermined": [], "not_applicable": [],
           "global_finding": [], "confirmed": [], "weakness": []}
    for r in bundle["results"]:
        sid = r["session"]
        for f in r.get("findings", []):
            out["finding"].append([sid, f["rule"], f.get("subject", ""),
                                   f.get("detail", "")])
        for f in r.get("weaknesses", []):
            out["weakness"].append([sid, f["rule"], f.get("subject", ""),
                                    f.get("detail", "")])
        for c in r.get("confirmed", []):
            out["confirmed"].append([sid, c["rule"], c.get("reason", "")])
        for u in r.get("undetermined", []):
            out["undetermined"].append([sid, u.get("scope", ""),
                                        u.get("reason", "")])
        # constant_limits 是被 analyze.CONSTANT_SCOPES 从 undetermined 里拆出去的
        # 常驻能力声明（如 U09 的 chain-validation），在 Datalog 侧仍是同一个
        # undetermined 关系。比对必须合并，否则这 21 条的变化会整体漏检。
        for u in r.get("constant_limits", []):
            out["undetermined"].append([sid, u.get("scope", ""),
                                        u.get("reason", "")])
        for n in r.get("not_applicable", []):
            out["not_applicable"].append([sid, n.get("scope", ""),
                                          n.get("reason", "")])
    # global.raw 是未聚合的 global_finding 元组，与 Soufflé 的输出同粒度；
    # global.findings 是按 key 聚合后的展示视图，不适合做逐元组比对。
    for g in bundle["global"]["raw"]:
        out["global_finding"].append(list(g))
    return {k: sorted(map(tuple, v)) for k, v in out.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save")
    ap.add_argument("--check")
    a = ap.parse_args()
    snap = snapshot()
    counts = " / ".join(f"{k} {len(v)}" for k, v in snap.items())
    print(f"当前：{counts}")

    if a.save:
        with open(a.save, "w", encoding="utf-8") as f:
            json.dump({k: [list(t) for t in v] for k, v in snap.items()},
                      f, ensure_ascii=False, indent=1)
        print(f"已保存快照 -> {a.save}")
        return 0

    if a.check:
        ref = {k: sorted(map(tuple, v))
               for k, v in json.load(open(a.check, encoding="utf-8")).items()}
        # 只比对基线里出现过的会话。新增样本会合理地改变图谱规模与跨会话
        # 结论数（例如同一 CA 名下多了几个会话，X02 的波及面自然变大），
        # 那不是回归；**基线会话自身的结论变了才是**。
        base_sessions = {t[0] for t in ref["finding"]} | \
                        {t[0] for t in ref["undetermined"]} | \
                        {t[0] for t in ref["not_applicable"]} | \
                        {t[3] for t in ref["global_finding"]}
        idx = {"finding": 0, "undetermined": 0, "not_applicable": 0,
               "global_finding": 3, "confirmed": 0, "weakness": 0}
        # 结论元组里"身份维"的位置：把它剔掉之后还相同的两条元组，
        # 差异就只在证书指纹一类的身份值上，不是行为变化。
        # finding/weakness 是 (会话, 规则, 主体, 细节)，主体常是证书指纹；
        # global_finding 是 (规则, 主键, 取值, 会话)，取值常是证书指纹。
        drift_key = {"finding": (0, 1, 3), "weakness": (0, 1, 3),
                     "global_finding": (0, 1, 3), "confirmed": (0, 1, 2),
                     "undetermined": (0, 1, 2), "not_applicable": (0, 1, 2)}

        def classify_drift(rel, gone, added) -> str:
            """判断一批差异是"仅身份值位移"还是"行为变化"。

            存在的理由很具体：`gen_gm_cert_samples.py` 每次跑都给证书换一个
            随机序列号，于是重新生成样本后 finding 会冒出几十条"消失+新增"，
            而它们其实是同一批 (会话, 规则) 只换了证书指纹。
            比对器若只会把它们一股脑标红，人很快就会学会**整片红都略过**——
            那时真正的回归也会被一起略过。所以这里替操作者把话说明白。
            """
            ks = drift_key.get(rel)
            if not ks or not gone or not added:
                return ""
            proj = lambda ts: {tuple(t[i] for i in ks) for t in ts}   # noqa: E731
            if proj(gone) == proj(added) and len(gone) == len(added):
                return ("⚠ 但**消失与新增是同一批 (会话, 规则, 结论文本)**，"
                        "差异只在证书指纹一类的身份值上 —— 这是样本重新生成的"
                        "痕迹（证书序列号随机），不是行为回归。"
                        "若刚跑过 gen_gm_cert_samples.py，属预期；否则要查。")
            return "❗ 消失与新增**不是**同一批结论，这是真正的行为变化，必须逐条看。"

        bad = 0
        for rel in ("finding", "undetermined", "not_applicable",
                    "global_finding", "confirmed", "weakness"):
            i = idx[rel]
            if rel not in ref:
                # 旧快照没有这一类。不能当作"一致"静静放过——那正是漏比一
                # 整类结论的路径；也不该当作回归。如实说明，要求重存基线。
                print(f"⚠ {rel}：基线快照中不存在该类（快照早于本类引入），"
                      f"现有 {len(snap.get(rel, []))} 条未参与比对，请重存基线")
                continue
            old = set(ref.get(rel, []))
            new = {t for t in snap.get(rel, []) if t[i] in base_sessions}
            gone, added = sorted(old - new), sorted(new - old)
            if gone or added:
                bad += 1
                print(f"\n❌ {rel}：基线 {len(old)} → 现在 {len(new)}（限基线会话）")
                verdict = classify_drift(rel, gone, added)
                if verdict:
                    print(f"   {verdict}")
                for t in gone[:12]:
                    print(f"   - 消失 {t}")
                for t in added[:12]:
                    print(f"   + 新增 {t}")
                if len(gone) > 12 or len(added) > 12:
                    print(f"   …（共消失 {len(gone)}、新增 {len(added)}）")
            else:
                print(f"✅ {rel}：{len(new)} 条，逐元组一致")
        extra = {rel: len(snap[rel]) - len({t for t in snap[rel]
                                            if t[idx[rel]] in base_sessions})
                 for rel in snap}
        if any(extra.values()):
            print(f"\n（基线之外的新样本贡献：{extra}）")
        return 2 if bad else 0

    ap.error("需要 --save 或 --check")
    return 1


if __name__ == "__main__":
    sys.exit(main())
