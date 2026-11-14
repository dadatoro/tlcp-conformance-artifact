"""analyze — 把抽取事实喂进规则引擎，产出带证据链的结论。

两级求值
--------
**单会话**：每个 pcap 各自建引擎，跑 rules.dl。结论在一次握手的边界内闭合。
**跨会话**：把全体会话的事实与单会话结论合并成一个图，跑 global.dl。
这一级得出的结论（证书复用、签发者波及面、随机值重复、身份换证书）
单会话规则在原理上得不出来——实体对齐带来了新的可判定性，
这正是本体知识图谱在这套方案里的实际作用，而不是装饰。
"""

from __future__ import annotations

import json
import re
import os
import time
import traceback

from . import ontology as onto_mod
from .datalog import DatalogError, Engine, parse_program
from .facts import extract, load_params

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# 与具体样本无关的常驻能力声明：在报告里单独成节，不作为"本会话有疑点"的标记
CONSTANT_SCOPES = {"chain-validation"}


# 看起来像"覆盖范围标签"而非人话理由的字符串（U 组第二个参数）
_SCOPE_TAG = re.compile(r"^(all|[A-Za-z]+-(group|absence|validation))$")


def index_annotations(src: str, origin: str, meta: dict) -> list:
    """扫出 `%@ ID` 标注，并判定每条子句的**性质**。

    放在这里而不是后端里，是因为两处都要用：加载期拿它做门禁，
    界面拿它渲染规则索引。同一份解析逻辑只能有一份，否则门禁通过了
    而界面显示的是另一回事。

    子句分四类，**只有前两类有严重度**：
      finding   判定规则，命中即产出告警；
      weakness  合规但安全属性弱。判定对象与 finding 同样确定，但它断言的
                不是"违反了条款"而是"符合条款且安全属性弱"。单列一类是
                为了让两者的分母从一开始就分开——合并进 finding 再靠下游
                过滤，迟早会有一处忘了过滤；
      boundary  U 组边界声明，产出 undetermined / not_applicable。
                它描述的是"这件事我判不了"，给它安一个严重度等于把
                "没看见"误报成"有缺陷"，是本项目明确要避免的失真；
      view      中间视图，既非结论也非声明，只被其它规则复用。
    """
    lines = src.splitlines()
    out = []
    for i, line in enumerate(lines):
        t = line.strip()
        if not t.startswith("%@"):
            continue
        cid = t[2:].strip()
        buf = []
        for ln in lines[i + 1:]:
            buf.append(ln)
            if ln.rstrip().endswith("."):
                break
        body = "\n".join(buf)
        head = body.split(":-")[0]
        pm = re.match(r"\s*([a-z_][A-Za-z0-9_]*)", head)
        pred = pm.group(1) if pm else ""
        lits = re.findall(r'"([^"]*)"', head)
        rid = cid[:-1] if (len(cid) > 1 and cid[-1].islower()
                           and cid[:-1] in meta) else cid

        if pred in ("finding", "global_finding", "weakness"):
            m = meta.get(rid, {})
            d = {"kind": "weakness" if pred == "weakness" else "finding",
                 "title": m.get("title", ""),
                 "severity": m.get("severity", ""), "sr": m.get("sr", ""),
                 "scope": m.get("scope", "single_session"),
                 # 规则头里写的那个 ID，供门禁与 %@ 标注比对
                 "head_id": lits[0] if lits else ""}
        elif pred in ("undetermined", "not_applicable"):
            reason = max(lits, key=len) if lits else ""
            if not reason or _SCOPE_TAG.match(reason):
                reason = "理由由事实提供（非字面量）"
            cover = next((l for l in lits if _SCOPE_TAG.match(l)), "")
            d = {"kind": "boundary", "title": reason, "severity": "", "sr": "",
                 "scope": cover or "all", "head_id": ""}
        else:
            d = {"kind": "view", "title": f"{pred}/{head.count(',') + 1}",
                 "severity": "", "sr": "", "scope": "", "head_id": ""}

        d.update({"clause_id": cid, "rule": rid, "head": pred,
                  "line": i + 1, "origin": origin})
        out.append(d)
    return out


def load_rules() -> tuple:
    """加载本体 → 加载规则 → 三道门禁。任一不过即报错，绝不带病运行。"""
    onto = onto_mod.load()

    with open(os.path.join(RULES_DIR, "rules.dl"), encoding="utf-8") as f:
        local_src = f.read()
    # 国密 G 组与 rules.dl 同属单会话规则，拼在一起求值。分文件只是为了
    # 让"哪些规则属于国密扩展"一眼可见，语义上与写在同一个文件里等价。
    with open(os.path.join(RULES_DIR, "gm.dl"), encoding="utf-8") as f:
        gm_src = f.read()
    # PKI 组（证书路径 / 验签 / 吊销，2026-09-29）同理
    with open(os.path.join(RULES_DIR, "pki.dl"), encoding="utf-8") as f:
        pki_src = f.read()
    local_src = local_src + "\n" + gm_src + "\n" + pki_src
    with open(os.path.join(RULES_DIR, "global.dl"), encoding="utf-8") as f:
        global_src = f.read()
    local_rules = parse_program(local_src)
    global_rules = parse_program(global_src)

    with open(os.path.join(RULES_DIR, "rule_meta.json"), encoding="utf-8") as f:
        meta = json.load(f)

    # 门禁 ①：规则里的每个谓词都必须在本体中声明，且元数一致
    onto.check_rules(local_rules)
    onto.check_rules(global_rules)

    # 门禁 ②：规则 ID 与元数据严格一一对应。
    # 规则被静默吞掉（元数不符、注释切断字符串等）是最危险的失效模式——
    # 它不报错，只是从此不再告警，所以在加载期就断言两边相等。
    prog_ids = set()
    weak_ids = set()
    for r in local_rules + global_rules:
        if r.head.rel in ("finding", "weakness") and len(r.head.terms) >= 2:
            if isinstance(r.head.terms[1], str):
                prog_ids.add(r.head.terms[1])
                if r.head.rel == "weakness":
                    weak_ids.add(r.head.terms[1])
        if r.head.rel == "global_finding" and r.head.terms:
            if isinstance(r.head.terms[0], str):
                prog_ids.add(r.head.terms[0])
    meta_ids = {k for k in meta if not k.startswith("_")}
    if prog_ids != meta_ids:
        raise DatalogError(
            f"规则与元数据不一致：仅在规则中={sorted(prog_ids - meta_ids)}，"
            f"仅在元数据中={sorted(meta_ids - prog_ids)}")

    # 门禁 ②b：结论类别在元数据与规则头之间必须一致。
    # `class: "weak"` 与规则头 `weakness(...)` 是同一件事的两处记载，
    # 一处改了另一处没改，后果是**静默的**：报告会把一条合规配置渲染成
    # 违规（或反之），而没有任何断言会红。这正是要在加载期钉住的理由。
    meta_weak = {k for k, m in meta.items()
                 if not k.startswith("_") and m.get("class") == "weak"}
    if weak_ids != meta_weak:
        raise DatalogError(
            f"结论类别不一致：规则头为 weakness 但元数据未标 class=weak "
            f"的={sorted(weak_ids - meta_weak)}；元数据标了 class=weak 但"
            f"规则头是 finding 的={sorted(meta_weak - weak_ids)}")
    # 同一条规则不得既产 finding 又产 weakness —— 那样它到底算不算违规
    # 取决于哪条子句先命中，是一个无法向读者交代的结论。
    find_ids = {r.head.terms[1] for r in local_rules + global_rules
                if r.head.rel == "finding" and len(r.head.terms) >= 2
                and isinstance(r.head.terms[1], str)}
    if find_ids & weak_ids:
        raise DatalogError(
            f"规则 {sorted(find_ids & weak_ids)} 同时产出 finding 与 weakness："
            f"同一规则不能既判违规又判合规但弱")

    # 门禁 ③：每条规则必须绑定到真实存在的 SpecClause。
    # 引用不到条款的结论，在评审场合等于没有依据。
    onto.check_rule_clauses(meta)

    # 门禁 ④：`%@ ID` 标注必须与规则头里写的 ID 一致。
    # 标注是界面与文档定位规则的唯一锚点，写错了不影响求值，
    # 于是永远不会有人发现 —— 界面上却会把 A 规则的原文指给 B 规则。
    ann = (index_annotations(local_src, "local", meta) +
           index_annotations(global_src, "global", meta))
    bad = [f'{a["origin"]}:{a["line"]} 标注 %@{a["clause_id"]} '
           f'但规则头写的是 "{a["head_id"]}"'
           for a in ann
           if a["kind"] in ("finding", "weakness") and a["head_id"]
           and a["head_id"] != a["rule"]]
    if bad:
        raise DatalogError("规则标注与规则头不一致：" + "；".join(bad))
    # 反向：每条 finding 规则都得有 %@ 标注，否则界面索引里就看不到它
    annotated = {a["rule"] for a in ann if a["kind"] in ("finding", "weakness")}
    if annotated != meta_ids:
        raise DatalogError(
            f"规则标注缺失或多余：仅在标注中={sorted(annotated - meta_ids)}，"
            f"仅在元数据中={sorted(meta_ids - annotated)}")

    return {"onto": onto, "local": local_rules, "global": global_rules,
            "meta": meta, "local_src": local_src, "global_src": global_src,
            "annotations": ann}


def _mk_finding(tup, meta, eng, kind="finding") -> dict:
    if kind in ("finding", "weakness"):
        sess, rid, subject, detail = tup
        key = subject
    else:
        rid, key, detail, sess = tup
        subject = key
    m = meta.get(rid, {})
    proof = eng.proof(kind, tup)
    uniq, seen = [], set()
    for _, _, e in proof:
        if not e or e.get("frame", -1) < 0:
            continue
        k = (e.get("session", ""), e["frame"], e["file_offset"], e["length"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return {
        "rule": rid, "title": m.get("title", rid),
        "severity": m.get("severity", "medium"), "sr": m.get("sr", "SR-1"),
        "spec": m.get("spec", ""), "clauses": m.get("clauses", []),
        "impact": m.get("impact", ""), "remediation": m.get("remediation", ""),
        "citation_caveat": m.get("citation_caveat", ""),
        "advisory": bool(m.get("advisory")),
        "session": sess, "subject": subject, "detail": detail,
        "message": m.get("template", "{detail}").replace(
            "{detail}", str(detail)).replace("{subject}", str(subject)
        ).replace("{key}", str(key)),
        "proof": [{"depth": d, "line": l, "evidence": e} for d, l, e in proof],
        "evidence": uniq,
    }


def analyze_pcap(path: str, registry: dict, bundle: dict) -> dict:
    sid = os.path.splitext(os.path.basename(path))[0]
    try:
        return _analyze(path, registry, bundle)
    except Exception as e:
        # 单个样本失败不能拖垮整批分析，也不能被静默跳过：
        # 失败本身作为"不可判定"进入报告。
        return {
            "session": sid,
            "summary": {"session": sid, "pcap": os.path.basename(path),
                        "notes": [f"分析失败：{type(e).__name__}: {e}"]},
            "findings": [], "undetermined": [
                {"scope": "all",
                 "reason": f"分析失败，本样本未得出任何结论：{type(e).__name__}: {e}"}],
            "constant_limits": [], "not_applicable": [], "confirmed": [],
            "weaknesses": [],
            "error": traceback.format_exc(limit=3),
            "stats": {"base_facts": 0, "derived_facts": 0, "iterations": 0,
                      "extract_ms": 0.0, "reason_ms": 0.0},
            "facts": [], "_facts_ev": [],
        }


def _analyze(path: str, registry: dict, bundle: dict) -> dict:
    onto, rules, meta = bundle["onto"], bundle["local"], bundle["meta"]
    t0 = time.perf_counter()
    x = extract(path, registry)
    # 门禁 ④：抽取层发出的每条事实都必须符合本体声明
    onto.check_facts(x.facts, where=f"样本 {x.sid}")
    # 抽取层发出的关系不得标为 kind: derived——那会让 Soufflé 导出漏掉它们的
    # .facts，以它们为前提的规则在另一个引擎上静默失效（kx_branch 栽过一次）
    onto.check_emitted_kinds({f[0] for f in x.facts})
    t_extract = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    eng = Engine()
    for rel, tup, ev in x.facts:
        eng.add_fact(rel, tup, ev)
    n_base = sum(len(v) for v in eng.facts.values())
    iters = eng.run(rules)
    t_reason = (time.perf_counter() - t1) * 1000
    n_all = sum(len(v) for v in eng.facts.values())

    findings = [_mk_finding(t, meta, eng) for t in eng.query("finding")]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"]))

    # 合规但安全属性弱：单独一条通路，从查询到返回全程不与 findings 合流。
    weaknesses = [_mk_finding(t, meta, eng, kind="weakness")
                  for t in eng.query("weakness")]
    weaknesses.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"]))

    undet, constant = [], []
    for _, scope, reason in eng.query("undetermined"):
        (constant if scope in CONSTANT_SCOPES else undet).append(
            {"scope": scope, "reason": reason})
    na = [{"scope": s, "reason": r} for _, s, r in eng.query("not_applicable")]

    # 阴性结论：规则前提链**走到了尽头且判定为合规**。
    # 这与 `expected_absent`（规则没命中）不是一回事——后者无法区分
    # "检查通过了"和"前提根本没成立所以整条规则沉默"。阴性结论是
    # 闭世界否定的自证：V 规则点亮，才说明同条款的阳性规则前提可达。
    confirmed = [{"rule": rule, "reason": reason,
                  "title": meta.get(rule, {}).get("title", "")}
                 for _, rule, reason in eng.query("confirmed")]
    confirmed.sort(key=lambda c: (c["rule"], c["reason"]))

    return {
        "session": x.sid, "summary": x.summary, "findings": findings,
        "weaknesses": weaknesses,
        "undetermined": undet, "constant_limits": constant, "not_applicable": na,
        "confirmed": confirmed,
        "stats": {"base_facts": n_base, "derived_facts": n_all - n_base,
                  "iterations": iters, "extract_ms": round(t_extract, 2),
                  "reason_ms": round(t_reason, 2)},
        "facts": [(rel, list(tup)) for rel, tup, _ in x.facts],
        "_facts_ev": x.facts,
    }


# ------------------------------------------------------------- 跨会话求值
def analyze_global(results: list, bundle: dict) -> dict:
    """在全体会话的并集上求值 —— 知识图谱真正发挥作用的一层。"""
    onto, rules, meta = bundle["onto"], bundle["global"], bundle["meta"]
    eng = Engine()
    t0 = time.perf_counter()
    for r in results:
        for rel, tup, ev in r.get("_facts_ev", []):
            # 证据带上会话标识：跨会话结论的字节级证据分布在多个 pcap 中，
            # 不标注来源就无法回溯
            e = dict(ev, session=r["session"]) if ev else None
            eng.add_fact(rel, tup, e)
        # 单会话结论也进图：X02 的"签发者波及面"需要知道哪些证书已被判缺陷
        for f in r["findings"]:
            eng.add_fact("finding", (f["session"] if f.get("session") else r["session"],
                                     f["rule"], f["subject"], f["detail"]))
    n_base = sum(len(v) for v in eng.facts.values())
    iters = eng.run(rules)
    ms = (time.perf_counter() - t0) * 1000

    raw = [_mk_finding(t, meta, eng, kind="global_finding")
           for t in eng.query("global_finding")]

    # 按 (规则, 主键) 聚合：一条跨会话结论涉及多个会话，报告里应是一条而非 N 条
    groups: dict = {}
    for f in raw:
        k = (f["rule"], f["subject"])
        g = groups.setdefault(k, {
            "rule": f["rule"], "key": f["subject"], "title": f["title"],
            "severity": f["severity"], "sr": f["sr"], "spec": f["spec"],
            "clauses": f["clauses"], "impact": f["impact"],
            "remediation": f["remediation"], "advisory": f["advisory"],
            "sessions": [], "details": [], "proof": f["proof"],
            "evidence": f["evidence"],
        })
        if f["session"] not in g["sessions"]:
            g["sessions"].append(f["session"])
        if f["detail"] not in g["details"]:
            g["details"].append(f["detail"])
    out = list(groups.values())
    for g in out:
        g["sessions"].sort()
        g["details"].sort()
        g["message"] = meta.get(g["rule"], {}).get("template", "{key}") \
            .replace("{key}", str(g["key"])) \
            .replace("{detail}", "、".join(str(d) for d in g["details"][:6])) \
            .replace("{subject}", str(g["key"]))
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"],
                            str(f["key"])))
    return {"findings": out, "engine": eng,
            # 保留未聚合的原始元组：报告里按 (规则, 主键) 聚合便于阅读，
            # 但与 Soufflé 比对时必须用逐条原始事实，
            # 否则"会话 × 取值"的笛卡尔积会造出根本不存在的差异
            "raw": [list(t) for t in eng.query("global_finding")],
            "stats": {"base_facts": n_base, "iterations": iters,
                      "reason_ms": round(ms, 2),
                      "derived": len(eng.facts.get("global_finding", ()))}}


def analyze_dir(sample_dir: str) -> dict:
    # 基准自带信任锚与吊销源（samples/pki_trust/）时自动启用，并关闭联网（见 cryptoimpl/pki/trust.py）
    from .pki import trust as _TR
    _TR.configure_for_samples(sample_dir)
    registry = load_params()
    bundle = load_rules()

    gt_path = os.path.join(sample_dir, "ground_truth.json")
    ground_truth = {}
    if os.path.exists(gt_path):
        with open(gt_path, encoding="utf-8") as f:
            ground_truth = json.load(f)
    expected_global = (ground_truth.pop("_global", {}) or {}).get("expected_rules", [])
    # 样本出处：由 gen_samples.py 在**采集当时**写入，不是报告渲染时现查的
    sample_provenance = ground_truth.pop("_provenance", {}) or {}

    # ground_truth.json 即基准清单：只分析清单内的样本。
    # 目录里可能留有历史版本 pcap（见 samples/_archive），以清单为准
    # 可保证评测口径稳定可复现。
    names = ([f"{k}.pcap" for k in ground_truth] if ground_truth
             else [n for n in sorted(os.listdir(sample_dir)) if n.endswith(".pcap")])

    results = []
    for name in sorted(names):
        p = os.path.join(sample_dir, name)
        if os.path.exists(p):
            results.append(analyze_pcap(p, registry, bundle))

    glob = analyze_global(results, bundle)

    return {
        "results": results,
        "global": {"findings": glob["findings"], "stats": glob["stats"],
                   "raw": glob["raw"], "expected_rules": expected_global},
        "global_engine": glob["engine"],
        "ground_truth": ground_truth,
        "rule_meta": bundle["meta"],
        "rule_count": len({k for k in bundle["meta"] if not k.startswith("_")}),
        "clause_count": len(bundle["local"]) + len(bundle["global"]),
        "program": bundle["local_src"],
        "global_program": bundle["global_src"],
        "ontology": bundle["onto"],
        "params_provenance": registry["_sources"],
        "params_derivations": registry["_derivations"],
        "sample_provenance": sample_provenance,
    }


def score(bundle: dict) -> dict:
    """对照 ground truth 计算逐规则命中情况。

    口径说明（必须与结果一起呈现，否则指标会被误读）：
    ground truth 标注的是**注入的缺陷**。样本里还会存在"非注入但确实成立"
    的次生缺陷（例如强制 TLS 1.0 时必然协商到非 AEAD 套件），这类命中计入
    `extra` 单独列出、逐条人工确认——算成误报会低估工具，算成命中会高估。
    另外，样本与被测代码同源，因此这里的检出率**不能**当作泛化性能指标，
    只能说明"规则按设计意图工作"。

    **weakness 类结论不进 tp/fn/extra/recall**：它断言的是"合规但安全属性
    弱"，与"检出了注入的缺陷"是两个正交的轴，混进同一个分母会让检出率
    这个指标失去意义。它有自己的一组计数（weak_ok / weak_missing）。
    `expected_absent` 是唯一横跨两类的断言——它的含义是"该规则不得开火"，
    与规则头是哪一类无关，因此按两类的并集判定（这是更强的断言）。
    """
    tp = fn = extra = 0
    absent_ok = absent_violated = 0
    conf_ok = conf_missing = 0
    conf_absent_ok = conf_absent_violated = 0
    weak_ok = weak_missing = weak_extra = 0
    per_sample = []
    for r in bundle["results"]:
        gt = bundle["ground_truth"].get(r["session"], {})
        expected = set(gt.get("expected_rules", []))
        got = {f["rule"] for f in r["findings"]}
        got_weak = {f["rule"] for f in r.get("weaknesses", [])}
        hit, miss, ex = expected & got, expected - got, got - expected
        tp += len(hit); fn += len(miss); extra += len(ex)
        # expected_weakness：断言"合规但弱"类结论确实点亮。
        # 与 expected_rules 分开统计，两个分母永不相加。
        expweak = set(gt.get("expected_weakness", []))
        wmiss = sorted(expweak - got_weak)
        wextra = sorted(got_weak - expweak)
        weak_ok += len(expweak) - len(wmiss)
        weak_missing += len(wmiss)
        weak_extra += len(wextra)
        # expected_absent：**明确断言不应命中**的规则。
        # 剖面隔离的正确性只能这样验证——"预期命中"验证不了"D04 不该在
        # TLCP 会话上开火"，因为不写规则它也不会命中。必须显式断言。
        # 按 finding ∪ weakness 判定：换一个规则头不该成为绕过断言的方式。
        absent = set(gt.get("expected_absent", []))
        violated = sorted(absent & (got | got_weak))
        absent_ok += len(absent) - len(violated)
        absent_violated += len(violated)
        # expected_confirmed：断言**阴性规则确实点亮**。
        # 与 expected_absent 的区别是本质的：absent 只要求"没命中"，
        # 而前提写错、事实没发出、适用域门控过宽都会让规则沉默，
        # 于是 absent 照样全绿。confirmed 要求前提链真的走通并判为合规，
        # 是"规则还活着"的唯一正面证据。
        expconf = set(gt.get("expected_confirmed", []))
        gotconf = {c["rule"] for c in r.get("confirmed", [])}
        cmiss = sorted(expconf - gotconf)
        conf_ok += len(expconf) - len(cmiss)
        conf_missing += len(cmiss)
        # expected_confirmed_absent：断言**阴性规则不得在此样本上开火**。
        # V 规则若前提写宽了，会在不该确认的会话上下"合规"结论——那比漏报更糟，
        # 因为它是一个**字面为真、语义错误**的阴性结论（ECC 分支的 CKE 确实带
        # u16 前缀，但封装的是 SM2Cipher DER，不是 ClientECDHEParams）。
        cabsent = set(gt.get("expected_confirmed_absent", []))
        cviol = sorted(cabsent & gotconf)
        conf_absent_ok += len(cabsent) - len(cviol)
        conf_absent_violated += len(cviol)
        per_sample.append({
            "session": r["session"], "description": gt.get("description", ""),
            "expected": sorted(expected), "detected": sorted(got),
            "hit": sorted(hit), "missed": sorted(miss), "extra": sorted(ex),
            "expected_absent": sorted(absent), "absent_violated": violated,
            "expected_confirmed": sorted(expconf), "confirmed_missing": cmiss,
            "expected_confirmed_absent": sorted(cabsent),
            "confirmed_absent_violated": cviol,
            "expected_weakness": sorted(expweak), "weakness": sorted(got_weak),
            "weakness_missing": wmiss, "weakness_extra": wextra,
        })
    recall = tp / (tp + fn) if (tp + fn) else 1.0

    g = bundle.get("global", {})
    gexp = set(g.get("expected_rules", []))
    ggot = {f["rule"] for f in g.get("findings", [])}
    return {"tp": tp, "fn": fn, "extra": extra, "recall": recall,
            "absent_ok": absent_ok, "absent_violated": absent_violated,
            "confirmed_ok": conf_ok, "confirmed_missing": conf_missing,
            "confirmed_absent_ok": conf_absent_ok,
            "confirmed_absent_violated": conf_absent_violated,
            "weak_ok": weak_ok, "weak_missing": weak_missing,
            "weak_extra": weak_extra,
            "per_sample": per_sample,
            "global_expected": sorted(gexp), "global_detected": sorted(ggot),
            "global_missed": sorted(gexp - ggot),
            "global_extra": sorted(ggot - gexp)}
