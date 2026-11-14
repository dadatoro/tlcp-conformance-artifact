"""selftest —— 检测工具的上电自检、错误状态与判据库指纹。

借用密码模块自测试的框架（GM/T 0028 / ISO/IEC 19790 的"自测试失败即进入错误状态、
禁止数据输出"），约束检测工具自己：**这把尺开机不自检、自检不合格，就不许量。**

两类自检，分工与密码模块的"上电自测试 / 发布前全量测试"对应：

* 上电自检（本模块 power_on_self_test，秒级，每次出报告前强制执行，不可关闭；手动触发同此）：
    1. 判据库可加载：本体、规则、条款库经加载期门禁（元数、类型、分层、条款溯源）；
    2. 已知答案测试：SM3 国标向量、SM2 曲线方程判定、推理引擎的分层否定与三值语义、小标量私钥判定（2026-11-04）；
    2′. 全量规则自检（2026-10-03）：全部规则在全部基准会话上逐条比对期望结论，并核对每条
       规则都有阳性样本或登记了运行时构造方式；
    3. 判据库指纹、基准指纹与自检凭证一致：凭证由 tools/verify.py 全量门禁通过后写出，
       记录"哪一版判据通过了全量自检"。指纹不符 = 判据改过而未重新校准。
* 发布前自检（tools/verify.py，分钟级）：全量样本回归、双引擎、变异测试……
  全部通过才写凭证。凭证是上电自检第 3 项的依据。

任何一项失败：不生成报告、不输出结论，只输出失败项（错误状态）。
开发时可用 --allow-uncalibrated 越过第 3 项，但报告会带醒目的"未校准"标记，
且第 1、2 项无论如何不可越过——它们失败意味着工具此刻给出的结论本身不可信。

判据库指纹覆盖的文件（CRITERIA_FILES）就是"判定链上的判据"，
与《检测工具开源审查范围》A 档一致。代码本身不进指纹——代码改动由 git 追踪，
判据改动由指纹在报告层面暴露，二者互补。
"""
from __future__ import annotations

import hashlib
import json
import os
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT_PATH = os.path.join(ROOT, "out", "selftest_certificate.json")

# 判定链上的判据。顺序固定、路径相对仓库根，保证跨机器可复算。
CRITERIA_FILES = (
    "rules/rules.dl",
    "rules/pki.dl",
    "rules/gm.dl",
    "rules/global.dl",
    "rules/rule_meta.json",
    "ontology/cryptoproto-onto.yaml",
    "ontology/spec_clauses.yaml",
    "data/params.json",
)


class SelfTestFailure(RuntimeError):
    """进入错误状态。携带全部失败项，调用方只应打印它们并退出。"""

    def __init__(self, failures: list):
        self.failures = failures
        super().__init__("；".join(f"{n}: {d}" for n, d in failures))


# ---------------------------------------------------------------- 代码与环境指纹（2026-10-17，审稿意见 M12）
# 判据指纹只覆盖判据；解析器、计算模块、主动判据工具与自检代码此前不进任何摘要，
# 而本项目目录**不在 git 管理下**（2026-10-17 核实），"代码由 git 追踪"并不成立。
# 于是单独算代码指纹，写进凭证与报告：代码一改，凭证即与之不符（按"未校准"处理）。
CODE_GLOBS = (
    "cryptoimpl/**/*.py", "run_demo.py",
    "tools/msverify/*.py",                                   # 判据 I
    "tools/pms_probe/*.py", "tools/pms_probe/*.go",          # 判据 I：畸形 PMS 探针（2026-11-02）
    "tools/padding_oracle/*.py", "tools/padding_oracle/craft/*.py",
    "tools/padding_oracle/craft/*.go",                       # 判据 II
    "tools/c1_probe/*.py", "tools/c1_probe/*.go",            # 判据 III
    "docker/tlcp-lab/harness/*.sh",                          # 主动判据的实验编排
)
BUILD_ENV = os.path.join(ROOT, "docker", "tlcp-lab", "out", "build_env.json")


def code_fingerprint() -> dict:
    import glob as _g
    files = sorted({p for g in CODE_GLOBS for p in _g.glob(os.path.join(ROOT, g), recursive=True)
                    if "__pycache__" not in p})
    h, per = hashlib.sha256(), {}
    for p in files:
        with open(p, "rb") as f:
            d = hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()
        rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
        per[rel] = d
        h.update(rel.encode() + b"\0" + d.encode() + b"\n")
    return {"algorithm": "sha256", "digest": h.hexdigest(), "files": len(per)}


def environment_record() -> dict:
    """运行环境标识：Python 版本、平台，以及（若在实验室树内）容器镜像 ID 表的摘要。"""
    import platform as _pf
    rec = {"python": _pf.python_version(), "platform": _pf.platform(terse=True)}
    if os.path.exists(BUILD_ENV):
        with open(BUILD_ENV, "rb") as f:
            raw = f.read()
        rec["build_env_sha256"] = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
        try:
            j = json.loads(raw.decode("utf-8-sig"))
            rec["build_env_generated_at"] = j.get("generated_at", "")
            rec["images"] = {k: v.get("id", "") for k, v in (j.get("images") or {}).items()}
        except (ValueError, AttributeError):
            pass
    return rec


def criteria_fingerprint() -> dict:
    """判据库整体摘要 + 逐文件摘要。

    整体摘要 = SHA-256(依次拼接 "路径\\0逐文件摘要\\n")。
    行尾统一为 LF 后再算：同一版判据在 Windows 检出（CRLF）与 Linux 检出（LF）上
    必须得到同一个指纹，否则"第三方重算指纹核实报告"在跨平台时就不成立。
    """
    per = {}
    h = hashlib.sha256()
    for rel in CRITERIA_FILES:
        p = os.path.join(ROOT, rel)
        with open(p, "rb") as f:
            data = f.read().replace(b"\r\n", b"\n")
        d = hashlib.sha256(data).hexdigest()
        per[rel] = d
        h.update(rel.encode() + b"\0" + d.encode() + b"\n")
    return {"algorithm": "sha256", "digest": h.hexdigest(), "files": per}


# ---------------------------------------------------------------- 已知答案测试

def _kat_sm3() -> str | None:
    # GB/T 32905—2016 附录 A 示例 1。用 hashlib：这里测的是"运行环境的 SM3 可用且正确"，
    # 纯 Python 实现另由 T24 覆盖；两者都失败的环境不应出报告。
    want = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    try:
        got = hashlib.new("sm3", b"abc").hexdigest()
    except ValueError:
        return "运行环境不提供 SM3（hashlib）"
    return None if got == want else f"SM3('abc') = {got[:16]}…，与国标向量不符"


def _kat_curve() -> str | None:
    from cryptoimpl import eccurve as EC
    bad = EC.self_test()
    return "；".join(bad) if bad else None


def _kat_weakscalar() -> str | None:
    """小标量私钥判定（G30/G31，2026-11-04）：已知小私钥（含 n−5）必须求出原值，随机私钥必须判区间外。"""
    from cryptoimpl import weakscalar as WS
    bad = WS.self_test()
    return "；".join(bad) if bad else None


def _kat_engine() -> str | None:
    """最小程序覆盖三件事：正向推导、分层否定、否定不得把"缺证据"当"安全"。"""
    from cryptoimpl import datalog as D
    prog = D.parse_program(
        'seen(S) :- obs(S, "x").\n'
        'ok(S) :- sess(S), seen(S).\n'
        'bad(S) :- sess(S), !seen(S).\n'
    )
    e = D.Engine()
    for s in ("s1", "s2"):
        e.add_fact("sess", (s,))
    e.add_fact("obs", ("s1", "x"))
    e.run(prog)          # Engine.run 自行分层（与 analyze.py 同一入口）
    got = (e.query("ok"), e.query("bad"))
    want = ([("s1",)], [("s2",)])
    return None if got == want else f"最小程序求值 {got}，应为 {want}"


def _load_criteria() -> str | None:
    try:
        from cryptoimpl.analyze import load_rules
        load_rules()
        from cryptoimpl.facts import load_params
        load_params()
    except Exception as e:  # noqa: BLE001 —— 任何异常都意味着判据库不可用
        return f"{type(e).__name__}: {e}"
    return None


# ---------------------------------------------------------------- 全量规则自检（2026-10-03）
# 每次上电、每次手动触发都把**全部规则**在**全部基准会话**上跑一遍，逐条比对 ground truth。
# 基准 96 会话约 4 秒，代价可接受；省掉它，"判据库能加载"就只证明了语法，不证明语义。
# 覆盖下限：每条规则要么在基准里有阳性样本（单会话 expected_rules / weakness，或跨会话
# _global），要么在 NO_RESIDENT_POSITIVE 里写明由哪项运行时门禁构造——缺登记即失败。
SAMPLES_DIR = os.path.join(ROOT, "samples")
NO_RESIDENT_POSITIVE = {
    "G22": "阳性需外部验签预言机（Kali 上的 Tongsuo/GmSSL/openHiTLS），由 verify.py T21 在注册后端后构造",
}


def benchmark_fingerprint() -> dict:
    """基准样本与 ground truth 的摘要。不进判据指纹（样本不是判据），单独记进凭证：
    否则改掉样本或期望值，能让全量规则自检"通过"一版被篡改过的基准。"""
    import glob as _g
    files = sorted(_g.glob(os.path.join(SAMPLES_DIR, "*.pcap"))) + [os.path.join(SAMPLES_DIR, "ground_truth.json")]
    h, per = hashlib.sha256(), {}
    for p in files:
        with open(p, "rb") as f:
            data = f.read()
        if p.endswith(".json"):
            data = data.replace(b"\r\n", b"\n")
        d = hashlib.sha256(data).hexdigest()
        rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
        per[rel] = d
        h.update(rel.encode() + b"\0" + d.encode() + b"\n")
    return {"algorithm": "sha256", "digest": h.hexdigest(), "files": len(per)}


def full_rule_selftest() -> tuple:
    """返回 (错误文本或 None, 统计)。任何漏报、多报、阴性缺失、本不该亮的亮了、覆盖缺登记，都算失败。"""
    try:
        from cryptoimpl.analyze import analyze_dir, score
        b = analyze_dir(SAMPLES_DIR)
        s = score(b)
    except Exception as e:  # noqa: BLE001
        return f"全量规则自检无法运行：{type(e).__name__}: {e}", {}
    bad = {k: s[k] for k in ("fn", "extra", "absent_violated", "confirmed_missing",
                             "confirmed_absent_violated", "weak_missing", "weak_extra") if s.get(k)}
    if s.get("global_missed") or s.get("global_extra"):
        bad["global"] = {"missed": s["global_missed"], "extra": s["global_extra"]}
    with open(os.path.join(SAMPLES_DIR, "ground_truth.json"), encoding="utf-8") as f:
        gt = json.load(f)
    with open(os.path.join(ROOT, "rules", "rule_meta.json"), encoding="utf-8") as f:
        rules = [k for k in json.load(f) if not k.startswith("_")]
    lit = set(s.get("global_expected", []))
    for k, e in gt.items():
        if not k.startswith("_"):
            lit |= set(e.get("expected_rules", [])) | set(e.get("expected_weakness", []))
    uncovered = [r for r in rules if r not in lit and r not in NO_RESIDENT_POSITIVE]
    if uncovered:
        bad["规则无阳性样本且未登记"] = uncovered
    stats = {"sessions": len(b["results"]), "rules": len(rules),
             "rules_with_resident_positive": len([r for r in rules if r in lit]),
             "tp": s["tp"], "confirmed_ok": s["confirmed_ok"], "absent_ok": s["absent_ok"]}
    if bad:
        return "；".join(f"{k}={v}" for k, v in bad.items()), stats
    return None, stats


def read_certificate() -> dict | None:
    if not os.path.exists(CERT_PATH):
        return None
    with open(CERT_PATH, encoding="utf-8") as f:
        return json.load(f)


def _write(obj: dict) -> None:
    os.makedirs(os.path.dirname(CERT_PATH), exist_ok=True)
    with open(CERT_PATH, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def revoke_certificate(reason: str) -> dict:
    """撤销 = 写一条显式的撤销记录，而不是删文件。

    两个理由：① "从未签发"与"签发后因门禁失败被撤销"是两件事，删文件会把后者抹成前者；
    ② 部署环境未必允许删文件（本项目的挂载目录即如此，2026-09-29 实测 os.remove 被拒）。
    """
    rec = {"revoked": True, "reason": reason,
           "revoked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    _write(rec)
    return rec


def write_certificate(passed: int, failed: int, extra: dict | None = None) -> dict:
    """由 tools/verify.py 在全量门禁 **0 失败** 时调用；有失败则撤销旧凭证。"""
    if failed:
        revoke_certificate(f"全量门禁 {failed} 项失败")
        return {}
    cert = {"criteria_fingerprint": criteria_fingerprint()["digest"],
            "benchmark_fingerprint": benchmark_fingerprint()["digest"],
            "code_fingerprint": code_fingerprint()["digest"],
            "environment": environment_record(),
            "gates_passed": passed, "gates_failed": 0,
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "issued_by": "tools/verify.py",
            # 在哪台机器上签发：判据库指纹与机器无关，但运行环境（Python / 密码库版本）会影响
            # 交叉校验类门禁，第三方复核时需要知道
            "host": __import__("platform").node(),
            "python": __import__("platform").python_version()}
    cert.update(extra or {})
    _write(cert)
    return cert


def power_on_self_test(allow_uncalibrated: bool = False, full: bool = True) -> dict:
    """上电自检。通过返回自检记录（写进报告与 findings.json）；失败抛 SelfTestFailure。

    full=True（默认，上电与手动触发均如此）：含全量规则自检与基准指纹核对，约数秒。
    full=False 只给单元测试用（例如测指纹逻辑时不想跑全基准），出报告路径不得使用。"""
    t0 = time.perf_counter()
    items, failures = [], []

    def run(name, fn, bypassable=False):
        err = fn()
        items.append({"name": name, "ok": err is None, "detail": err or ""})
        if err is not None:
            failures.append((name, err, bypassable))

    run("判据库加载与加载期门禁", _load_criteria)
    run("KAT：SM3（GB/T 32905 附录 A）", _kat_sm3)
    run("KAT：曲线方程判定（基点/翻位/越界/压缩点）", _kat_curve)
    run("KAT：推理引擎分层否定", _kat_engine)
    run("KAT：小标量私钥判定（SM2/P-256/P-384）", _kat_weakscalar)
    full_stats = {}

    def _full():
        err, st = full_rule_selftest()
        full_stats.update(st)
        return err
    if full:
        run("全量规则自检：全部规则 × 全部基准会话，逐条比对期望结论", _full)

    fp = criteria_fingerprint()
    bfp = benchmark_fingerprint() if full else {"digest": None}
    cfp = code_fingerprint()
    cert = read_certificate()

    def _calibrated():
        if cert is None:
            return "无自检凭证：尚未在当前判据上跑通 tools/verify.py 全量门禁"
        if cert.get("revoked"):
            return f"自检凭证已撤销（{cert.get('revoked_at', '')}）：{cert.get('reason', '')}"
        if cert.get("criteria_fingerprint") != fp["digest"]:
            return (f"判据库指纹 {fp['digest'][:16]}… 与凭证 "
                    f"{str(cert.get('criteria_fingerprint'))[:16]}… 不符：判据改动后未重新校准")
        if full and cert.get("benchmark_fingerprint") != bfp["digest"]:
            return (f"基准指纹 {bfp['digest'][:16]}… 与凭证 {str(cert.get('benchmark_fingerprint'))[:16]}… 不符："
                    "样本或期望结论被改动过，全量规则自检的'通过'不可采信")
        if cert.get("code_fingerprint") != cfp["digest"]:
            return (f"代码指纹 {cfp['digest'][:16]}… 与凭证 {str(cert.get('code_fingerprint'))[:16]}… 不符："
                    "解析、计算或主动判据代码改动后未重新跑全量门禁")
        return None
    run("判据库指纹与自检凭证一致", _calibrated, bypassable=True)

    hard = [(n, d) for n, d, b in failures if not b]
    soft = [(n, d) for n, d, b in failures if b]
    if hard or (soft and not allow_uncalibrated):
        raise SelfTestFailure(hard + soft)
    return {"state": "uncalibrated" if soft else "operational",
            "criteria_fingerprint": fp["digest"],
            "criteria_files": fp["files"],
            "benchmark_fingerprint": bfp["digest"],
            "code_fingerprint": cfp["digest"],
            "code_files": cfp["files"],
            "environment": environment_record(),
            "full_rule_selftest": full_stats,
            "certificate": cert,
            "items": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}
