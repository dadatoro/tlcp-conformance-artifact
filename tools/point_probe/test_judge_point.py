#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_judge_point.py —— judge_point 的测试（交接 #13 第 3 步）。用法：python3 test_judge_point.py（全过退出码 0）。

J1 端到端：toy_server（校验开/关、私钥奇偶可控）× probe_client × judge_point，TLS 1.2/1.3 × P-256/X25519。
J2 篡改：探针公钥、记录秘密、客户端 cls、服务端记录字节、基线、次数、对照缺失、无效连接——每种都必须改变结论或被标出。
J3 两次判定输出逐字节相同。
可选 --ossl DIR：再对已采集的 OpenSSL 3.0.2 数据（ossl13.jsonl/ossl12.jsonl）核对 12 个组合全为 rejected_at_key_share_processing。
"""
from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import judge_point as J  # noqa: E402
import probe_client as PC  # noqa: E402
import pointprobe as PP  # noqa: E402

FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        FAIL.append(msg)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start(check_mode, parity, *extra):
    port = free_port()
    p = subprocess.Popen([sys.executable, os.path.join(_HERE, "toy_server.py"), str(port), "--check", check_mode,
                          "--parity", parity, *extra], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    # 上面的探测连接会被服务端当成一次空连接处理，无害
    return p, port


PLAN = {"secp256r1": [("none", 3), ("h2c", 3), ("order2", 20), ("offcurve", 5)],
        "x25519": [("none", 3), ("h2c", 3), ("lowu", 5)]}


def collect(port, plan=PLAN) -> list:
    rows = []
    for ver in (13, 12):
        for gname, modes in plan.items():
            g = PP.GROUP_BY_NAME[gname]
            for mode, n in modes:
                for i in range(n):
                    rows.append(PC.probe_once("127.0.0.1", port, ver, g, mode, i, timeout=5.0))
    return rows


def judge_rows(named: dict) -> dict:
    groups = {}
    for tgt, rows in named.items():
        for r in rows:
            groups.setdefault((tgt, int(r["version"]), r["group"], r["mode"]), []).append(J.judge_row(r))
    v = J.judge(groups)
    return v


def V(v, tgt, ver, curve, mode):
    return v[f"{tgt}|tls1{ver - 10}|{curve}"][mode]["verdict"]


# ---------------------------------------------------------------- J1 端到端
procs = []
try:
    p1, port_nc = start("none", "random")
    p2, port_full = start("full", "random")
    p3, port_even = start("none", "even")
    p4, port_badfin = start("none", "odd", "--bad-finished")
    procs = [p1, p2, p3, p4]
    DATA = {"nocheck": collect(port_nc), "full": collect(port_full), "even": collect(port_even)}
    BADFIN = collect(port_badfin, {"secp256r1": [("none", 1), ("order2", 3)]})
finally:
    for p in procs:
        p.kill()

v = judge_rows(DATA)
for ver in (13, 12):
    check(V(v, "nocheck", ver, "secp256r1", "order2") == "violation", f"J1 tls1{ver - 10} 不校验 + 随机奇偶：order2 → violation")
    check(V(v, "nocheck", ver, "x25519", "lowu") == "violation", f"J1 tls1{ver - 10} 不做全零检查：lowu → violation")
    check(V(v, "full", ver, "secp256r1", "order2") == "rejected_at_key_share_processing",
          f"J1 tls1{ver - 10} 校验：order2 → rejected_at_key_share_processing")
    check(V(v, "full", ver, "x25519", "lowu") == "rejected_at_key_share_processing",
          f"J1 tls1{ver - 10} 全零检查：lowu → rejected_at_key_share_processing")
    check(V(v, "full", ver, "secp256r1", "offcurve") == "rejected_at_key_share_processing",
          f"J1 tls1{ver - 10} 校验：offcurve → rejected_at_key_share_processing")
    check(V(v, "nocheck", ver, "secp256r1", "offcurve") == "not_rejected_early",
          f"J1 tls1{ver - 10} 不校验：offcurve 与 h2c 同阶段失败 → not_rejected_early")
    # 局限的实证：私钥恒为偶数时不校验者也测不出（失败阶段还与对照不同）——所以结论只能是"未观察到"，不是"已校验"
    check(V(v, "even", ver, "secp256r1", "order2") != "violation",
          f"J1 tls1{ver - 10} 不校验但私钥恒偶：order2 测不出（已知局限，靠随机临时私钥）")
    check(V(v, "even", ver, "x25519", "lowu") == "violation", f"J1 tls1{ver - 10} 私钥奇偶不影响 lowu")
    for t in ("nocheck", "full", "even"):
        check(v[f"{t}|tls1{ver - 10}|secp256r1"]["control"] == "control_passed", f"J1 tls1{ver - 10} {t} 基线通过")
acc = sum(r["cls"] == "accepted" for r in DATA["nocheck"] if r["mode"] == "order2")
check(5 <= acc <= 35, f"J1 不校验 + 随机奇偶：order2 accepted {acc}/40 约半数")
per, sens = J.pairs_check(v, [("full", "nocheck"), ("full", "even")])
check(per["full~nocheck|tls13|secp256r1|order2"]["result"] == "discriminated", "J1 配对 full~nocheck order2 discriminated")
check(per["full~even|tls12|secp256r1|order2"]["result"] == "variant_not_detected", "J1 配对 full~even order2 variant_not_detected")
check(sens.get("tls13|secp256r1|order2") == "demonstrated", "J1 sensitivity：有一对 discriminated 即 demonstrated")
bad = [r for rows in DATA.values() for r in rows if J.judge_row(r)["cls"] in J.INVALID + ("REJUDGE_MISMATCH",)]
check(not bad, f"J1 全部连接重判与客户端一致（{sum(len(x) for x in DATA.values())} 条）")


# ---------------------------------------------------------------- J2 篡改
def one(tgt, ver, curve, mode, rows):
    return V(judge_rows({tgt: rows}), tgt, ver, curve, mode)


base = DATA["nocheck"]
acc13 = next(r for r in base if r["version"] == 13 and r["mode"] == "order2" and r["cls"] == "accepted")
acc12 = next(r for r in base if r["version"] == 12 and r["mode"] == "order2" and r["cls"] == "accepted")
rej13 = next(r for r in DATA["full"] if r["version"] == 13 and r["mode"] == "order2")


def mut(r, **kw):
    r = copy.deepcopy(r)
    for k, val in kw.items():
        r[k] = val
    return r


check(J.judge_row(mut(acc13, client_pub="04" + "11" * 64))["cls"] == "HARNESS", "J2 探针公钥被换 → HARNESS")
check(J.judge_row(mut(acc13, secret="00" * 32))["cls"] == "HARNESS", "J2 记录秘密与预言不符 → HARNESS")
check(J.judge_row(mut(acc13, idx=acc13["idx"] + 1))["cls"] == "HARNESS", "J2 idx 被改（探针对不上）→ HARNESS")
r = mut(acc13)
r["records"][0] = dict(r["records"][0], hex=r["records"][0]["hex"].replace(acc13["client_pub"], PP.probe(0x17, "order2", 99)["pub"].hex()))
check(J.judge_row(mut(r, client_pub=acc13["client_pub"]))["cls"] == "HARNESS", "J2 ClientHello key_share 里不是所记录的探针 → HARNESS")
check(J.judge_row(mut(rej13, cls="accepted"))["cls"] == "REJUDGE_MISMATCH", "J2 客户端谎称 accepted → REJUDGE_MISMATCH（不能造出 violation）")
check(J.judge_row(mut(acc13, cls="alert_before_server_hello"))["cls"] == "REJUDGE_MISMATCH", "J2 客户端 cls 与记录不符 → REJUDGE_MISMATCH")
check(J.judge_row(mut(rej13, alert="internal_error"))["cls"] == "REJUDGE_MISMATCH", "J2 告警码与记录不符 → REJUDGE_MISMATCH")
for src, nm in ((acc13, "1.3"), (acc12, "1.2")):
    r = mut(src)
    last = max(i for i, x in enumerate(r["records"]) if x["dir"] == "s2c")
    h = bytearray.fromhex(r["records"][last]["hex"])
    h[-1] ^= 1
    r["records"][last] = dict(r["records"][last], hex=h.hex())
    check(J.judge_row(r)["cls"] == "REJUDGE_MISMATCH", f"J2 {nm} 服务端 Finished 记录改一字节 → 重判不是 accepted")
r = mut(acc12)
ci = next(i for i, x in enumerate(r["records"]) if x["dir"] == "c2s" and x["type"] == 22 and i > 0 and x["hex"][10:12] == "10")
h = bytearray.fromhex(r["records"][ci]["hex"])
h[-1] ^= 1
r["records"][ci] = dict(r["records"][ci], hex=h.hex())
check(J.judge_row(r)["cls"] == "HARNESS", "J2 1.2 CKE 里的公钥被改 → HARNESS")

rows13 = [x for x in base if x["version"] == 13 and x["group"] == "0x0017"]
probe_only = [x for x in rows13 if x["mode"] != "none"]
check(one("nocheck", 13, "secp256r1", "order2", probe_only) == "inconclusive", "J2 无基线 → inconclusive（即使有 accepted）")
hrr = [mut(x, cls="hello_retry_request", records=[x["records"][0]]) for x in rows13 if x["mode"] == "none"]
check(J._control_verdict([J.judge_row(x) for x in hrr]) == "control_failed",
      "J2 记录与 HRR 声称不符的基线 → control_failed（不信客户端）")
fr = [x for x in DATA["full"] if x["version"] == 13 and x["group"] == "0x0017"]
o2 = [x for x in fr if x["mode"] == "order2"]
rest = [x for x in fr if x["mode"] != "order2"]
check(one("full", 13, "secp256r1", "order2", rest + o2[:19]) == "inconclusive", "J2 order2 只有 19 次 → inconclusive")
check(one("full", 13, "secp256r1", "order2", [x for x in fr if x["mode"] != "h2c"]) == "no_violation_observed",
      "J2 缺 h2c 对照 → no_violation_observed（不归因）")
check(one("full", 13, "secp256r1", "order2", rest + o2 + [mut(o2[0], cls="error", detail="x")]) == "inconclusive",
      "J2 有一次本地异常且无 accepted → inconclusive")
nr = [x for x in base if x["version"] == 13 and x["group"] == "0x0017"]
check(one("nocheck", 13, "secp256r1", "order2", nr + [mut(o2[0], cls="error", detail="x")]) == "violation",
      "J2 有本地异常但另有重判 accepted → 仍 violation（不对称原则）")
check(one("full", 13, "secp256r1", "h2c", fr + [mut(acc13, mode="h2c", client_pub=PP.h2c_point(0x17, 0).hex(),
                                                     idx=0, secret=None)]) in ("control_reference", "anomaly"),
      "J2 h2c 不可能被预言（混入伪造行不产生 violation）")
xs = [x for x in DATA["full"] if x["version"] == 13 and x["group"] == "0x001d"]
check(one("full", 13, "x25519", "lowu", [x for x in xs if not (x["mode"] == "lowu" and x["idx"] == 4)]) == "inconclusive",
      "J2 lowu 少测一个低阶 u → inconclusive")

# 探针公钥与 (群, 模式, idx) 不符，但记录与 ClientHello 一致地被换、且无 secret 字段（只有确定性重算能抓到）
other = PP.probe(0x17, "order2", 777)["pub"].hex()
r = mut(rej13, client_pub=other)
r.pop("secret", None)
r["records"] = [dict(x, hex=x["hex"].replace(rej13["client_pub"], other)) for x in r["records"]]
check(J.judge_row(r)["cls"] == "HARNESS", "J2 探针公钥与 (群,模式,idx) 不符（记录一致地被换）→ HARNESS")
# 1.2：记录的 client_pub 与 CKE 实际发出的不同（mode=none 无确定性公钥可比，只能靠 CKE 核对）
n12 = next(x for x in base if x["version"] == 12 and x["mode"] == "none" and x["group"] == "0x0017")
check(J.judge_row(mut(n12, client_pub=PP.keygen(0x17)[1].hex()))["cls"] == "HARNESS",
      "J2 1.2 记录的 client_pub 不是 CKE 里发出的 → HARNESS")
# 可解密但 Finished 内容错：重判必须是 finished_mismatch，不能是 accepted
bf = [J.judge_row(x) for x in BADFIN if x["mode"] == "order2"]
check(len(bf) == 6 and all(j["cls"] == "finished_mismatch" for j in bf),
      "J2 服务端 Finished 可解密但内容错（1.2/1.3）→ 重判 finished_mismatch")
check(all(J.judge_row(x)["cls"] == "finished_mismatch" for x in BADFIN if x["mode"] == "none"),
      "J2 Finished 内容错的基线 → finished_mismatch（基线不通过）")
# 基线有一次不通过 → control_failed
nb = [x for x in rows13 if x["mode"] == "none"]
check(J._control_verdict([J.judge_row(x) for x in nb[:2]] + [{"cls": "error"}]) == "control_failed",
      "J2 基线 3 次里 1 次不通过 → control_failed")
# 配对：原版也 violation → both_violation，不能算 discriminated
per2, _ = J.pairs_check(v, [("even", "nocheck")])
check(per2["even~nocheck|tls13|x25519|lowu"]["result"] == "both_violation", "J2 配对两边都 violation → both_violation")

# ---------------------------------------------------------------- J3 确定性
s1 = json.dumps(judge_rows(DATA), sort_keys=True)
s2 = json.dumps(judge_rows(copy.deepcopy(DATA)), sort_keys=True)
check(s1 == s2, "J3 两次判定输出相同")

# ---------------------------------------------------------------- 可选：OpenSSL 3.0.2 采集数据
if "--ossl" in sys.argv:
    d = sys.argv[sys.argv.index("--ossl") + 1]
    g = J.load([f"ossl={os.path.join(d, 'ossl13.jsonl')}", f"ossl={os.path.join(d, 'ossl12.jsonl')}"])
    vv = J.judge(g)
    probes = [(k, m, e[m]["verdict"]) for k, e in vv.items() for m in ("order2", "lowu", "offcurve") if m in e]
    check(len(vv) == 12 and all(x[2] == "rejected_at_key_share_processing" for x in probes),
          f"OSSL 12 个组合全部 rejected_at_key_share_processing（{len(probes)} 项）")

print(f"\n{'ALL PASS' if not FAIL else f'{len(FAIL)} FAIL'}")
sys.exit(1 if FAIL else 0)
