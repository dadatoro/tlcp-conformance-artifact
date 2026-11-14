#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_kreuse — 断言 KR01–KR09 + 源码级变异 M1–M5（每个变异必须让至少一条断言变红）。

先跑 gen_kreuse_samples.py 生成 tools/kreuse/samples/。
用法：python tools/kreuse/test_kreuse.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SAM = os.path.join(HERE, "samples")
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tools", "msverify"))

import kreuse_core as K0      # noqa: E402
import kreuse_scan as S       # noqa: E402
import sm2pure as P2          # noqa: E402

D_SSIGN = P2.load_private_key(os.path.join(ROOT, "samples", "_raw_gotlcp", "pki_gm02", "ssign.key"))
D_CSIGN = P2.load_private_key(os.path.join(ROOT, "samples", "_raw_gotlcp", "pki_gm02", "csign.key"))


def p(*names):
    return [os.path.join(SAM, n + ".pcap") for n in names]


def st(res):
    return sorted(f["status"] for f in res["findings"])


def checks(scan) -> list:
    """返回 [(编号, 是否通过, 说明)]。scan 为 scan(paths) 函数（变异时换内核）。"""
    out = []

    def ok(tag, cond, why):
        out.append((tag, bool(cond), why))

    r = scan(p("kr01a", "kr01b"))
    f = [x for x in r["findings"] if x["status"] == K0.REUSE_SAME_KEY]
    ok("KR01", len(f) == 1 and f[0].get("_d") == D_SSIGN, "ECDHE SKE 同 k → 解出服务端签名私钥，且等于 ssign.key")
    recs = [x for x in r["records"] if x.get("slot") == "ske"]
    ok("KR02", len(recs) == 2 and recs[0]["r"] != recs[1]["r"],
       "同 k 两条 SKE 的 r 不同（ECDHE 式 r 碰撞筛子必然漏报）")
    r = scan(p("kr02a", "kr02b"))
    f = [x for x in r["findings"] if x["status"] == K0.REUSE_SAME_KEY]
    ok("KR03", len(f) == 1 and f[0].get("_d") == D_SSIGN, "ECC 分支（签名原文含加密证书）同样检出")
    r = scan(p("kr03a", "kr03b"))
    f = [x for x in r["findings"] if x["status"] == K0.REUSE_SAME_KEY]
    ok("KR04", len(f) == 1 and f[0].get("_d") == D_CSIGN, "客户端 CV 同 k → 解出客户端签名私钥")
    r = scan(p("kr04"))
    ok("KR05", st(r) == [K0.SHARED_K_CROSS_KEY], "SKE 与 CV 不同公钥同 k → 只报 shared_across_keys，不出私钥")
    r = scan(p("kr05a", "kr05b"))
    ok("KR06", r["findings"] and all(x["status"] == K0.REPLAY for x in r["findings"]),
       "逐字节相同的两次握手 → 只报重放，不报 k 复用")
    r = scan(p("kr01a", "kr06"))
    ok("KR07", r["findings"] == [] and r["coverage"].get("not_bucketed") == 1,
       "验签失败的签名不入桶：kr01a + 篡改的 kr06 不得出结论")
    r = scan(p("kr01a", "kr07"))
    ok("KR08", r["findings"] == [] and r["coverage"].get("not_bucketed") == 1,
       "非默认 ID 签名在默认 ID 下验不过 → 不入桶（已知盲区，如实记录）")
    r = scan(p("kr08a", "kr08b"))
    ok("KR09", r["findings"] == [] and r["coverage"].get("bucketed") == 4, "k 各自独立 → 阴性")
    return out


MUTATIONS = {
    "M1 按 r 分桶（照搬 ECDSA）": ("by_x1.setdefault(rec[\"x1\"], []).append(i)", "by_x1.setdefault(rec[\"r\"], []).append(i)"),
    "M2 验签失败也入桶": ("        rec[\"x1\"] = None\n        rec[\"fail_step\"]",
                    "        rec[\"x1\"] = (r - e_of(pub, msg)) % N\n        rec[\"fail_step\"]"),
    "M3 恢复式分母符号错": ("den = (s1 - s2 + r1 - r2) % N", "den = (s1 - s2 - r1 + r2) % N"),
    "M4 不按公钥分组": ("by_pub.setdefault(records[i][\"pub\"], []).append(i)",
                   "by_pub.setdefault(records[idx[0]][\"pub\"], []).append(i)"),
    "M5 重放不去重": ("sigs = [(rs, js) for rs, js in distinct.items()]",
                  "sigs = [(rs, [j]) for rs, js in distinct.items() for j in js]"),
}


def mutated_scan(old: str, new: str):
    src = open(os.path.join(HERE, "kreuse_core.py"), encoding="utf-8").read()
    if old not in src:
        raise SystemExit(f"变异锚点不存在（内核改过？）：{old!r}")
    m = types.ModuleType("kreuse_core_mut")
    m.__file__ = os.path.join(HERE, "kreuse_core.py")
    exec(compile(src.replace(old, new, 1), "kreuse_core_mut", "exec"), m.__dict__)

    def scan(paths):
        saved = S.K
        S.K = m
        try:
            return S.scan(paths)
        finally:
            S.K = saved
    return scan


def main() -> int:
    if not os.path.exists(os.path.join(SAM, "kr01a.pcap")):
        print("先运行 gen_kreuse_samples.py"); return 1
    base = checks(S.scan)
    for tag, good, why in base:
        print(("PASS " if good else "FAIL ") + tag + "  " + why)
    bad = sum(not g for _, g, _ in base)
    # 退出码：阳性 2、阴性 0
    rc_pos = subprocess.run([sys.executable, os.path.join(HERE, "kreuse_scan.py")] + p("kr01a", "kr01b"),
                            capture_output=True).returncode
    rc_neg = subprocess.run([sys.executable, os.path.join(HERE, "kreuse_scan.py")] + p("kr08a", "kr08b"),
                            capture_output=True).returncode
    print(("PASS " if (rc_pos, rc_neg) == (2, 0) else "FAIL ") + f"KR10  退出码 阳性={rc_pos} 阴性={rc_neg}")
    bad += (rc_pos, rc_neg) != (2, 0)
    # 主样本语料：零结论、零内部不一致
    r = S.scan([os.path.join(ROOT, "samples")])
    good = r["findings"] == [] and "internal_mismatch" not in r["coverage"] and r["coverage"].get("bucketed", 0) > 0
    print(("PASS " if good else "FAIL ") + f"KR11  主样本语料阴性且与 hssig 无分歧：{r['coverage']}")
    bad += not good
    # ---- ECDSA（2026-11-03，tools/kreuse/samples_ecdsa/，由真实 OpenSSL ECDHE-ECDSA 录制派生）----
    import json as _json
    E = os.path.join(HERE, "samples_ecdsa")
    pe = lambda *n: [os.path.join(E, x + ".pcap") for x in n]
    man = _json.load(open(os.path.join(E, "manifest.json")))
    r = S.scan(pe("ke01a", "ke01b"))
    ok = [f["status"] for f in r["findings"]] == ["k_reuse_key_recovered"] and r["findings"][0]["d_fingerprint"] == man["d_fingerprint"]
    print(("PASS " if ok else "FAIL ") + f"KE01  ECDSA 同 k 两次 SKE → 恢复出服务端真实 P-256 私钥（指纹一致）")
    bad += not ok
    r = S.scan(pe("ke02a", "ke02b"))
    ok = [f["status"] for f in r["findings"]] == ["k_reuse_key_recovered"] and r["findings"][0]["d_fingerprint"] == man["d_fingerprint"]
    print(("PASS " if ok else "FAIL ") + "KE02  第二条 s 规范化为 n−s 仍恢复")
    bad += not ok
    r = S.scan(pe("ke03a", "ke03b"))
    ok = [f["status"] for f in r["findings"]] == ["identical_signature"]
    print(("PASS " if ok else "FAIL ") + "KE03  逐字节相同的两份 → identical_signature，不报 k 复用")
    bad += not ok
    r = S.scan(pe("ke01a", "ke04"))
    ok = r["findings"] == [] and r["coverage"].get("not_bucketed") == 1
    print(("PASS " if ok else "FAIL ") + "KE04  s 翻位的签名不入桶，与 ke01a 合扫无结论")
    bad += not ok
    r = S.scan(pe("ke05a", "ke05b"))
    ok = r["findings"] == [] and r["coverage"].get("bucketed") == 2
    print(("PASS " if ok else "FAIL ") + "KE05  k 各自独立 → 阴性")
    bad += not ok
    r = S.scan(p("kr01a", "kr01b") + pe("ke01a", "ke01b"))
    ok = sorted(f["status"] for f in r["findings"]) == ["k_reuse_key_recovered"] * 2 and \
        {f.get("curve", "sm2") for f in r["findings"]} == {"sm2", "secp256r1"}
    print(("PASS " if ok else "FAIL ") + "KE06  SM2 与 ECDSA 混扫：各自分桶、各出一条，互不串扰")
    bad += not ok
    r = S.scan([os.path.join(ROOT, "samples", "_raw_msverify_tls")])
    ok = r["findings"] == [] and r["flows"]["tls12"] >= 1
    print(("PASS " if ok else "FAIL ") + f"KE07  真实 OpenSSL TLS 1.2 语料阴性：{r['flows']}")
    bad += not ok
    print("--- 变异")
    survived = 0
    for name, (old, new) in MUTATIONS.items():
        try:
            res = checks(mutated_scan(old, new))
            killed = [t for t, g, _ in res if not g]
        except Exception as e:                      # noqa: BLE001  变异体崩溃也算被杀
            killed = [f"crash:{type(e).__name__}"]
        print(("KILLED   " if killed else "SURVIVED ") + name + ("  ← " + ",".join(killed) if killed else ""))
        survived += not killed
    print(f"断言失败 {bad}，变异存活 {survived}/{len(MUTATIONS)}")
    return 1 if bad or survived else 0


if __name__ == "__main__":
    sys.exit(main())
