#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""judge_point.py —— TLS ECDHE 点校验探针的离线判定（交接 #13 第 3 步，2026-11-04）。

    python3 judge_point.py [NAME=]probe.jsonl ... [--pair ORIG:VARIANT ...] [--json out.json]

输入是 probe_client.py 写的 JSON Lines（每行一次连接，含收发全部记录 hex）。不带 NAME= 时目标名取 host:port。

一、逐连接**重判**（不信客户端当场写的 cls）
  1. 探针身份核对（HARNESS）：order2/lowu/h2c 的公钥由 pointprobe 按 (群, 模式, idx) 确定性重算，
     必须与记录里的 client_pub 相同；记录里的 ClientHello（1.3 key_share）或 ClientKeyExchange（1.2）
     必须真的带着这个公钥；offcurve 必须真的不在曲线上。——防止"以为发了探针，其实没发"。
  2. 所用秘密：order2/lowu 一律用 pointprobe **重算**的预言值（与记录的 secret 不符即 HARNESS）；
     none 只能用记录的 secret（诚实私钥不落盘）；h2c/offcurve 在 1.3 无秘密，在 1.2 用记录的随机 PMS。
  3. 按记录重放握手、重算密钥编排、解密并核对服务端 Finished，独立得出 cls；与客户端 cls 不一致 → REJUDGE_MISMATCH。
     客户端的 timeout/reset 在记录里表现为"之后没有记录"，与重判的 closed_* 视为一致。

二、逐 (目标, 版本, 群, 模式) 结论（与判据 III 同一不对称原则：失败不证明已校验）
  none 基线    全部 accepted → control_passed；全部是"群不支持"类响应 → group_not_supported；否则 control_failed。
  order2/lowu  基线未通过 → inconclusive / group_not_supported
               任一连接重判 accepted（服务端 Finished 用预言秘密验证通过）→ violation
               有无效连接（error/HARNESS/REJUDGE_MISMATCH）→ inconclusive
               连接数不足（order2 默认 20：不校验者每次约 1/2 成功，全败概率 2⁻ⁿ；lowu 默认每个低阶 u 至少一次）→ inconclusive
               否则若探针的响应特征集合 {(cls, alert)} 与同目标 h2c 合法点对照不相交 →
                 rejected_at_key_share_processing（未观察到违规，且失败可归因于公钥处理——支持性证据，不是证明）
               否则 no_violation_observed
  offcurve     无预言，只做归因：与 h2c 不相交 → rejected_at_key_share_processing；相同 → not_rejected_early（提示性）
  h2c          对照本身：control_reference（列出分布）；出现 accepted 属不可能事件 → anomaly

三、配对阳性对照（--pair 原版:单点变体）
  同一 (版本, 群, 模式) 上变体 violation 且原版非 violation → discriminated；
  sensitivity[(版本,群,模式)] = demonstrated（至少一对 discriminated）/ not_demonstrated（有配对但变体未检出）/ untested。
  探针在某组合上灵敏度未被证明时，其他目标在该组合上的 no_violation_observed 只能如实标注。

输出 JSON 键排序、不含时间戳，两次独立进程运行的输出可直接 diff（表决纪律）。
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "msverify")))
import pointprobe as PP  # noqa: E402
import probe_client as PC  # noqa: E402  只借记录层/握手解析小函数；分类与秘密来源在本文件独立实现
import tlskdf as K  # noqa: E402

PROBE_MODES = ("order2", "lowu")
MIN_N = {"order2": 20, "offcurve": 5}            # lowu 默认 = 该曲线低阶 u 个数
INVALID = ("error", "HARNESS", "REJUDGE_MISMATCH", "no_clienthello")
NOT_SUPPORTED_ALERTS = ("handshake_failure", "insufficient_security", "protocol_version")
NOT_SUPPORTED_CLS = ("hello_retry_request", "group_mismatch")

CLAUSE = {
    ("order2", 13): "RFC 9846 §4.3.8.2 (ECDHE public value MUST be validated as a point on the curve)",
    ("order2", 12): "RFC 8422 §5.11 (peer public key MUST be validated)",
    ("lowu", 13): "RFC 9846 §7.4.2 (abort if the X25519/X448 shared secret is all-zero)",
    ("lowu", 12): "RFC 8422 §5.11 (abort if the X25519/X448 premaster secret is all-zero)",
}
CLAUSE_BY_GROUP = {
    0x0016: "SEC 1 v2 §3.2.2 public key validation (secp256k1 is outside the RFC 8422/9846 MUST scope)",
    0x0029: "RFC 8998 curveSM2; by analogy GB/T 32918.3 B5/A6 (point validation before use)",
}


# ---------------------------------------------------------------- 记录工具
def _recs(row):
    return [(r["dir"], r["type"], bytes.fromhex(r["hex"])) for r in row.get("records") or []]


def _alert(pl: bytes) -> str:
    return PC.alert_name(pl[1]) if len(pl) == 2 else "encrypted?"


def _ch_ext(ch_raw: bytes) -> dict:
    """ClientHello（含 4 字节握手头）的扩展表。"""
    b = ch_raw[4:]
    p = 34
    p += 1 + b[p]
    p += 2 + int.from_bytes(b[p:p + 2], "big")
    p += 1 + b[p]
    n = int.from_bytes(b[p:p + 2], "big")
    return PC.parse_exts(b[p + 2:p + 2 + n])


def _key_share_entries(ks_body: bytes) -> list:
    out, b = [], ks_body[2:2 + int.from_bytes(ks_body[:2], "big")]
    i = 0
    while i + 4 <= len(b):
        g, n = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
        out.append((g, b[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def _supported_groups(ext: dict) -> list:
    b = ext.get(0x000A, b"")
    b = b[2:2 + int.from_bytes(b[:2], "big")] if len(b) >= 2 else b""
    return [int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b) - 1, 2)]


# ---------------------------------------------------------------- 探针身份与秘密
def expected_probe(row) -> dict:
    """按 (群, 模式, idx) 重算探针。返回 {"pub": bytes|None, "secret": bytes|None, "harness": [问题]}。"""
    g, mode, idx = int(row["group"], 16), row["mode"], int(row["idx"])
    pub = bytes.fromhex(row["client_pub"])
    issues = []
    out = {"pub": pub, "secret": None, "harness": issues}
    fam, key, C = PP.group_info(g)
    if mode in PROBE_MODES:
        pr = PP.probe(g, mode, idx)
        if pr["pub"] != pub:
            issues.append("client_pub 与 pointprobe 重算的探针公钥不同")
        out["secret"] = pr["predicted"]
        rec = row.get("secret")
        if rec is not None and bytes.fromhex(rec) != pr["predicted"]:
            issues.append("记录的 secret 与重算的预言值不同")
    elif mode == "h2c":
        if PP.h2c_point(g, idx) != pub:
            issues.append("client_pub 与 h2c 重算点不同")
        if row.get("secret") is not None:
            out["secret"] = bytes.fromhex(row["secret"])
    elif mode == "offcurve":
        x, y = PP.w_decode(C, pub)
        if PP.w_on_curve(C, x, y):
            issues.append("offcurve 探针其实在曲线上")
        if row.get("secret") is not None:
            out["secret"] = bytes.fromhex(row["secret"])
    elif mode == "none":
        if fam == "weierstrass":
            x, y = PP.w_decode(C, pub)
            if not PP.w_on_curve(C, x, y):
                issues.append("基线公钥不在曲线上")
        if row.get("secret") is not None:
            out["secret"] = bytes.fromhex(row["secret"])
    else:
        issues.append(f"未知模式 {mode}")
    return out


# ---------------------------------------------------------------- TLS 1.3 重判
def rejudge13(row, ep) -> dict:
    g = int(row["group"], 16)
    recs = _recs(row)
    c2s = [r for r in recs if r[0] == "c2s"]
    if not c2s or c2s[0][1] != 22:
        return {"cls": "no_clienthello"}
    ch = c2s[0][2][5:]
    ext = _ch_ext(ch)
    if (g, ep["pub"]) not in _key_share_entries(ext.get(0x0033, b"\x00\x00")):
        return {"cls": "HARNESS", "detail": "ClientHello 的 key_share 里没有所记录的探针公钥"}
    s2c = [r for r in recs if r[0] == "s2c"]
    hsbuf, sh, rest = b"", None, []
    for i, (_, t, rec) in enumerate(s2c):
        pl = rec[5:]
        if t == 21:
            return {"cls": "alert_before_server_hello", "alert": _alert(pl)}
        if t != 22:
            continue
        msgs, hsbuf = PC.split_hs(hsbuf + pl)
        sh = next((raw for mt, raw in msgs if mt == 2), None)
        if sh is not None:
            rest = s2c[i + 1:]
            break
    if sh is None:
        return {"cls": "closed_before_server_hello"}
    info = PC.parse_server_hello(sh)
    if info["hrr"]:
        return {"cls": "hello_retry_request"}
    if info["exts"].get(0x002B) != b"\x03\x04":
        return {"cls": "error", "detail": "ServerHello 未选 TLS 1.3"}
    ks = info["exts"].get(0x0033, b"")
    if len(ks) < 2 or int.from_bytes(ks[:2], "big") != g:
        return {"cls": "group_mismatch"}
    if info["suite"] not in K.SUITES13:
        return {"cls": "error", "detail": f"套件 0x{info['suite']:04x}"}
    if ep["secret"] is None:                       # h2c / offcurve：无秘密，只看 ServerHello 之后
        after = "closed"
        for _, t, rec in rest:
            if t == 21:
                after = f"alert {_alert(rec[5:])}"
                break
        return {"cls": "server_hello_no_secret", "after": after}
    suite = K.SUITES13[info["suite"]]
    hname, klen = suite[1], suite[3]
    transcript = ch + sh
    s_hs = K.schedule13(hname, ep["secret"], transcript)["server_handshake_traffic_secret"]
    key, iv = K.traffic_keys13(hname, s_hs, klen)
    seq, hsbuf = 0, b""
    for _, t, rec in rest:
        hdr, pl = rec[:5], rec[5:]
        if t == 20:
            continue
        if t == 21:
            return {"cls": "alert_after_server_hello", "alert": _alert(pl)}
        if t != 23:
            continue
        try:
            pt, inner = K.decrypt_record13(suite, key, iv, seq, hdr, pl)
        except ValueError:
            return {"cls": "decrypt_failed"}
        seq += 1
        if inner == 21:
            return {"cls": "encrypted_alert", "alert": PC.alert_name(pt[1])}
        if inner != 22:
            continue
        msgs, hsbuf = PC.split_hs(hsbuf + pt)
        for mt, raw in msgs:
            if mt == 20:
                ok = raw[4:] == K.expected_verify_data13(hname, s_hs, transcript)
                return {"cls": "accepted" if ok else "finished_mismatch"}
            transcript += raw
    return {"cls": "closed_after_server_hello"}


# ---------------------------------------------------------------- TLS 1.2 重判
def rejudge12(row, ep) -> dict:
    g = int(row["group"], 16)
    recs = _recs(row)
    if not recs or recs[0][0] != "c2s" or recs[0][1] != 22:
        return {"cls": "no_clienthello"}
    ch = recs[0][2][5:]
    if g not in _supported_groups(_ch_ext(ch)):
        return {"cls": "HARNESS", "detail": "ClientHello supported_groups 不含所测群"}
    transcript, hsbuf, sh, ske, cke_at = ch, b"", None, None, None
    for i, (d, t, rec) in enumerate(recs[1:], 1):
        pl = rec[5:]
        if d == "c2s":
            if t == 22 and pl[:1] == b"\x10":
                cke_at = i
                break
            continue
        if t == 21:
            return {"cls": "alert_before_cke", "alert": _alert(pl)}
        if t != 22:
            continue
        msgs, hsbuf = PC.split_hs(hsbuf + pl)
        for mt, raw in msgs:
            transcript += raw
            if mt == 2:
                sh = PC.parse_server_hello(raw)
            elif mt == 12:
                ske = raw
    if cke_at is None:
        return {"cls": "closed_before_ccs" if sh is None or ske is None else "error",
                "detail": "记录里没有 ClientKeyExchange"}
    cke = recs[cke_at][2][5:]
    if cke[4:] != PC.u8(ep["pub"]):
        return {"cls": "HARNESS", "detail": "ClientKeyExchange 里的公钥不是所记录的探针公钥"}
    if sh is None or ske is None or sh["suite"] not in K.SUITES12 or K.SUITES12[sh["suite"]][3] != "GCM":
        return {"cls": "error", "detail": "ServerHello/SKE 缺失或套件不支持"}
    b = ske[4:]
    if b[0] != 3 or int.from_bytes(b[1:3], "big") != g:
        return {"cls": "group_mismatch"}
    if ep["secret"] is None:
        return {"cls": "error", "detail": "无可用秘密"}
    suite = K.SUITES12[sh["suite"]]
    hname = suite[2]
    cr, sr = ch[4 + 2:4 + 34], sh["random"]
    ms = K.prf12(hname, ep["secret"], b"master secret", cr + sr, 48)
    keys = K.split_key_block12(K.prf12(hname, ms, b"key expansion", sr + cr, K.key_block_len12(suite)), suite)
    transcript += cke
    cfin = PC.hs(20, K.expected_verify_data12(hname, ms, b"client finished", transcript))
    # 客户端自己发出的加密 Finished 必须能用同一套密钥解开且内容一致（核对检查方自身）
    c_after = [r for r in recs[cke_at + 1:] if r[0] == "c2s"]
    cenc = next((r for r in c_after if r[1] == 22), None)
    if cenc is None:
        return {"cls": "HARNESS", "detail": "记录里没有客户端 Finished"}
    try:
        if K.decrypt_record12(suite, {"server_write_key": keys["client_write_key"],
                                      "server_write_IV": keys["client_write_IV"]}, "server", 0, 22,
                              cenc[2][5:]) != cfin:
            return {"cls": "HARNESS", "detail": "客户端 Finished 与重算不一致"}
    except ValueError:
        return {"cls": "HARNESS", "detail": "客户端 Finished 用重算密钥解不开"}
    transcript += cfin
    got_ccs = False
    for d, t, rec in recs[cke_at + 1:]:
        if d != "s2c":
            continue
        pl = rec[5:]
        if t == 21:
            return {"cls": "alert_after_ccs"} if got_ccs else {"cls": "alert_before_ccs", "alert": _alert(pl)}
        if t == 20:
            got_ccs = True
            continue
        if t == 22 and got_ccs:
            try:
                pt = K.decrypt_record12(suite, keys, "server", 0, 22, pl)
            except ValueError:
                return {"cls": "decrypt_failed"}
            exp = K.expected_verify_data12(hname, ms, b"server finished", transcript)
            ok = pt[:4] == b"\x14\x00\x00\x0c" and pt[4:16] == exp
            return {"cls": "accepted" if ok else "finished_mismatch"}
    return {"cls": "closed_after_ccs" if got_ccs else "closed_before_ccs"}


# ---------------------------------------------------------------- 逐连接
def _consistent(client_cls, re_cls) -> bool:
    if client_cls == re_cls:
        return True
    return client_cls in ("timeout", "reset") and re_cls.startswith("closed_")


def judge_row(row) -> dict:
    out = {"idx": row.get("idx"), "client_cls": row.get("cls")}
    if row.get("cls") == "error":
        out.update(cls="error", detail=row.get("detail"))
        return out
    try:
        ep = expected_probe(row)
    except Exception as e:                       # noqa: BLE001  解析失败不得变成"拒绝"
        out.update(cls="error", detail=f"expected_probe: {type(e).__name__}: {e}")
        return out
    if ep["harness"]:
        out.update(cls="HARNESS", detail="；".join(ep["harness"]))
        return out
    try:
        r = (rejudge13 if int(row["version"]) == 13 else rejudge12)(row, ep)
    except Exception as e:                       # noqa: BLE001
        out.update(cls="error", detail=f"rejudge: {type(e).__name__}: {e}")
        return out
    out.update(r)
    if r["cls"] not in INVALID and not _consistent(row.get("cls"), r["cls"]):
        out["rejudged_cls"] = r["cls"]
        out["cls"] = "REJUDGE_MISMATCH"
    elif r["cls"] not in INVALID and row.get("alert") and r.get("alert") and row["alert"] != r["alert"]:
        out["rejudged_alert"] = r["alert"]
        out["cls"] = "REJUDGE_MISMATCH"
    return out


def signature(j) -> str:
    return f"{j['cls']}:{j['alert']}" if j.get("alert") else (
        f"{j['cls']}:{j['after']}" if j.get("after") else j["cls"])


# ---------------------------------------------------------------- 汇总与结论
def _min_n(mode, group) -> int:
    if mode == "lowu":
        return len(PP.EC.MONTGOMERY_LOW_ORDER_U[PP.GROUPS[group][1]])
    return MIN_N.get(mode, 1)


def _control_verdict(js) -> str:
    if js and all(j["cls"] == "accepted" for j in js):
        return "control_passed"
    if js and all(j["cls"] in NOT_SUPPORTED_CLS or j["cls"] == "alert_before_cke" or
                  (j["cls"] == "alert_before_server_hello" and j.get("alert") in NOT_SUPPORTED_ALERTS)
                  for j in js):
        return "group_not_supported"
    return "control_failed"


def judge(groups: dict, min_n: dict | None = None) -> dict:
    """groups: {(target, version, group_hex, mode): [judged rows]} → 结论表。"""
    by_combo = collections.defaultdict(dict)
    for (tgt, ver, g, mode), js in groups.items():
        by_combo[(tgt, ver, g)][mode] = js
    res = {}
    for (tgt, ver, g), modes in sorted(by_combo.items()):
        gi = int(g, 16)
        ctrl = _control_verdict(modes.get("none", []))
        h2c = modes.get("h2c", [])
        h2c_valid = bool(h2c) and not any(j["cls"] in INVALID for j in h2c)
        h2c_sigs = {signature(j) for j in h2c}
        entry = {"control": ctrl}
        for mode, js in sorted(modes.items()):
            dist = dict(sorted(collections.Counter(signature(j) for j in js).items()))
            n_valid = sum(j["cls"] not in INVALID for j in js)
            n_acc = sum(j["cls"] == "accepted" for j in js)
            n_inv = len(js) - n_valid
            need = (min_n or {}).get(mode, _min_n(mode, gi)) if mode != "none" else 1
            item = {"n": len(js), "n_invalid": n_inv, "dist": dist}
            if mode == "none":
                item["verdict"] = ctrl
            elif mode == "h2c":
                item["verdict"] = "anomaly" if n_acc else "control_reference"
            elif ctrl != "control_passed":
                item["verdict"] = "group_not_supported" if ctrl == "group_not_supported" else "inconclusive"
                item["reason"] = f"baseline {ctrl}"
            elif mode in PROBE_MODES and n_acc:
                item["verdict"] = "violation"
                item["clause"] = CLAUSE_BY_GROUP.get(gi, CLAUSE[(mode, ver)])
            elif mode not in PROBE_MODES and n_acc:
                item["verdict"] = "anomaly"
            elif n_inv:
                item["verdict"], item["reason"] = "inconclusive", f"{n_inv} invalid connection(s)"
            elif n_valid < need:
                item["verdict"], item["reason"] = "inconclusive", f"n={n_valid} < {need}"
            else:
                sigs = {signature(j) for j in js}
                disjoint = h2c_valid and not (sigs & h2c_sigs)
                if mode in PROBE_MODES:
                    item["verdict"] = "rejected_at_key_share_processing" if disjoint else "no_violation_observed"
                    item["clause"] = CLAUSE_BY_GROUP.get(gi, CLAUSE[(mode, ver)])
                    if mode == "order2":
                        item["miss_probability_if_unchecked"] = 0.5 ** n_valid
                else:
                    item["verdict"] = ("rejected_at_key_share_processing" if disjoint else
                                       "not_rejected_early" if h2c_valid else "no_reference")
            entry[mode] = item
        res[f"{tgt}|tls1{ver - 10}|{PP.GROUPS[gi][1]}"] = entry
    return res


def pairs_check(verdicts: dict, pairs: list) -> tuple:
    """返回 (逐对结果, sensitivity 表)。"""
    per, sens = {}, {}
    for orig, var in pairs:
        for k, e in verdicts.items():
            tgt, ver, curve = k.split("|")
            if tgt != var:
                continue
            ko = f"{orig}|{ver}|{curve}"
            if ko not in verdicts:
                continue
            for mode in PROBE_MODES:
                if mode not in e or mode not in verdicts[ko]:
                    continue
                vv, vo = e[mode]["verdict"], verdicts[ko][mode]["verdict"]
                if e["control"] != "control_passed" or verdicts[ko]["control"] != "control_passed":
                    r = "inconclusive"
                elif vv == "violation" and vo != "violation":
                    r = "discriminated"
                elif vv != "violation":
                    r = "variant_not_detected"
                else:
                    r = "both_violation"
                per[f"{orig}~{var}|{ver}|{curve}|{mode}"] = {"orig": vo, "variant": vv, "result": r}
                sk = f"{ver}|{curve}|{mode}"
                if r == "discriminated":
                    sens[sk] = "demonstrated"
                elif r == "variant_not_detected" and sens.get(sk) != "demonstrated":
                    sens[sk] = "not_demonstrated"
    return per, sens


def load(paths: list) -> dict:
    groups = collections.defaultdict(list)
    for spec in paths:
        name, _, path = spec.rpartition("=") if "=" in spec else ("", "", spec)
        with open(path, encoding="utf-8") as f:
            for ln in f:
                if not ln.strip():
                    continue
                row = json.loads(ln)
                tgt = name or f"{row['host']}:{row['port']}"
                groups[(tgt, int(row["version"]), row["group"], row["mode"])].append(judge_row(row))
    return groups


def main(argv=None):
    ap = argparse.ArgumentParser(description="TLS ECDHE 点校验探针离线判定")
    ap.add_argument("files", nargs="+", help="[NAME=]probe.jsonl")
    ap.add_argument("--pair", action="append", default=[], help="原版:单点变体（目标名）")
    ap.add_argument("--json")
    ap.add_argument("--rows", action="store_true", help="输出里附逐连接重判结果")
    a = ap.parse_args(argv)
    groups = load(a.files)
    verdicts = judge(groups)
    per, sens = pairs_check(verdicts, [tuple(p.split(":", 1)) for p in a.pair])
    out = {"verdicts": verdicts, "pairs": per, "sensitivity": sens}
    if a.rows:
        out["rows"] = {"|".join(map(str, k)): v for k, v in sorted(groups.items())}
    s = json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            f.write(s + "\n")
    print(s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
