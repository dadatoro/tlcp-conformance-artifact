#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""judge_pms.py —— 畸形预主密钥探针的离线判定（GB/T 38636—2020 §6.4.5.8，仅 ECC 套件）。

    python3 judge_pms.py one  CAP.pcap --port P --secrets client_keylog.txt --case CASE [--key senc.key] [--json out.json]
    python3 judge_pms.py gate out1.json out2.json ...      # 按目标汇总两级结论

每条流先按我方客户端导出的 PMS（PMS_CLIENT_RANDOM 行）**重新识别**用例，与 --case 不符即判
HARNESS_MISMATCH——防止"以为发了畸形值，其实没发"。然后用 msverify 的同一条推导链按导出值重算
master_secret，验双方 Finished，再看服务端回了什么：

  accepted          服务端 Finished 按畸形值重算通过 → 被测端用这个畸形值派生了密钥
  alert_before_ccs  服务端在自己的 CCS 之前发了明文告警（记下告警码）
  closed_no_alert   服务端没发 CCS、也没发告警就断开
  ccs_no_match      服务端发了 CCS，但 Finished 按畸形值重算不通过（例如以随机值代替后继续握手）

判定（每个目标 × 每个畸形用例）：
  control  用例 none 必须全部 accepted，否则该目标的畸形用例一律 inconclusive（探针或管线有问题）
  violation             任何一次 accepted —— 被测端接受了 §6.4.5.8 不允许的预主密钥
  no_violation_observed 全部未 accepted —— 只说明在本批试验里没观察到接受，**不是**"已校验"的证明
  若给了 --key，还用服务端加密私钥从 CKE 独立解出 PMS，与导出值逐字节比对（两条来源）。
"""
from __future__ import annotations
import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, "tools", "msverify"), REPO, os.path.join(REPO, "tools", "padding_oracle")]
import sm2pure as S                      # noqa: E402
import tlcp_ms_verify as V               # noqa: E402
from cryptoimpl import tlsparse as T     # noqa: E402
from multi_flow import read_all_flows    # noqa: E402

CASES = ("none", "ver_tls12", "ver_zero", "len47", "len49")
CLAUSE = "GB/T 38636-2020 §6.4.5.8"


def case_of(pms: bytes, cver: bytes) -> str:
    """由导出的 PMS 与 ClientHello.client_version 反推用例名；对不上任何用例返回 'unknown'。"""
    if len(pms) == 48:
        return {cver: "none", b"\x03\x03": "ver_tls12", b"\x00\x00": "ver_zero"}.get(pms[:2], "unknown")
    if pms[:2] != cver:
        return "unknown"
    return {47: "len47", 49: "len49"}.get(len(pms), "unknown")


def response_of(fin: dict, ss) -> tuple:
    """(类别, 告警)。fin 为 analyze_flow 返回的 finished 字典。"""
    if fin.get("client_pms"):
        return "accepted", None
    if ss.alerts:
        lv, desc, _ = ss.alerts[0]
        return "alert_before_ccs", f"{V_ALERT_LEVEL.get(lv, lv)}/{V_ALERT_DESC.get(desc, desc)}"
    if ss.saw_ccs:
        return "ccs_no_match", None
    return "closed_no_alert", None


V_ALERT_LEVEL = {1: "warning", 2: "fatal"}
V_ALERT_DESC = {10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed", 40: "handshake_failure",
                47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
                80: "internal_error"}


def judge_flow(cd, sd, secrets: dict, keys: list, expect: str) -> dict:
    cs, ss = T.parse_records(cd.data), T.parse_records(sd.data)
    T.reassemble_handshake(cs)
    T.reassemble_handshake(ss)
    ch = next((m for m in cs.messages if m.msg_type == 1), None)
    if ch is None:
        return {"outcome": "no_clienthello"}
    cr, cver = ch.body[2:34].hex(), ch.body[0:2]
    sec = secrets.get(cr)
    if sec is None or "pms" not in sec:
        return {"client_random": cr, "outcome": "no_exported_pms"}
    pms = sec["pms"]
    got = case_of(pms, cver)
    out = {"client_random": cr, "pms_len": len(pms), "pms_head": pms[:2].hex(), "case_seen": got}
    if got != expect:
        out["outcome"] = "HARNESS_MISMATCH"
        return out
    res = V.analyze_flow(cd, sd, keys, [], {cr: {"pms": pms}}, [])
    out["msverify_verdict"] = res.get("verdict")
    if keys:   # 第二条来源：服务端私钥解 CKE（47/49 字节时 S3 必 FAIL，但 S2 的明文仍可比）
        s2 = next((st for st in res["steps"] if st["id"] == "S2"), None)
        dec = (s2 or {}).get("values", {}).get("pms")
        out["server_key_pms_match"] = (dec == pms.hex()) if dec else None
    cat, alert = response_of(res.get("finished", {}), ss)
    out.update({"outcome": cat, "alert": alert})
    return out


def cmd_one(a):
    secrets = V.load_client_secrets(a.secrets)
    keys = [(p, S.load_private_key(p, None)) for p in a.key]
    flows = read_all_flows(a.pcap, a.port)
    rows = [judge_flow(cd, sd, secrets, keys, a.case) for cd, sd, _ in flows]
    # 没发 ClientHello 的连接不是一次试验（GmSSL 进程重启期间重试循环留下的空连接），单独计数、不进分母
    stray = sum(r["outcome"] == "no_clienthello" for r in rows)
    rows = [r for r in rows if r["outcome"] != "no_clienthello"]
    dist = collections.Counter(r["outcome"] if r.get("alert") is None else f"{r['outcome']}:{r['alert']}" for r in rows)
    summ = {"target": a.target or os.path.basename(a.pcap), "case": a.case, "n": len(rows), "dist": dict(dist),
            "server_key_pms_mismatch": sum(r.get("server_key_pms_match") is False for r in rows),
            "stray_connections": stray, "rows": rows}
    print(json.dumps({k: v for k, v in summ.items() if k != "rows"}, ensure_ascii=False))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(summ, f, ensure_ascii=False, indent=1)
    return 0


def gate(summaries: list) -> dict:
    """按目标汇总：{target: {case: verdict}}。"""
    by = collections.defaultdict(dict)
    for s in summaries:
        by[s["target"]][s["case"]] = s
    out = {}
    for tgt, cs in by.items():
        ctrl = cs.get("none")
        ctrl_ok = bool(ctrl) and ctrl["n"] > 0 and ctrl["dist"] == {"accepted": ctrl["n"]} \
            and not ctrl["server_key_pms_mismatch"]
        v = {"none": "control_passed" if ctrl_ok else "control_failed"}
        for c, s in cs.items():
            if c == "none":
                continue
            bad = s["n"] == 0 or s["server_key_pms_mismatch"] or any(
                k.split(":")[0] in ("HARNESS_MISMATCH", "no_exported_pms", "no_clienthello") for k in s["dist"])
            if not ctrl_ok or bad:
                v[c] = "inconclusive"
            elif s["dist"].get("accepted", 0) > 0:
                v[c] = "violation"
            else:
                v[c] = "no_violation_observed"
        out[tgt] = {"clause": CLAUSE, "verdicts": v, "dist": {c: s["dist"] for c, s in cs.items()}}
    return out


def cmd_gate(a):
    res = gate([json.load(open(p, encoding="utf-8")) for p in a.files])
    print(json.dumps(res, ensure_ascii=False, indent=1))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("one")
    o.add_argument("pcap")
    o.add_argument("--port", type=int, required=True)
    o.add_argument("--secrets", required=True, help="我方客户端 keylog（含 PMS_CLIENT_RANDOM 行）")
    o.add_argument("--case", required=True, choices=CASES)
    o.add_argument("--key", action="append", default=[], help="服务端加密私钥（可选，第二条来源）")
    o.add_argument("--target", default=None)
    o.add_argument("--json")
    g = sub.add_parser("gate")
    g.add_argument("files", nargs="+")
    g.add_argument("--json")
    a = ap.parse_args(argv)
    return cmd_one(a) if a.cmd == "one" else cmd_gate(a)


if __name__ == "__main__":
    sys.exit(main())
