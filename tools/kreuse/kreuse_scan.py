#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kreuse_scan — 跨会话检测 TLCP 握手中的 SM2 签名随机数 k 复用。

用法
----
  python tools/kreuse/kreuse_scan.py [--json out.json] [--reveal] [--all-flows] 输入...

输入：pcap 文件或目录（递归 .pcap/.cap）。每份 pcap 默认取载荷最多的那条流
（与主流水线 read_pcap 一致）；--all-flows 改为拆出全部 TCP 流（按 SYN 分化身）。

取哪些签名
----------
TLCP（版本 0x0101）明文握手里的两处 SM2 签名：
  · 服务端 ServerKeyExchange（GB/T 38636 §6.4.5.4）：ECC 分支签 cr‖sr‖u24(加密证书)，
    ECDHE 分支签 cr‖sr‖ServerECDHEParams；签名公钥 = Certificate 第 1 张（签名证书）；
  · 客户端 CertificateVerify（§6.4.5.9）：签 SM3(ClientHello…ClientKeyExchange)。
签名原文在本文件**独立拼接**，同时调用主流水线 cryptoimpl/hssig.py 取验签结论做对照；
两边对同一条签名的 valid/invalid 不一致即记 internal_mismatch 且不入桶。

只有验签通过的签名进入 (公钥, x1) 分桶，理由见 kreuse_core 模块说明。

不覆盖
------
RFC 8998（TLS 1.3 国密）的 CertificateVerify 已加密；非默认签名者 ID 的签名验不过，
落 not_bucketed；证书链上 CA 的签名本工具不取（样本量小，留作后续）。

输出与退出码
------------
默认只输出私钥指纹（sha256 前 16 位），--reveal 才输出 d。有任何 k_reuse_* 结论 → 退出码 2。
本工具不在 selftest.CODE_GLOBS 内：不改代码指纹、自检凭证与冻结数字。
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tools", "padding_oracle"))

from cryptoimpl import tlsparse as T            # noqa: E402  只读复用
from cryptoimpl import hssig as HS              # noqa: E402
from cryptoimpl.pcapio import read_pcap         # noqa: E402
import kreuse_core as K                         # noqa: E402
import kreuse_ecdsa as KE                       # noqa: E402  2026-11-03：国际侧（TLS 1.2 ECDSA SKE）

TLCP_VER = 0x0101
TLS12_VER = 0x0303
HS_CH, HS_SH, HS_CERT, HS_SKE, HS_CREQ, HS_SHD, HS_CV, HS_CKE = 1, 2, 11, 12, 13, 14, 15, 16


def _suites() -> dict:
    with open(os.path.join(ROOT, "data", "params.json"), encoding="utf-8") as f:
        return json.load(f)["cipher_suites"]


def _raw(m) -> bytes:
    return bytes([m.msg_type]) + len(m.body).to_bytes(3, "big") + m.body


def _rs(der: bytes):
    try:
        return HS._sig_rs(der)
    except Exception:                                   # noqa: BLE001
        return None


def flows_of(path: str, all_flows: bool) -> list:
    if not all_flows:
        c, s, meta = read_pcap(path)
        return [(c, s, meta)]
    import multi_flow as MF
    out = []
    for port in sorted(_ports(path)):
        out += MF.read_all_flows(path, port)
    return out


def _ports(path: str) -> set:
    """--all-flows 时需要知道服务端口：取每条流 SYN 的目的端口。粗筛，交给 read_all_flows 精确拆分。"""
    import struct
    blob = open(path, "rb").read()
    endian = "<" if blob[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    link = struct.unpack(endian + "I", blob[20:24])[0]
    pos, ports = 24, set()
    while pos + 16 <= len(blob):
        caplen = struct.unpack(endian + "I", blob[pos + 8:pos + 12])[0]
        fr = blob[pos + 16:pos + 16 + caplen]; pos += 16 + caplen
        ip = fr[14:] if link == 1 else fr
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 15) * 4
        tcp = ip[ihl:]
        if len(tcp) >= 14 and tcp[13] & 0x02 and not tcp[13] & 0x10:
            ports.add(struct.unpack("!H", tcp[2:4])[0])
    return ports


def sigs_of_flow(cdir, sdir, where: str, suites: dict) -> tuple:
    """返回 (签名记录列表, 本流的覆盖说明)。"""
    cs, ss = T.parse_records(cdir.data), T.parse_records(sdir.data)
    T.reassemble_handshake(cs); T.reassemble_handshake(ss)
    cm = {m.msg_type: m for m in cs.messages}
    sm = {m.msg_type: m for m in ss.messages}
    if HS_CH not in cm or HS_SH not in sm:
        return [], "no_handshake"
    ch, sh = T.parse_client_hello(cm[HS_CH], cs), T.parse_server_hello(sm[HS_SH], ss)
    if sh["legacy_version"] == TLS12_VER:
        return sigs_of_tls12_flow(cs, ss, cm, sm, ch, sh, where, suites)
    if sh["legacy_version"] != TLCP_VER:
        return [], "not_tlcp"
    kx = suites.get("0x%04X" % sh["cipher_suite"], {}).get("kx", "").upper()
    out = []
    try:
        certs = [d for d, _ in T.parse_certificate(sm[HS_CERT], ss, False)] if HS_CERT in sm else []
    except T.Malformed:
        certs = []

    def add(slot, cert, msg, sig_der, main_verdict):
        rec = {"where": f"{where}:{slot}", "slot": slot}
        rs = _rs(sig_der)
        if cert is None or rs is None:
            out.append({**rec, "valid": False, "x1": None, "status": "undecidable",
                        "detail": "缺签名证书或签名值不可解析"})
            return
        try:
            pub = HS.P2.cert_pubkey(cert)
        except Exception as e:                           # noqa: BLE001
            out.append({**rec, "valid": False, "x1": None, "status": "undecidable",
                        "detail": f"签名证书公钥取不出：{e}"})
            return
        r = K.signature_record(pub, msg, rs[0], rs[1])
        mine = "valid" if r["valid"] else "invalid"
        if main_verdict in ("valid", "invalid") and main_verdict != mine:
            out.append({**rec, **r, "valid": False, "x1": None, "status": "internal_mismatch",
                        "detail": f"本工具 {mine}、主流水线 hssig {main_verdict}——签名原文拼接不一致"})
            return
        out.append({**rec, **r, "status": "bucketed" if r["valid"] else "not_bucketed",
                    "main_verdict": main_verdict})

    # 服务端 SKE
    if HS_SKE in sm and kx in ("ECC", "ECDHE"):
        try:
            ske = T.parse_tlcp_ske(sm[HS_SKE], ss, kx)
            if kx == "ECC":
                body = (len(certs[1]).to_bytes(3, "big") + certs[1]) if len(certs) >= 2 else None
            else:
                body = sm[HS_SKE].body[:4 + ske["point_len"]]
            main = HS.check_ske(ch["random"], sh["random"], kx, ske, sm[HS_SKE].body, certs)[0]
            if body is None:
                out.append({"where": f"{where}:ske", "slot": "ske", "valid": False, "x1": None,
                            "status": "undecidable", "detail": "ECC 签名原文需加密证书，链上只有 1 张"})
            else:
                add("ske", certs[0] if certs else None, ch["random"] + sh["random"] + body, ske["sig"], main)
        except T.Malformed as e:
            out.append({"where": f"{where}:ske", "slot": "ske", "valid": False, "x1": None,
                        "status": "undecidable", "detail": f"SKE 解析失败：{e}"})
    # 客户端 CertificateVerify
    if HS_CV in cm:
        try:
            ccerts = [d for d, _ in T.parse_certificate(cm[HS_CERT], cs, False)] if HS_CERT in cm else []
        except T.Malformed:
            ccerts = []
        tr = _raw(cm[HS_CH]) + b"".join(_raw(sm[t]) for t in (HS_SH, HS_CERT, HS_SKE, HS_CREQ, HS_SHD) if t in sm)
        tr += (_raw(cm[HS_CERT]) if HS_CERT in cm else b"") + (_raw(cm[HS_CKE]) if HS_CKE in cm else b"")
        n = int.from_bytes(cm[HS_CV].body[:2], "big")
        main = HS.check_cv(cs.messages, ss.messages, ccerts)
        add("cv", ccerts[0] if ccerts else None, HS.P2.sm3(tr), cm[HS_CV].body[2:2 + n],
            main[0] if main else "absent")
    return out, "tlcp"


def _ecdsa_cert_pub(cert_der: bytes):
    """ECDSA 证书公钥 → (曲线键, (x, y))；非 EC 或曲线不在表内返回 (None, None)。用 cryptography 解析（只读 SPKI）。"""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        pk = x509.load_der_x509_certificate(cert_der).public_key()
    except Exception:                                   # noqa: BLE001
        return None, None
    if not isinstance(pk, ec.EllipticCurvePublicKey):
        return None, None
    key = {"secp256r1": "secp256r1", "secp384r1": "secp384r1", "secp521r1": "secp521r1", "secp256k1": "secp256k1"}.get(pk.curve.name)
    if key is None:
        return None, None
    nums = pk.public_numbers()
    return key, (nums.x, nums.y)


def sigs_of_tls12_flow(cs, ss, cm, sm, ch, sh, where: str, suites: dict) -> tuple:
    """TLS 1.2 ECDHE_ECDSA：ServerKeyExchange 的 ECDSA 签名（RFC 8422 §5.4）。
    签名原文 = client_random ‖ server_random ‖ ServerECDHParams（curve_type‖named_curve‖point_len‖point）；
    SignatureAndHashAlgorithm 两字节决定哈希，签名值为 DER SEQUENCE{r, s}。
    客户端 CertificateVerify（ECDSA）本版不取：基准里没有带客户端证书的 TLS 1.2 样本，留待有样本再加。"""
    out = []
    kx_sig = suites.get("0x%04X" % sh["cipher_suite"], {})
    if HS_SKE not in sm or (kx_sig.get("au") or "").upper() != "ECDSA":
        return out, "tls12_no_ecdsa_ske"
    b = sm[HS_SKE].body
    if len(b) < 4 or b[0] != 3:
        return out, "tls12_no_ecdsa_ske"
    plen = b[3]
    params = b[:4 + plen]
    p = 4 + plen
    if len(b) < p + 4:
        out.append({"where": f"{where}:ske", "slot": "ske", "valid": False, "x1": None, "status": "undecidable",
                    "detail": "SKE 签名字段截断"})
        return out, "tls12"
    hash_alg, sig_alg = b[p], b[p + 1]
    siglen = int.from_bytes(b[p + 2:p + 4], "big")
    sig_der = b[p + 4:p + 4 + siglen]
    hname = KE.HASH_ALG_12.get(hash_alg)
    if sig_alg != 3 or hname is None:                    # SignatureAlgorithm.ecdsa = 3
        out.append({"where": f"{where}:ske", "slot": "ske", "valid": False, "x1": None, "status": "undecidable",
                    "detail": f"SKE 签名算法 ({hash_alg},{sig_alg}) 不是 ECDSA 或哈希未知"})
        return out, "tls12"
    try:
        certs = [d for d, _ in T.parse_certificate(sm[HS_CERT], ss, False)] if HS_CERT in sm else []
    except T.Malformed:
        certs = []
    ck, pub = _ecdsa_cert_pub(certs[0]) if certs else (None, None)
    rs = _rs(sig_der)
    if ck is None or rs is None:
        out.append({"where": f"{where}:ske", "slot": "ske", "valid": False, "x1": None, "status": "undecidable",
                    "detail": "签名证书不是已登记曲线上的 ECDSA 公钥，或签名值不可解析"})
        return out, "tls12"
    msg = ch["random"] + sh["random"] + params
    r = KE.signature_record(ck, pub, hname, msg, rs[0], rs[1])
    out.append({"where": f"{where}:ske", "slot": "ske", **r, "status": "bucketed" if r["valid"] else "not_bucketed",
                "main_verdict": "n/a（主流水线不验 TLS 1.2 SKE 签名）"})
    return out, "tls12"


def iter_inputs(paths: list):
    for p in paths:
        if os.path.isdir(p):
            for dp, dn, fn in os.walk(p):
                dn[:] = [d for d in dn if not d.startswith("_")]
                for f in sorted(fn):
                    if f.endswith((".pcap", ".cap")):
                        yield os.path.join(dp, f)
        else:
            yield p


def scan(paths: list, all_flows: bool = False) -> dict:
    suites = _suites()
    recs, flows = [], {"tlcp": 0, "tls12": 0, "tls12_no_ecdsa_ske": 0, "not_tlcp": 0, "no_handshake": 0, "error": 0}
    for p in iter_inputs(paths):
        try:
            fl = flows_of(p, all_flows)
        except Exception:                                # noqa: BLE001
            flows["error"] += 1
            continue
        for i, (c, s, meta) in enumerate(fl):
            where = os.path.basename(p) + (f"#flow{i}" if all_flows else "")
            try:
                rr, kind = sigs_of_flow(c, s, where, suites)
            except Exception as e:                       # noqa: BLE001
                flows["error"] += 1
                recs.append({"where": where, "status": "undecidable", "valid": False, "x1": None,
                             "detail": f"解析异常：{e}"})
                continue
            flows[kind] += 1
            recs += rr
    # SM2 记录与 ECDSA 记录分开分桶（键空间不同：SM2 用 (r−e)，ECDSA 用 r）
    findings = K.find_reuse([r for r in recs if "curve" not in r]) + KE.find_reuse([r for r in recs if "curve" in r])
    cov = {}
    for r in recs:
        cov[r["status"]] = cov.get(r["status"], 0) + 1
    return {"tool": "kreuse_scan", "flows": flows, "signatures": len(recs), "coverage": cov,
            "findings": findings, "records": recs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--json")
    ap.add_argument("--reveal", action="store_true", help="输出恢复出的私钥 d（默认只给指纹）")
    ap.add_argument("--all-flows", action="store_true")
    a = ap.parse_args(argv)
    res = scan(a.inputs, a.all_flows)
    for f in res["findings"]:
        if a.reveal and "_d" in f:
            f["d_hex"] = "%064x" % f["_d"]
        f.pop("_d", None)
    for r in res["records"]:
        r.pop("_d", None)
    print(f"流：{res['flows']}  签名：{res['signatures']}  分桶覆盖：{res['coverage']}")
    for f in res["findings"]:
        print(f"[{f['status']}] {f['detail']}")
        for w in f["where"]:
            print(f"    {w}")
        if "d_fingerprint" in f:
            print(f"    私钥指纹 {f['d_fingerprint']}  复核 {f['check']}" + (f"  d={f['d_hex']}" if "d_hex" in f else ""))
    if not res["findings"]:
        print("未发现 k 复用（只说明已入桶的签名之间没有碰撞，不代表随机数源合格）")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=1)
    return 2 if any(f["status"].startswith("k_reuse") for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
