#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""weakkey_scan — 对证书/证书链/pcap 中**每一张**证书的 EC 公钥做小标量私钥判定。

用法
----
  python tools/weakkey/weakkey_scan.py [--bits 32] [--json out.json] 输入...

输入可以是：PEM（可含多张）、DER、pcap（取明文握手里服务端与客户端的
Certificate 消息，链上每一张都扫）、或 we-have-a-problem.com 发布的
impacted-intermediates.json 格式。

为什么"每一张"
--------------
eMudhra 出问题的是**中间 CA**，不是终端实体证书。本项目踩过
"只解析服务端终端证书→判定对象错位"的坑（汽车强标 20→2），
所以这里不区分链位置，全部扫描，并在结果里写明链位置与证据偏移。

退出码：有任何 weak_small_scalar → 2；否则 0。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from cryptoimpl import certder as CD          # noqa: E402  只读复用，不改
import weakscalar as W                        # noqa: E402

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)


def _subject(der: bytes) -> str:
    try:
        from cryptography import x509
        return x509.load_der_x509_certificate(der).subject.rfc4514_string()
    except Exception:                                       # SM2 证书等解析不了时不阻断
        return ""


def certs_from_file(path: str) -> list:
    """返回 [(der, 位置描述)]。"""
    with open(path, "rb") as f:
        blob = f.read()
    if path.endswith(".json"):
        j = json.loads(blob)
        return [(base64.b64decode("".join(e["pem"].strip().splitlines()[1:-1])),
                 f"json[{i}] issued_by={e.get('issued_by', '')}") for i, e in enumerate(j)]
    if b"-----BEGIN CERTIFICATE-----" in blob:
        return [(base64.b64decode(b"".join(m.split())), f"pem[{i}]")
                for i, m in enumerate(PEM_RE.findall(blob))]
    if blob[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return certs_from_pcap(path)
    return [(blob, "der")]


def pcap_chains(path: str) -> list:
    """返回 [(方向, 链位置, der, 证书在该方向 TCP 流内的偏移)]，服务端在前。"""
    from cryptoimpl import tlsparse as T
    from cryptoimpl.pcapio import read_pcap
    cdir, sdir, _meta = read_pcap(path)
    out = []
    for who, d in (("server", sdir), ("client", cdir)):
        side = T.parse_records(d.data)
        T.reassemble_handshake(side)
        m = next((x for x in side.messages if x.msg_type == T.HS_CERTIFICATE), None)
        if m is None:
            continue
        chain = None
        for tls13 in (False, True):
            try:
                chain = T.parse_certificate(m, side, tls13)
                break
            except T.Malformed:
                continue
        for idx, (der, off) in enumerate(chain or []):
            out.append((who, idx, der, off))
    return out


def certs_from_pcap(path: str) -> list:
    return [(der, f"{who}_chain[{idx}] stream_off={off}")
            for who, idx, der, off in pcap_chains(path)]


def scan_der(der: bytes, where: str, bits: int) -> dict:
    rec = {"where": where, "sha256": hashlib.sha256(der).hexdigest(),
           "subject": _subject(der)}
    try:
        info = CD.parse_cert_der(der)
    except Exception as e:
        return {**rec, "status": W.UNDECIDABLE, "detail": f"证书 DER 无法解析：{e}"}
    alg, prm = info["spki_alg_oid"], info["spki_param_oid"]
    curve = prm if alg == CD.OID_EC_PUBLIC_KEY else alg      # SM2 有两种 SPKI 写法
    rec.update({"spki_alg_oid": alg, "curve_oid": curve,
                "pubkey_point_off": info["pubkey_point_off"],
                "pubkey_point_len": info["pubkey_point_len"],
                "spki_sha256": hashlib.sha256(
                    der[info["spki_off"]:info["spki_off"] + info["spki_len"]]).hexdigest()})
    if alg != CD.OID_EC_PUBLIC_KEY and alg != CD.OID_SM2_CURVE:
        return {**rec, "status": "not_applicable",
                "detail": f"非 EC 公钥（{alg}），本判据不适用"}
    t = time.time()
    r = W.check_point(curve, info["pubkey_point"], bits)
    r["elapsed_s"] = round(time.time() - t, 2)
    return {**rec, **r}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--bits", type=int, default=W.DEFAULT_BITS)
    ap.add_argument("--json", help="结果写入此 JSON 文件")
    a = ap.parse_args(argv)

    results, cache = [], {}
    for p in a.inputs:
        for der, where in certs_from_file(p):
            # 同一把公钥（如交叉签名的两张证书）只算一次，结论两张都记
            key = CD.parse_cert_der(der)["spki_hash"] if der else None
            r = scan_der(der, f"{os.path.basename(p)}:{where}",
                         a.bits) if key not in cache else None
            if r is None:
                r = {**cache[key], "where": f"{os.path.basename(p)}:{where}",
                     "sha256": hashlib.sha256(der).hexdigest(), "subject": _subject(der),
                     "dedup": "同一 SPKI 已判过"}
            else:
                cache[key] = r
            results.append(r)
            ds = r.get("d_small", "")
            print(f"{r['status']:<18} d={str(ds):<6} {r.get('curve', ''):<10} "
                  f"{r.get('independent_check', ''):<7} {r['subject'][:48]:<48} {r['where']}")
    n_weak = sum(r["status"] == W.WEAK for r in results)
    summary = {"tool": "weakkey_scan", "bits": a.bits, "certs": len(results),
               "unique_spki": len(cache), "weak": n_weak,
               "by_status": {s: sum(r["status"] == s for r in results)
                             for s in sorted({r["status"] for r in results})},
               "results": results}
    print(f"\n共 {len(results)} 张证书（{len(cache)} 个不同公钥），"
          f"小标量弱私钥 {n_weak} 张；搜索区间 |d| ≤ 2^{a.bits}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1)
    return 2 if n_weak else 0


if __name__ == "__main__":
    sys.exit(main())
