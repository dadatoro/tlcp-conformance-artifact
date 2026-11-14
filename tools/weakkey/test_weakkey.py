#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_weakkey — 小标量弱私钥判据的门禁 + 变异证伪。

门禁（W01–W06）全部通过退出码 0；任何一条失败退出码 1。
变异（M1–M6）：逐个把被测代码改坏，**每个都必须让门禁变红**，
否则说明门禁对它声称要守的那件事不敏感（见项目"门禁看起来在工作"清单）。

  python tools/weakkey/test_weakkey.py            # 门禁
  python tools/weakkey/test_weakkey.py --mutate   # 门禁 + 变异
"""

from __future__ import annotations

import io
import json
import os
import sys
import contextlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import weakscalar as W           # noqa: E402
import weakkey_scan as S         # noqa: E402

SAMPLES = os.path.join(HERE, "samples")
# Scott Helme 2026-10-20 公布的 8 个 d（独立来源，不是本工具的输出）
HELME = {"EM DV TLS CA - G3B": 156, "EM DV TLS CA - G3C": 230,
         "EM EV TLS CA - G3B": 115, "EM EV TLS CA - G3C": 56,
         "EM OV TLS CA - G3B": 155, "EM OV TLS CA - G3C": 4,
         "EM OV CS CA - G3B": 66, "EM OV CS CA - G3C": 237}
BITS = 32


def _scan(path):
    out = []
    with contextlib.redirect_stdout(io.StringIO()):
        for der, where in S.certs_from_file(path):
            out.append(S.scan_der(der, where, BITS))
    return out


def gates() -> list:
    fails = []

    def check(cond, name):
        if not cond:
            fails.append(name)

    # W01 模块自检（参数与 cryptography/OpenSSL 对账、区间边界、区间外不误报）
    check(not W.self_test(), "W01 weakscalar.self_test")

    # W02 eMudhra 16 张全部命中，d 与 Helme 表逐张一致，独立复验 match
    j = json.load(open(os.path.join(SAMPLES, "emudhra_impacted_intermediates.json")))
    res = _scan(os.path.join(SAMPLES, "emudhra_impacted_intermediates.json"))
    check(len(res) == 16, f"W02 样本数 {len(res)} ≠ 16")
    for e, r in zip(j, res):
        ok = (r["status"] == W.WEAK and r.get("d_small") == HELME[e["name"]]
              and r.get("independent_check") == "match")
        check(ok, f"W02 {e['name']} via {e['issued_by']}: {r['status']} d={r.get('d_small')}")

    # W03 合成样本与生成期写定的预期逐条对账（含链位置）
    exp = json.load(open(os.path.join(SAMPLES, "expected.json")))
    for fn, want in exp.items():
        got = [[r["status"], r.get("d_small")] for r in _scan(os.path.join(SAMPLES, fn))]
        check(got == want, f"W03 {fn}: 期望 {want} 实得 {got}")

    # W04 "前提不成立所以沉默"：RSA 证书必须 not_applicable，不得给 not_in_range
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa")])
    t0 = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    der = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key())
           .serial_number(1).not_valid_before(t0).not_valid_after(t0 + dt.timedelta(days=1))
           .sign(k, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    check(S.scan_der(der, "rsa", BITS)["status"] == "not_applicable", "W04 RSA 应为 not_applicable")

    # W05 曲线不在表内 / 点不在曲线上 → undecidable，不得 not_in_range
    C = W.CURVES["secp384r1"]
    g = b"\x04" + C["gx"].to_bytes(48, "big") + C["gy"].to_bytes(48, "big")
    off = bytearray(g)
    off[48] ^= 1
    check(W.check_point("1.3.132.0.35", g)["status"] == W.UNDECIDABLE, "W05 P-521 应 undecidable")
    check(W.check_point("secp384r1", bytes(off))["status"] == W.UNDECIDABLE, "W05 离线点应 undecidable")

    # W06 压缩点同样可判（G 的压缩编码 = d=1）
    comp = bytes([0x02 + (C["gy"] & 1)]) + C["gx"].to_bytes(48, "big")
    r = W.check_point("secp384r1", comp, 16)
    check(r["status"] == W.WEAK and r.get("d_small") == 1, f"W06 压缩点 d=1：{r['status']}")
    return fails


# ---------------------------------------------------------------- 变异
@contextlib.contextmanager
def patched(obj, name, val):
    old = getattr(obj, name)
    setattr(obj, name, val)
    W._BABY_CACHE.clear()
    try:
        yield
    finally:
        setattr(obj, name, old)
        W._BABY_CACHE.clear()


def mutations():
    orig_pos, orig_dlog, orig_ind = W._bsgs_pos, W.small_scalar_dlog, W.independent_pubkey
    orig_pcap = S.certs_from_pcap

    def no_neg(Q, C, bits=W.DEFAULT_BITS):          # M2 删掉对 −Q 的第二遍
        m, baby, mn = W._baby_table(C["gx"], bits)
        return orig_pos(Q, C, m, baby, mn)

    def half_range(Q, C, bits=W.DEFAULT_BITS):      # M3 区间只覆盖一半比特
        return orig_dlog(Q, C, bits // 2)

    def leaf_only(path):                            # M5 只扫终端证书（链位置 0）
        return [c for c in orig_pcap(path) if "chain[0]" in c[1]]

    def bad_oracle(curve_key, d, nb):               # M6 独立复验退化成"自己验自己"的反面：总不一致
        r = orig_ind(curve_key, d, nb)
        return None if r is None else bytes([r[0]]) + bytes(len(r) - 1)

    return [
        ("M1 BSGS 恒返回未命中", W, "small_scalar_dlog", lambda Q, C, bits=32: None),
        ("M2 不搜 −Q（n−k 漏检）", W, "small_scalar_dlog", no_neg),
        ("M3 搜索区间减半", W, "small_scalar_dlog", half_range),
        ("M4 SM2 两种 SPKI 写法只认一种", S.CD, "OID_SM2_CURVE", "0.0"),
        ("M5 pcap 只扫终端证书", S, "certs_from_pcap", leaf_only),
        ("M6 独立复验不一致", W, "independent_pubkey", bad_oracle),
    ]


def main():
    fails = gates()
    for f in fails:
        print("FAIL", f)
    print(f"门禁：{'全部通过' if not fails else f'{len(fails)} 项失败'}")
    rc = 1 if fails else 0
    if "--mutate" in sys.argv and not fails:
        killed = 0
        ms = mutations()
        for name, obj, attr, val in ms:
            with patched(obj, attr, val):
                f = gates()
            killed += bool(f)
            print(f"{'KILLED' if f else 'SURVIVED'}  {name}  ({len(f)} 项门禁变红"
                  f"{'：' + f[0] if f else ''})")
        print(f"变异：{killed}/{len(ms)} 被门禁杀死")
        rc = rc or (0 if killed == len(ms) else 1)
    return rc


if __name__ == "__main__":
    sys.exit(main())
