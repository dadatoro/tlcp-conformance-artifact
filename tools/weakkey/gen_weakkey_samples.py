#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_weakkey_samples — 小标量弱私钥判据的阳性/阴性对照样本。

产物（tools/weakkey/samples/）：
  wk01_emudhra_chain.pcap   TLS 1.2 明文握手，服务端链 = [自建终端证书, 真实 EM OV TLS CA - G3C]
                            —— 弱的是**中间 CA**（d=4），终端证书本身是随机强密钥
  wk02_p256_n_minus_7.pem   P-256，d = n − 7（"负"小标量，BSGS 单向大步曾漏检）
  wk03_p384_edge.pem        P-384，d = 2^32 − 1（区间上沿，必须命中）
  wk04_p384_outside.pem     P-384，d = 2^33 + 1（区间外，必须 not_in_range）
  wk05_sm2_d7.pem           SM2，d = 7（OpenSSL 3.0.2 自签）
  wk06_p384_random.pem      P-384，随机强密钥（阴性对照）

**不**用 eMudhra 的弱私钥签任何东西：终端证书由本地自建 CA 签发，
链上的 eMudhra 中间证书原样放入。扫描只看公钥，不需要链能验通。
"""

from __future__ import annotations

import datetime as dt
import json
import base64
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from cryptography import x509                                  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization   # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec      # noqa: E402
from cryptography.x509.oid import NameOID                     # noqa: E402

from cryptoimpl.pcapio import PcapWriter                      # noqa: E402
import weakscalar as W                                        # noqa: E402

OUT = os.path.join(HERE, "samples")
NOW = dt.datetime(2026, 10, 22, tzinfo=dt.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "weakkey-lab")])


def selfsigned(key, cn) -> bytes:
    c = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=30))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def leaf(ca_key, ca_name, cn) -> bytes:
    k = ec.generate_private_key(ec.SECP256R1())
    c = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(ca_name))
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
         .sign(ca_key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def write_pem(path, der):
    with open(path, "wb") as f:
        f.write(b"-----BEGIN CERTIFICATE-----\n")
        b = base64.b64encode(der)
        for i in range(0, len(b), 64):
            f.write(b[i:i + 64] + b"\n")
        f.write(b"-----END CERTIFICATE-----\n")


def sm2_selfsigned(d: int, cn: str = "wk05 sm2 d=7") -> bytes:
    """OpenSSL 3.0.2 以 SM2 私钥 d 自签证书（cryptography 不支持 SM2）。"""
    def tlv(t, b):
        return bytes([t, len(b)]) + b
    sm2 = bytes.fromhex("06082a811ccf5501822d")
    ecpk = bytes.fromhex("06072a8648ce3d0201")
    ecpriv = tlv(0x30, b"\x02\x01\x01" + tlv(0x04, d.to_bytes(32, "big")))
    p8 = tlv(0x30, b"\x02\x01\x00" + tlv(0x30, ecpk + sm2) + tlv(0x04, ecpriv))
    with tempfile.TemporaryDirectory() as td:
        k = os.path.join(td, "k.der")
        open(k, "wb").write(p8)
        c = os.path.join(td, "c.der")
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", k, "-keyform", "DER",
                        "-sm3", "-subj", f"/CN={cn}/O=weakkey-lab", "-days", "30",
                        "-outform", "DER", "-out", c], check=True, capture_output=True)
        return open(c, "rb").read()


def _tlv(tag, body):
    n = len(body)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def _kids(buf):
    from cryptoimpl import certder as CD
    out, p = [], 0
    while p < len(buf):
        tag, _h, ln, voff, nxt = CD.read_tlv(buf, p)
        out.append((tag, buf[voff:voff + ln]))
        p = nxt
    return out


def spki_to_algorithm_oid(der: bytes) -> bytes:
    """把 SPKI 的 {id-ecPublicKey, sm2p256v1} 改写成 {sm2p256v1}（algorithm_oid 形式）。

    这是 `genpkey -algorithm SM2` 产出的那种写法（certder.classify_key 文档有记）。
    OpenSSL 3.0.2 拒绝加载该形式的私钥，无法用指定 d 直接签出，所以做 DER 改写；
    **签名因此失效**——本样本只测 SPKI 解析分支，扫描本就不验签。
    """
    (_, cert), = _kids(der)
    tbs, sigalg, sig = _kids(cert)
    t = _kids(tbs[1])
    i = 1 if t[0][0] == 0xA0 else 0
    spki = _kids(t[i + 5][1])
    spki[0] = (0x30, bytes.fromhex("06082a811ccf5501822d"))
    t[i + 5] = (0x30, b"".join(_tlv(a, b) for a, b in spki))
    new_tbs = _tlv(0x30, b"".join(_tlv(a, b) for a, b in t))
    return _tlv(0x30, new_tbs + _tlv(*sigalg) + _tlv(*sig))


# ---------------------------------------------------------------- TLS 1.2 明文握手
def _hs(t, body):
    return bytes([t]) + len(body).to_bytes(3, "big") + body


def _rec(body, ver=0x0303):
    out = b""
    for i in range(0, len(body), 16384):
        chunk = body[i:i + 16384]
        out += struct.pack("!BHH", 22, ver, len(chunk)) + chunk
    return out


def tls12_pcap(path, chain, server_ip, ver=0x0303, suite=b"\xc0\x2b", port=443):
    """只含明文 ClientHello / ServerHello / Certificate / ServerHelloDone 的握手片段。

    TLCP 用 ver=0x0101、suite=ECC_SM4_CBC_SM3（0xE013）；Certificate 按 GB/T 38636
    §6.4.5.3 依次放签名证书、加密证书。
    """
    rnd = os.urandom
    v = ver.to_bytes(2, "big")
    ch = v + rnd(32) + b"\x00" + b"\x00\x02" + suite + b"\x01\x00" + b"\x00\x00"
    sh = v + rnd(32) + b"\x00" + suite + b"\x00" + b"\x00\x00"
    certs = b"".join(len(c).to_bytes(3, "big") + c for c in chain)
    cert = len(certs).to_bytes(3, "big") + certs
    w = PcapWriter(path, server_ip=server_ip, server_port=port)
    w.handshake_open()
    w.data(True, _rec(_hs(1, ch), ver if ver == 0x0101 else 0x0301))
    w.data(False, _rec(_hs(2, sh) + _hs(11, cert) + _hs(14, b""), ver))
    w.close()


def main():
    os.makedirs(OUT, exist_ok=True)
    j = json.load(open(os.path.join(OUT, "emudhra_impacted_intermediates.json")))
    em = next(e for e in j if e["name"] == "EM OV TLS CA - G3C"
              and e["issued_by"] == "emSign Root TLS CA - G3")
    em_der = base64.b64decode("".join(em["pem"].strip().splitlines()[1:-1]))

    ca = ec.generate_private_key(ec.SECP256R1())
    lf = leaf(ca, "weakkey-lab test CA", "shop.example.test")
    tls12_pcap(os.path.join(OUT, "wk01_emudhra_chain.pcap"), [lf, em_der], "10.0.7.1")

    # n−k 的 k 必须 > m=2^16：k ≤ m 时 i=0 那一步靠 x(−P)=x(P) 就命中了，
    # 测不到"不搜 −Q"这个缺陷（变异 M2 第一次跑时 wk02 用 n−7，实测没变红）
    nP256 = W.CURVES["secp256r1"]["n"]
    K02 = (1 << 31) + 5
    write_pem(os.path.join(OUT, "wk02_p256_n_minus_k.pem"),
              selfsigned(ec.derive_private_key(nP256 - K02, ec.SECP256R1()), "wk02 p256 d=n-(2^31+5)"))
    write_pem(os.path.join(OUT, "wk03_p384_edge.pem"),
              selfsigned(ec.derive_private_key((1 << 32) - 1, ec.SECP384R1()), "wk03 p384 d=2^32-1"))
    write_pem(os.path.join(OUT, "wk04_p384_outside.pem"),
              selfsigned(ec.derive_private_key((1 << 33) + 1, ec.SECP384R1()), "wk04 p384 d=2^33+1"))
    # wk08 TLCP 双证书：签名证书随机强密钥，加密证书 d = 0x1234（4660）
    import secrets
    nS = W.CURVES["sm2p256v1"]["n"]
    sig = sm2_selfsigned(secrets.randbelow(nS - 2) + 1, "tlcp-srv.wk08.test sign")
    enc = sm2_selfsigned(0x1234, "tlcp-srv.wk08.test enc")
    tls12_pcap(os.path.join(OUT, "wk08_tlcp_weak_enc_cert.pcap"), [sig, enc], "10.0.7.8",
               ver=0x0101, suite=b"\xe0\x13", port=8443)

    sm2der = sm2_selfsigned(7)
    write_pem(os.path.join(OUT, "wk05_sm2_d7.pem"), sm2der)
    write_pem(os.path.join(OUT, "wk07_sm2_algoid_d7.pem"), spki_to_algorithm_oid(sm2der))
    write_pem(os.path.join(OUT, "wk06_p384_random.pem"),
              selfsigned(ec.generate_private_key(ec.SECP384R1()), "wk06 p384 random"))

    # 预期结论在生成期就写定，跑完再对账，不事后迁就实现
    expected = {
        "wk01_emudhra_chain.pcap": [["not_in_range", None], ["weak_small_scalar", 4]],
        "wk02_p256_n_minus_k.pem": [["weak_small_scalar", -K02]],
        "wk07_sm2_algoid_d7.pem": [["weak_small_scalar", 7]],
        "wk08_tlcp_weak_enc_cert.pcap": [["not_in_range", None], ["weak_small_scalar", 0x1234]],
        "wk03_p384_edge.pem": [["weak_small_scalar", (1 << 32) - 1]],
        "wk04_p384_outside.pem": [["not_in_range", None]],
        "wk05_sm2_d7.pem": [["weak_small_scalar", 7]],
        "wk06_p384_random.pem": [["not_in_range", None]],
    }
    json.dump(expected, open(os.path.join(OUT, "expected.json"), "w"), indent=1)
    print("样本已生成：", ", ".join(sorted(expected)))


if __name__ == "__main__":
    main()
