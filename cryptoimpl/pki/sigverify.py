"""sigverify —— 证书 / CRL / OCSP 响应的签名验签，多后端异构。

一个签名对象 = (被签字节 tbs, 签名算法 OID, 签名值, 签发者 SPKI)。三类对象都归约到这里。

后端（每个独立给出 valid / invalid / unsupported，不互相借用代码）：
  pure          本模块：自己解 DER，SM2 按 GB/T 32918.2 §7 验签（SM3 与点运算都是纯 Python），
                RSA 按 PKCS#1 v1.5 用 pow() 验签。不链接任何密码库。
  cryptography  pyca/cryptography（OpenSSL）：RSA、ECDSA；不支持 SM2（报 unsupported，不猜）。
  oracle:*      cryptoimpl.oracle 里注册的外部库后端（Tongsuo / GmSSL / openHiTLS），仅用于证书。

裁决：**任一后端 valid 即 valid**（valid 不依赖任何假设，伪造不出来）；
没有 valid 且有 invalid 才 invalid；全部 unsupported 为 undetermined。
这与 G22 / ATC M5 已有的聚合规则一致。后端之间出现 valid 与 invalid 分歧时单独记一条
disagreement——那是某个实现有问题的直接证据，值得报告，不该被裁决吞掉。

SM2 签名者 ID：线上不传，按 GM/T 0009 推荐值 1234567812345678 计算 Z_A（仅作计算参数，
不作为检测点）。ID 不同则 pure 后端给 invalid——所以 invalid 结论总带着这条假设。
"""
from __future__ import annotations

import hashlib

from .. import certder as CD
from . import _sm3

VALID, INVALID, UNSUPPORTED = "valid", "invalid", "unsupported"
SM2_DEFAULT_ID = b"1234567812345678"

OID_SM2_SIG = "1.2.156.10197.1.501"
OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"
OID_SM2_KEY = "1.2.156.10197.1.301"
RSA_PKCS1 = {                                  # 签名算法 OID → (hashlib 名, DigestInfo 前缀)
    "1.2.840.113549.1.1.5": ("sha1", bytes.fromhex("3021300906052b0e03021a05000414")),
    "1.2.840.113549.1.1.11": ("sha256", bytes.fromhex("3031300d060960864801650304020105000420")),
    "1.2.840.113549.1.1.12": ("sha384", bytes.fromhex("3041300d060960864801650304020205000430")),
    "1.2.840.113549.1.1.13": ("sha512", bytes.fromhex("3051300d060960864801650304020305000440")),
}
ECDSA = {"1.2.840.10045.4.1": "sha1", "1.2.840.10045.4.3.2": "sha256",
         "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}
ECDSA_OIDS = set(ECDSA)

# ---------------------------------------------------------------- SM2 曲线（GB/T 32918.5）
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
G = (0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
     0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] + A) * pow(2 * p1[1], -1, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def _mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        k >>= 1
    return acc


def _i2b(x):
    return x.to_bytes(32, "big")


def sm2_verify(pub: tuple, msg: bytes, r: int, s: int, uid: bytes = SM2_DEFAULT_ID) -> bool:
    """GB/T 32918.2—2016 §7.1：B1–B7。"""
    if not (1 <= r < N and 1 <= s < N):
        return False
    x, y = pub
    if (y * y - x * x * x - A * x - B) % P:
        return False                                   # 公钥不在曲线上：签名无从谈起
    za = _sm3.sm3((len(uid) * 8).to_bytes(2, "big") + uid + _i2b(A) + _i2b(B)
                  + _i2b(G[0]) + _i2b(G[1]) + _i2b(x) + _i2b(y))
    e = int.from_bytes(_sm3.sm3(za + msg), "big")
    t = (r + s) % N
    if t == 0:
        return False
    pt = _add(_mul(s, G), _mul(t, pub))
    return pt is not None and (e + pt[0]) % N == r


# ---------------------------------------------------------------- DER 小工具
def _seq_ints(buf: bytes) -> list:
    _t, _h, ln, voff, _n = CD.read_tlv(buf, 0)
    return [int.from_bytes(buf[c["voff"]:c["voff"] + c["len"]], "big")
            for c in CD.children(buf, voff, ln) if c["tag"] == 0x02]


def spki_parts(spki: bytes) -> dict:
    """SubjectPublicKeyInfo → {alg, param, key}，key 为 BIT STRING 去掉 unused 字节后的内容。"""
    _t, _h, ln, voff, _n = CD.read_tlv(spki, 0)
    kids = CD.children(spki, voff, ln)
    alg = CD.children(spki, kids[0]["voff"], kids[0]["len"])
    oid = CD.decode_oid(spki, alg[0]["voff"], alg[0]["len"])
    param = (CD.decode_oid(spki, alg[1]["voff"], alg[1]["len"])
             if len(alg) > 1 and alg[1]["tag"] == 0x06 else None)
    bs = kids[1]
    return {"alg": oid, "param": param, "key": spki[bs["voff"] + 1:bs["voff"] + bs["len"]]}


def cert_parts(der: bytes) -> dict:
    """证书 → (tbs 原始字节, 外层签名算法 OID, 签名值, 本证书 SPKI 原始字节)。"""
    info = CD.parse_cert_der(der)
    _t, _h, ln, voff, _n = CD.read_tlv(der, 0)
    top = CD.children(der, voff, ln)
    tbs = der[top[0]["off"]:top[0]["end"]]
    sv = top[2]
    return {"tbs": tbs, "sig_oid": info["sig_alg_oid"],
            "sig": der[sv["voff"] + 1:sv["voff"] + sv["len"]],
            "spki": der[info["spki_off"]:info["spki_off"] + info["spki_len"]], "info": info}


# ---------------------------------------------------------------- 后端
# SM2 签名者 ID 的候选。先试 GM/T 0009 推荐值；不过再试空 ID——
# 2026-09-29 实测 stock OpenSSL 3.0.2 签发 SM2 证书时用的是**空 ID**：同一签名用推荐值验不过、
# 用空 ID 验得过（gs 系列合成样本全部如此；Tongsuo 签发的证书用推荐值验得过）。
# 两种 ID 都验不过才判 invalid；用空 ID 才验过的，结论为 valid 但带 nonstandard_signer_id 标记。
SM2_ID_CANDIDATES = ((SM2_DEFAULT_ID, "gmt0009_default"), (b"", "empty"))
_last_sm2_id = {"id": None}


def _pure(tbs, sig_oid, sig, issuer_spki) -> str:
    k = spki_parts(issuer_spki)
    if sig_oid == OID_SM2_SIG:
        _last_sm2_id["id"] = None
        if k["key"][:1] != b"\x04" or len(k["key"]) != 65:
            return INVALID
        pub = (int.from_bytes(k["key"][1:33], "big"), int.from_bytes(k["key"][33:], "big"))
        rs = _seq_ints(sig)
        if len(rs) != 2:
            return INVALID
        for uid, label in SM2_ID_CANDIDATES:
            if sm2_verify(pub, tbs, *rs, uid=uid):
                _last_sm2_id["id"] = label
                return VALID
        return INVALID
    if sig_oid in RSA_PKCS1 and k["alg"] == OID_RSA:
        n, e = _seq_ints(k["key"])[:2]
        hname, prefix = RSA_PKCS1[sig_oid]
        klen = (n.bit_length() + 7) // 8
        if len(sig) != klen:
            return INVALID
        em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(klen, "big")
        want = prefix + hashlib.new(hname, tbs).digest()
        expect = b"\x00\x01" + b"\xff" * (klen - 3 - len(want)) + b"\x00" + want
        return VALID if em == expect else INVALID
    return UNSUPPORTED                                  # ECDSA 等：本后端不实现，不猜


def _cryptography(tbs, sig_oid, sig, issuer_spki) -> str:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.exceptions import InvalidSignature
        pk = serialization.load_der_public_key(issuer_spki)
    except Exception:
        return UNSUPPORTED                              # SM2 公钥 cryptography 不认
    try:
        if sig_oid in RSA_PKCS1 and isinstance(pk, rsa.RSAPublicKey):
            pk.verify(sig, tbs, padding.PKCS1v15(), getattr(hashes, RSA_PKCS1[sig_oid][0].upper())())
            return VALID
        if sig_oid in ECDSA and isinstance(pk, ec.EllipticCurvePublicKey):
            pk.verify(sig, tbs, ec.ECDSA(getattr(hashes, ECDSA[sig_oid].upper())()))
            return VALID
    except InvalidSignature:
        return INVALID
    except Exception:
        return UNSUPPORTED
    return UNSUPPORTED


# ---- cryptography 后端的进程隔离 ------------------------------------------------
# 2026-09-29 实测：PKI 路径启用后，verify.py 的 T7（400 次畸形输入）在同一进程里稳定段错误
# （3/3，崩溃点落在纯 Python 的 datalog._match，典型的"C 扩展把堆写坏、稍后才爆"）。
# 关掉 PKI 或只关掉本后端都不崩；而把本后端实际收到的 9 次调用在新进程里原样回放 3 次都不崩——
# 问题不在输入，在 cryptography 的 C 层与本进程其它 C 扩展的交互。
# 判定进程不能被一个验签后端拖垮，故把它放进常驻子进程：崩了记 unsupported 并重启，不影响其它后端。
_WORKER_SRC = r"""
import sys, json, base64
sys.path.insert(0, sys.argv[1])
from cryptoimpl.pki import sigverify as SV
for line in sys.stdin:
    a = json.loads(line)
    r = SV._cryptography(*[base64.b64decode(x) if i != 1 else x for i, x in enumerate(a)])
    sys.stdout.write(r + "\n"); sys.stdout.flush()
"""
_worker = {"p": None}


def _cryptography_isolated(tbs, sig_oid, sig, issuer_spki) -> str:
    import base64
    import json
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for _ in range(2):
        p = _worker["p"]
        if p is None or p.poll() is not None:
            p = _worker["p"] = subprocess.Popen([sys.executable, "-c", _WORKER_SRC, root],
                                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            p.stdin.write(json.dumps([base64.b64encode(tbs).decode(), sig_oid,
                                      base64.b64encode(sig).decode(),
                                      base64.b64encode(issuer_spki).decode()]) + "\n")
            p.stdin.flush()
            out = p.stdout.readline().strip()
            if out in (VALID, INVALID, UNSUPPORTED):
                return out
        except (BrokenPipeError, OSError):
            pass
        _worker["p"] = None                              # 子进程死了：重启一次再试
    return UNSUPPORTED


BACKENDS = {"pure": _pure, "cryptography": _cryptography_isolated}


def verify(tbs: bytes, sig_oid: str, sig: bytes, issuer_spki: bytes,
           cert_pair: tuple | None = None) -> dict:
    """对一个签名对象跑全部后端，返回 {verdict, by_backend, disagreement}。

    cert_pair=(子证书 DER, 签发者证书 DER) 时额外调用已注册的外部库验签后端。"""
    by = {name: fn(tbs, sig_oid, sig, issuer_spki) for name, fn in BACKENDS.items()}
    if cert_pair:
        try:
            from ..oracle import registry
            for oc in registry.available_oracles():
                r = oc.verify_cert_signature(*cert_pair)
                by[f"oracle:{oc.name}"] = {"valid": VALID, "invalid": INVALID}.get(
                    r.verdict.value, UNSUPPORTED)
        except Exception:
            pass
    vals = set(by.values())
    verdict = VALID if VALID in vals else INVALID if INVALID in vals else "undetermined"
    sid = _last_sm2_id["id"] if sig_oid == OID_SM2_SIG else None
    return {"verdict": verdict, "by_backend": by,
            # 外部库后端只用推荐 ID，遇到空 ID 签发的证书会判 invalid——那不是分歧，是 ID 不同。
            # 只有 pure 在两种 ID 下都验不过、而别的后端说 valid，才算真分歧。
            "disagreement": VALID in vals and INVALID in vals and sid != "empty",
            "sm2_signer_id": sid,
            "nonstandard_signer_id": sid == "empty",
            "assumption": ("SM2 签名者 ID 依次尝试 1234567812345678 与空 ID"
                           if sig_oid == OID_SM2_SIG else "")}


_CACHE: dict = {}


def verify_cert(child_der: bytes, issuer_der: bytes) -> dict:
    """带进程内缓存：验签结果只取决于两张证书的字节与已注册的后端，与规则无关。
    纯 Python SM2 一次约 80 ms，变异测试要在同一进程里把基准跑上百遍，不缓存会慢两个数量级。"""
    from ..oracle import registry
    key = (hashlib.sha256(child_der).digest(), hashlib.sha256(issuer_der).digest(),
           tuple(o.name for o in registry.available_oracles()))
    if key not in _CACHE:
        c, i = cert_parts(child_der), cert_parts(issuer_der)
        _CACHE[key] = verify(c["tbs"], c["sig_oid"], c["sig"], i["spki"], cert_pair=(child_der, issuer_der))
    return _CACHE[key]
