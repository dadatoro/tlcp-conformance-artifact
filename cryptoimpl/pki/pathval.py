"""pathval —— 证书路径构建与校验（RFC 5280 §6.1 的明示子集），到检查方提供的信任锚。

构建：从目标证书出发，逐跳在"握手里发来的证书 ∪ 信任锚"中找签发者
  （名称链 subject == issuer；有 AKI/SKI 时再用它排序），验签通过才算这一跳成立；
  到达信任锚即成功。每一跳可能有多个候选，全部尝试（深度上限 8，防环）。

校验（对路径上每张非锚证书）：
  P1 有效期：以**采集时刻**判（不是分析时刻）——检查结论针对的是抓包那一刻的会话
  P2 签发者必须是 CA：basicConstraints cA=TRUE
  P3 签发者 keyUsage 若存在须含 keyCertSign
  P4 pathLenConstraint：其下的非自签中间证书数不得超过
  P5 未识别的关键扩展：一律判不通过（RFC 5280 §4.2 MUST reject）
  P6 nameConstraints：只做 dNSName 子树（permitted / excluded）对 SAN dNSName 的检查
  P7 签名：每一跳用 sigverify 多后端验签

**明示不做**（写进 U09，不假装做了）：证书策略树（§6.1.3 d–f、policyMappings、
  inhibitAnyPolicy）、nameConstraints 的非 DNS 名称形式、AIA caIssuers 联网补链。

结论（每张目标证书一个）：
  valid         找到一条到信任锚的路径且 P1–P7 全过
  invalid       找到了到信任锚的路径，但有违反项（problems 列出）
  no_path       任何候选路径都到不了信任锚（未配置信任锚时恒为此状态）
  undetermined  签名全部无后端能判（算法不支持）等
"""
from __future__ import annotations

import datetime as dt
import os

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from . import sigverify as SV

MAX_DEPTH = 8
KNOWN_CRITICAL = {
    ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_ALTERNATIVE_NAME, ExtensionOID.NAME_CONSTRAINTS,
    ExtensionOID.CERTIFICATE_POLICIES, ExtensionOID.POLICY_CONSTRAINTS,
    ExtensionOID.INHIBIT_ANY_POLICY, ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
}


class Cert:
    """证书的一次性解析视图。cryptography 能解析 SM2 证书的结构（只是不认 SM2 公钥），够用。"""

    def __init__(self, der: bytes, source: str):
        self.der, self.source = der, source
        self.c = x509.load_der_x509_certificate(der)
        self.subject, self.issuer = self.c.subject, self.c.issuer
        self.fp = __import__("hashlib").sha256(der).hexdigest()[:16]

    def ext(self, oid):
        try:
            return self.c.extensions.get_extension_for_oid(oid)
        except x509.ExtensionNotFound:
            return None

    @property
    def is_ca(self) -> bool:
        e = self.ext(ExtensionOID.BASIC_CONSTRAINTS)
        return bool(e and e.value.ca)

    @property
    def self_issued(self) -> bool:
        return self.subject == self.issuer

    def ski(self):
        e = self.ext(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        return e.value.digest if e else None

    def aki(self):
        e = self.ext(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        return e.value.key_identifier if e else None


def load_anchors(path: str | None) -> list:
    """信任锚目录：*.pem / *.crt / *.cer / *.der，一个文件可含多张。"""
    out = []
    if not path or not os.path.isdir(path):
        return out
    for f in sorted(os.listdir(path)):
        if not f.lower().endswith((".pem", ".crt", ".cer", ".der")):
            continue
        raw = open(os.path.join(path, f), "rb").read()
        from cryptography.hazmat.primitives import serialization
        certs = (x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw
                 else [x509.load_der_x509_certificate(raw)])
        for c in certs:
            out.append(Cert(c.public_bytes(serialization.Encoding.DER), f"anchor:{f}"))
    return out


def _time_ok(c: Cert, t: dt.datetime) -> str | None:
    if t < c.c.not_valid_before_utc:
        return "not_yet_valid"
    if t > c.c.not_valid_after_utc:
        return "expired"
    return None


def _dns_in(name: str, base: str) -> bool:
    name, base = name.lower().rstrip("."), base.lower().rstrip(".").lstrip(".")
    return name == base or name.endswith("." + base)


def _name_constraints(ca: Cert, sub: Cert) -> list:
    e = ca.ext(ExtensionOID.NAME_CONSTRAINTS)
    if not e:
        return []
    san = sub.ext(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    names = san.value.get_values_for_type(x509.DNSName) if san else []
    perm = [g.value for g in (e.value.permitted_subtrees or []) if isinstance(g, x509.DNSName)]
    excl = [g.value for g in (e.value.excluded_subtrees or []) if isinstance(g, x509.DNSName)]
    bad = []
    for n in names:
        if perm and not any(_dns_in(n, b) for b in perm):
            bad.append(f"name_constraints_not_permitted:{n}")
        if any(_dns_in(n, b) for b in excl):
            bad.append(f"name_constraints_excluded:{n}")
    return bad


def _unknown_critical(c: Cert) -> list:
    # 尾部带 "<OID>@<证书指纹>"，让证据能落到涉事证书上（审稿意见 M10，2026-10-17）
    return [f"unknown_critical_extension:{e.oid.dotted_string}@{c.fp}"
            for e in c.c.extensions if e.critical and e.oid not in KNOWN_CRITICAL]


def _candidates(child: Cert, pool: list) -> list:
    """名称链匹配的签发者候选，AKI==SKI 的排前，信任锚排前（先找到锚的路径最短）。"""
    cs = [p for p in pool if p.subject == child.issuer and p.der != child.der]
    aki = child.aki()
    return sorted(cs, key=lambda p: (not p.source.startswith("anchor"),
                                     not (aki and p.ski() == aki)))


def validate(target_der: bytes, presented: list, anchors: list, when: dt.datetime) -> dict:
    """presented：握手里发来的全部证书 DER（含 target 本身也无妨）。"""
    target = Cert(target_der, "presented")
    pool = [Cert(d, "presented") for d in presented if d != target_der] + anchors
    anchor_ders = {a.der for a in anchors}
    hops_checked = {}                                    # (child.fp, issuer.fp) → verify 结果

    def hop(child, issuer):
        k = (child.fp, issuer.fp)
        if k not in hops_checked:
            hops_checked[k] = SV.verify_cert(child.der, issuer.der)
        return hops_checked[k]

    best_invalid = None
    found_undetermined = False

    def walk(path):
        nonlocal best_invalid, found_undetermined
        cur = path[-1]
        if cur.der in anchor_ders:
            return [path]
        if len(path) > MAX_DEPTH:
            return []
        out = []
        for cand in _candidates(cur, pool):
            if any(cand.der == p.der for p in path):
                continue                                  # 防环
            r = hop(cur, cand)
            if r["verdict"] == "valid":
                out += walk(path + [cand])
            elif r["verdict"] == "undetermined":
                found_undetermined = True
        return out

    paths = walk([target])
    if not paths:
        # 没有到锚的路径：区分"根本没配锚"、"有候选签发者但签名不对"、"签名无后端能判"
        sig_bad = [f"signature_invalid:{c}->{i}" for (c, i), r in hops_checked.items()
                   if r["verdict"] == "invalid"]
        status = "undetermined" if found_undetermined and not sig_bad else "no_path"
        return {"status": status, "anchors_configured": bool(anchors), "path": [target.fp],
                "problems": sig_bad, "hops": _hops(hops_checked)}

    results = []
    for p in paths:
        probs = []
        non_self_intermediates = 0
        for i, c in enumerate(p[:-1]):                   # 锚本身不检（它是被信任的输入）
            issuer = p[i + 1]
            # pathLenConstraint 数的是"签发者之下的非自签中间证书"，c 本身若是中间证书就要算进去——
            # 首版在循环末尾才计数，于是 [叶, I1, I0(pathLen=0)] 里 I1 没被计入，越界漏判
            if i > 0 and not c.self_issued:
                non_self_intermediates += 1
            t = _time_ok(c, when)
            if t:
                probs.append(f"{t}:{c.fp}")
            probs += _unknown_critical(c)
            if not issuer.is_ca:
                probs.append(f"issuer_not_ca:{issuer.fp}")
            ku = issuer.ext(ExtensionOID.KEY_USAGE)
            if ku and not ku.value.key_cert_sign:
                probs.append(f"issuer_no_keycertsign:{issuer.fp}")
            bc = issuer.ext(ExtensionOID.BASIC_CONSTRAINTS)
            if bc and bc.value.path_length is not None and non_self_intermediates > bc.value.path_length:
                probs.append(f"pathlen_exceeded:{issuer.fp}")
            probs += _name_constraints(issuer, p[0])     # 只对终端实体证书的 SAN dNSName 检查
        results.append((probs, p))
    results.sort(key=lambda x: len(x[0]))                # 取违反项最少的一条
    probs, p = results[0]
    sm2_ns = [f"{c}->{i}" for (c, i), r in hops_checked.items() if r.get("nonstandard_signer_id")]
    return {"status": "valid" if not probs else "invalid", "anchors_configured": True,
            "path": [c.fp for c in p], "anchor": p[-1].source, "problems": sorted(set(probs)),
            "hops": _hops(hops_checked), "sm2_nonstandard_signer_id": sm2_ns,
            "path_certs": [c.der for c in p]}


def _hops(h: dict) -> list:
    return [{"child": c, "issuer": i, "verdict": r["verdict"], "by_backend": r["by_backend"],
             "disagreement": r["disagreement"], "sm2_signer_id": r.get("sm2_signer_id")}
            for (c, i), r in h.items()]
