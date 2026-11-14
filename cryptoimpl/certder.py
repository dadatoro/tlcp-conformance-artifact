"""certder — SM2/国密证书的 DER 回退解析（纯标准库）。

存在理由
--------
`cryptography` 50.x 能加载 SM2 证书，并正确给出名称、有效期、SAN、
BasicConstraints、KeyUsage 与 `tbs_certificate_bytes`，但在两个调用上抛
`UnsupportedAlgorithm`：

    * `signature_hash_algorithm`  —— OID 1.2.156.10197.1.501 不识别；
    * `public_key()`              —— 曲线 1.2.156.10197.1.301 不支持。

两种 SPKI 编码的报错文本还不一样（algorithm 位是 SM2 OID 时为
``Unknown key type: ...``，是 id-ecPublicKey 时为 ``Curve ... is not supported``），
**不能靠捕获文本区分**，必须自己读 DER。

同时本模块顺便拿到现有代码拿不到的四项：tbsCertificate.signature 的 OID
（RFC 5280 §4.1.1.2 要求它与外层一致）、SPKI 的编码形式、SPKI 的字节范围、
以及每个扩展值的字节范围。每一项都带 **相对证书 DER 起点的绝对偏移**，
使 G04–G10 的结论能像其它规则一样一路展开到 pcap 里的具体字节，
而不是止步于"证书整体"。

实现纪律
--------
* 只支持定长编码。X.509 用 DER，DER 禁止不定长（0x80）编码，
  遇到就报错而不是猜测——解析器对畸形输入的容忍度就是误判的来源。
* 不做任何密码学运算，不验签。签名验算属 T2，由规则 U15 显式声明为不可判定。
* 不依赖 `cryptography`，保持"分析侧零外部依赖"的纪律（本模块只用标准库）。
"""

from __future__ import annotations

import hashlib

from . import eccurve

# ---- OID 常量 -------------------------------------------------------
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"        # id-ecPublicKey（RFC 5480）
OID_SM2_CURVE = "1.2.156.10197.1.301"          # sm2p256v1 / curveSM2
OID_SM2_WITH_SM3 = "1.2.156.10197.1.501"       # SM2-with-SM3
OID_SM3 = "1.2.156.10197.1.401"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"

# KeyUsage 的比特位序（RFC 5280 §4.2.1.3），bit 0 为 BIT STRING 的最高位
KU_BITS = ["digitalSignature", "nonRepudiation", "keyEncipherment",
           "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign",
           "encipherOnly", "decipherOnly"]

# ExtendedKeyUsage 常用 OID → 名称（RFC 5280 §4.2.1.12）
EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}


class DerError(ValueError):
    """DER 结构不合法。刻意不继承 Exception 之外的东西，便于在调用侧精确捕获。"""


# ---- 基础读取 -------------------------------------------------------
def read_tlv(buf: bytes, p: int) -> tuple:
    """读一个 TLV，返回 ``(tag, hdr_len, length, value_off, next_p)``。

    只支持定长编码：长度首字节为 0x80（不定长）时直接报错。BER 允许不定长，
    但 X.509 规定用 DER，DER 不允许——遇到它说明输入本身有问题，
    此时"尽量解析"比"明确报错"危险得多。
    """
    if p + 2 > len(buf):
        raise DerError(f"偏移 {p} 处不足以容纳 TLV 头")
    tag = buf[p]
    b = buf[p + 1]
    if b == 0x80:
        raise DerError(f"偏移 {p} 处为不定长编码，DER 不允许")
    if b < 0x80:
        length, hdr = b, 2
    else:
        n = b & 0x7F
        if n == 0 or n > 4 or p + 2 + n > len(buf):
            raise DerError(f"偏移 {p} 处长度字段非法（{n} 字节）")
        length = int.from_bytes(buf[p + 2:p + 2 + n], "big")
        hdr = 2 + n
    voff = p + hdr
    if voff + length > len(buf):
        raise DerError(f"偏移 {p} 处 TLV 越界：声明 {length} 字节，剩余 {len(buf) - voff}")
    return tag, hdr, length, voff, voff + length


def children(buf: bytes, voff: int, vlen: int) -> list:
    """把一个构造型 TLV 的内容切成子 TLV 列表。"""
    out, p, end = [], voff, voff + vlen
    while p < end:
        tag, hdr, ln, vo, nxt = read_tlv(buf, p)
        if nxt > end:
            raise DerError(f"子元素在 {p} 处越出父元素边界")
        out.append({"tag": tag, "off": p, "hdr": hdr, "len": ln,
                    "voff": vo, "end": nxt})
        p = nxt
    return out


def decode_oid(buf: bytes, off: int, length: int) -> str:
    """把 OBJECT IDENTIFIER 的内容字节解成点分十进制。"""
    if length == 0:
        raise DerError("空 OID")
    data = buf[off:off + length]
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    val, started = 0, False
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        started = True
        if not b & 0x80:
            parts.append(str(val))
            val, started = 0, False
    if started:
        raise DerError("OID 末尾的可变长整数未终止")
    return ".".join(parts)


def _expect(node: dict, tag: int, what: str) -> dict:
    if node["tag"] != tag:
        raise DerError(f"{what} 期望 tag 0x{tag:02X}，实得 0x{node['tag']:02X}")
    return node


def _alg_id(buf: bytes, node: dict) -> dict:
    """解 ``AlgorithmIdentifier ::= SEQUENCE {algorithm OID, parameters ANY OPTIONAL}``。

    parameters 是 ANY：SM2 证书里它是曲线 OID，RSA 证书里是 NULL，
    ECDSA 证书里也可能是 OID。只有它确实是 OID 时才给出 param_oid，
    否则留空而不是硬猜——"猜出来的字段"会让证明树的叶子说谎。
    """
    _expect(node, 0x30, "AlgorithmIdentifier")
    kids = children(buf, node["voff"], node["len"])
    if not kids:
        raise DerError("AlgorithmIdentifier 为空")
    alg = _expect(kids[0], 0x06, "algorithm")
    out = {"oid": decode_oid(buf, alg["voff"], alg["len"]),
           "oid_off": alg["off"], "oid_len": alg["end"] - alg["off"],
           "param_oid": "", "param_off": 0, "param_len": 0}
    if len(kids) > 1 and kids[1]["tag"] == 0x06:
        p = kids[1]
        out["param_oid"] = decode_oid(buf, p["voff"], p["len"])
        out["param_off"], out["param_len"] = p["off"], p["end"] - p["off"]
    return out


# ---- 证书 -----------------------------------------------------------
def parse_cert_der(der: bytes) -> dict:
    """按 RFC 5280 §4.1 的字段序解析证书，全部偏移相对 ``der`` 起点。

    Certificate ::= SEQUENCE {
        tbsCertificate       TBSCertificate,
        signatureAlgorithm   AlgorithmIdentifier,
        signatureValue       BIT STRING }

    TBSCertificate ::= SEQUENCE {
        [0] version OPTIONAL, serialNumber, signature, issuer,
        validity, subject, subjectPublicKeyInfo, ... }
    """
    tag, _hdr, ln, voff, _nxt = read_tlv(der, 0)
    if tag != 0x30:
        raise DerError(f"证书最外层不是 SEQUENCE（tag=0x{tag:02X}）")
    top = children(der, voff, ln)
    if len(top) < 3:
        raise DerError(f"Certificate 应有 3 个元素，实得 {len(top)}")
    tbs, sigalg_node, sigval = top[0], top[1], top[2]
    _expect(tbs, 0x30, "tbsCertificate")

    outer = _alg_id(der, sigalg_node)

    t = children(der, tbs["voff"], tbs["len"])
    i = 0
    version = 1
    if t and t[0]["tag"] == 0xA0:                    # [0] EXPLICIT version
        vk = children(der, t[0]["voff"], t[0]["len"])
        if vk and vk[0]["tag"] == 0x02:
            version = int.from_bytes(
                der[vk[0]["voff"]:vk[0]["voff"] + vk[0]["len"]], "big") + 1
        i = 1
    # serialNumber, signature, issuer, validity, subject, spki
    if len(t) < i + 6:
        raise DerError(f"tbsCertificate 字段不足（剩 {len(t) - i} 个）")
    tbs_alg = _alg_id(der, t[i + 1])
    spki = _expect(t[i + 5], 0x30, "subjectPublicKeyInfo")

    sk = children(der, spki["voff"], spki["len"])
    if len(sk) < 2:
        raise DerError("SubjectPublicKeyInfo 应有 algorithm 与 subjectPublicKey")
    spki_alg = _alg_id(der, sk[0])
    bs = _expect(sk[1], 0x03, "subjectPublicKey")
    if bs["len"] < 1:
        raise DerError("subjectPublicKey BIT STRING 为空")
    unused = der[bs["voff"]]
    if unused != 0:
        raise DerError(f"subjectPublicKey 声明 {unused} 个未用比特，公钥点不应有")
    point_off, point_len = bs["voff"] + 1, bs["len"] - 1

    spki_bytes = der[spki["off"]:spki["end"]]

    # 扩展：只定位，不解释。解释留给 classify_* 与调用方。
    exts: dict = {}
    for node in t[i + 6:]:
        if node["tag"] != 0xA3:                      # [3] EXPLICIT extensions
            continue
        inner = children(der, node["voff"], node["len"])
        if not inner or inner[0]["tag"] != 0x30:
            continue
        for e in children(der, inner[0]["voff"], inner[0]["len"]):
            ek = children(der, e["voff"], e["len"])
            if not ek or ek[0]["tag"] != 0x06:
                continue
            oid = decode_oid(der, ek[0]["voff"], ek[0]["len"])
            crit = False
            j = 1
            if j < len(ek) and ek[j]["tag"] == 0x01:
                crit = der[ek[j]["voff"]] != 0x00
                j += 1
            if j >= len(ek) or ek[j]["tag"] != 0x04:
                continue
            exts[oid] = {"critical": crit, "off": ek[j]["voff"],
                         "len": ek[j]["len"], "ext_off": e["off"],
                         "ext_len": e["end"] - e["off"]}
    return {
        "version": version,
        "sig_alg_oid": outer["oid"],
        "sig_alg_off": outer["oid_off"], "sig_alg_len": outer["oid_len"],
        "tbs_sig_alg_oid": tbs_alg["oid"],
        "tbs_sig_alg_off": tbs_alg["oid_off"], "tbs_sig_alg_len": tbs_alg["oid_len"],
        "spki_alg_oid": spki_alg["oid"],
        "spki_alg_off": spki_alg["oid_off"], "spki_alg_len": spki_alg["oid_len"],
        "spki_param_oid": spki_alg["param_oid"],
        "spki_param_off": spki_alg["param_off"],
        "spki_param_len": spki_alg["param_len"],
        "spki_off": spki["off"], "spki_len": spki["end"] - spki["off"],
        "spki_hash": hashlib.sha256(spki_bytes).hexdigest()[:16],
        "pubkey_point": der[point_off:point_off + point_len],
        "pubkey_point_off": point_off, "pubkey_point_len": point_len,
        "sigval_off": sigval["off"], "sigval_len": sigval["end"] - sigval["off"],
        "extensions": exts,
    }


def classify_key(info: dict) -> dict:
    """把原始 OID 映射为本体事实需要的 ``key_type`` / ``bits`` / ``form``。

    三种 SPKI 编码形式（实测自 OpenSSL 3.0.2，见 T14 的交叉验证）：

      ``{id-ecPublicKey, sm2p256v1}``  → ``ec_named_curve``，GM/T 0015-2012 要求的形式。
          由 ``genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2`` 生成的密钥签出。
      ``{sm2p256v1, sm2p256v1}``       → ``algorithm_oid``，algorithm 位被写成曲线 OID。
          由 ``genpkey -algorithm SM2`` 生成的密钥签出。
      其它                             → ``other``，交回调用方按 `cryptography` 的结果处理。

    ⚠ 这一点与早期判断不同：并非"stock OpenSSL 签发的 SM2 证书必为
    algorithm_oid 形式"，而是**取决于密钥的生成方式**。`x509 -text` 打印的
    "Public Key Algorithm" 也不可作为判据——它经 EVP 重新编码后显示，
    与证书内的真实字节可能不一致。必须直接读 DER。

    ``bits`` 不是"猜 256"：curveSM2 是 GB/T 32918.5-2017 定义的固定 256 位
    素域曲线，未压缩公钥点必为 65 字节 ``04||X||Y``。点长不符时按实际推算
    并置 ``point_anomaly``，由规则 G17 报告，而不是在这里悄悄修正。
    """
    alg, prm = info["spki_alg_oid"], info["spki_param_oid"]
    pt = info["pubkey_point"]
    if alg == OID_EC_PUBLIC_KEY and prm == OID_SM2_CURVE:
        form, ktype = "ec_named_curve", "SM2"
    elif alg == OID_SM2_CURVE:
        form, ktype = "algorithm_oid", "SM2"
    else:
        # 早返回分支同样要带齐新键：调用方按固定形状取值，
        # 少一个键就是 KeyError，而这条分支恰恰是最少被样本覆盖的那条。
        return {"key_type": "", "bits": 0, "form": "other",
                "point_anomaly": "", "curve_oid": prm or alg,
                "point_validity": eccurve.UNDECIDABLE,
                "point_validity_detail": "公钥算法不在已知国密集合内，不做曲线方程判定"}

    anomaly = ""
    if len(pt) == 65 and pt[0] == 0x04:
        bits = 256
    elif len(pt) == 33 and pt[0] in (0x02, 0x03):
        bits, anomaly = 256, "压缩点格式（GM/T 0015 要求未压缩 04||X||Y）"
    elif len(pt) == 65 and pt[0] in (0x06, 0x07):
        # X9.62 的**混合点**编码：04 之外还允许 06/07（同时携带 Y 与 Y 的奇偶）。
        # 它在 X9.62 里合法，OpenSSL 也照收不误——所以不能指望第三方工具
        # 替我们把它判成错误。但 GM/T 0015-2012 要求的是未压缩形式 04||X||Y，
        # 这正是"通用 PKI 合法、国密剖面不合规"的一类分歧，值得单独说出来。
        bits, anomaly = 256, (f"X9.62 混合点编码（首字节 0x{pt[0]:02X}）；"
                              f"该编码在 X9.62 下合法，但 GM/T 0015 要求"
                              f"未压缩形式 04||X||Y")
    else:
        bits = max(0, (len(pt) - 1) // 2 * 8)
        anomaly = (f"公钥点为 {len(pt)} 字节、首字节 0x{pt[0]:02X} "
                   f"（curveSM2 未压缩点应为 65 字节且首字节 0x04）"
                   if pt else "公钥点为空")
    # 点的**数学**有效性。与上面的 `anomaly`（编码形式）严格分开：
    # anomaly 说的是"这个点没按 GM/T 0015 要求的形式编码"，
    # 这里说的是"这串字节根本不是那条曲线上的点"。
    # 一个改掉 X 一个比特的公钥，anomaly 为空（编码分毫不差），
    # 却已经不是 SM2 公钥了 —— 不单独判，G17 就会给它绿灯。
    #
    # 曲线来源刻意用 SPKI 里**实际写着的** OID，而不是因为
    # `form` 已经判成 SM2 就套 sm2p256v1：判据必须跟着字节走。
    pv = eccurve.validate_point(prm if prm else alg, pt)
    return {"key_type": ktype, "bits": bits, "form": form,
            "point_anomaly": anomaly, "curve_oid": prm or alg,
            "point_validity": pv["status"], "point_validity_detail": pv["detail"]}


def key_usage_bits(der: bytes, ext: dict) -> list:
    """解 KeyUsage 扩展值（``BIT STRING``），返回已置位的用途名列表。"""
    tag, _h, ln, voff, _n = read_tlv(der, ext["off"])
    if tag != 0x03 or ln < 1:
        raise DerError("KeyUsage 扩展值不是 BIT STRING")
    unused = der[voff]
    body = der[voff + 1:voff + ln]
    out = []
    for i, name in enumerate(KU_BITS):
        byte, bit = divmod(i, 8)
        if byte >= len(body):
            break
        if byte == len(body) - 1 and bit >= 8 - unused:
            break
        if body[byte] & (0x80 >> bit):
            out.append(name)
    return out


def ext_key_usage_oids(der: bytes, ext: dict) -> list:
    """解 ExtendedKeyUsage 扩展值（``SEQUENCE OF OID``），返回 OID 列表。"""
    tag, _h, ln, voff, _n = read_tlv(der, ext["off"])
    if tag != 0x30:
        raise DerError("ExtendedKeyUsage 扩展值不是 SEQUENCE")
    out = []
    for k in children(der, voff, ln):
        if k["tag"] == 0x06:
            out.append(decode_oid(der, k["voff"], k["len"]))
    return out
