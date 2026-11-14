"""hssig —— TLCP 握手签名验签（ServerKeyExchange / CertificateVerify），供 facts.py 调用。

签名原文按 GB/T 38636—2020 拼接（条款与真实样本核对记录见 spec_clauses.yaml）：
  * SKE，ECC：   client_random ‖ server_random ‖ u24(加密证书 DER)          §6.4.5.4
  * SKE，ECDHE： client_random ‖ server_random ‖ ServerECDHEParams（裸字段）  §6.4.5.4
  * CV：         SM3(ClientHello … ClientKeyExchange，不含 CV 本身)           §6.4.5.9
签名者 ID 取 GB/T 35276—2017 第 10 章的默认值（TLCP 线上不传 ID）。

验签代码是 tools/msverify/sm2sig.py——与 GB/T 32918.2 附录 A 示例跑的是同一份
（test_cryptopure.py / 门禁 T24）。与被测 TLCP 实现零共享代码。
结论三值：valid（不依赖 ID 假设，SR-1）/ invalid（依赖 ID 假设，SR-2）/ undecidable。
"""
from __future__ import annotations

import os
import sys

_MSV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "msverify")
if _MSV not in sys.path:
    sys.path.insert(0, _MSV)
import sm2pure as P2   # noqa: E402
import sm2sig as SG    # noqa: E402

HS_CH, HS_SH, HS_CERT, HS_SKE, HS_CREQ, HS_SHD, HS_CV, HS_CKE = 1, 2, 11, 12, 13, 14, 15, 16


def _raw(m) -> bytes:
    return bytes([m.msg_type]) + len(m.body).to_bytes(3, "big") + m.body


def _tlv(b: bytes, i: int):
    """严格读一个 TLV：返回 (tag, value, next, non_minimal)。长度不足、长度编码非法即抛 ValueError。

    non_minimal 只在长度用了**不必要的**长格式时为真（值 < 128 却写 81 xx，或 < 256 却写 82 xx xx）。
    长度 ≥ 128 时长格式是 DER 的**唯一**合法写法，不算非最短——SM2Cipher 外层（约 154 字节）即如此。"""
    if i + 2 > len(b):
        raise ValueError("TLV 头不完整")
    tag, l0 = b[i], b[i + 1]
    j, long_form = i + 2, False
    if l0 & 0x80:
        k = l0 & 0x7F
        if k == 0 or k > 2 or j + k > len(b):
            raise ValueError("长度字段非法（不定长或过长）")
        n = int.from_bytes(b[j:j + k], "big")
        j += k
        long_form = n < 0x80 or (k == 2 and n < 0x100)
    else:
        n = l0
    if j + n > len(b):
        raise ValueError("值长度越界")
    return tag, b[j:j + n], j + n, long_form


def sig_structure(der: bytes) -> tuple:
    """GB/T 35276—2017 §7.3：SM2Signature ::= SEQUENCE{ R INTEGER, S INTEGER }。

    返回 (verdict, detail)，verdict ∈ {der, ber_long_length, bad}：
      * bad：不是恰好两个 INTEGER 的 SEQUENCE（含裸 r‖s 64 字节）、SEQUENCE 后有残余、
        INTEGER 违反 X.690 §8.3.2（空、负数、首 9 比特全 0 的冗余前导字节），或 R/S ∉ [1, n−1]
        （GB/T 32918.2 §7.1 B1/B2 的取值域——与验签是否通过无关，不依赖签名者 ID 假设）；
      * ber_long_length：结构与取值都合法，但用了 DER 不允许、BER 允许的非最短长度编码。
        §7.3 只给 ASN.1 定义、未规定编码规则，故**不判违规**，只记录；
      * der：严格 DER。"""
    try:
        tag, body, end, lf = _tlv(der, 0)
        if tag != 0x30:
            return "bad", f"外层 tag=0x{tag:02X}，应为 SEQUENCE（0x30）" + ("；疑似裸 r‖s" if len(der) == 64 else "")
        if end != len(der):
            return "bad", f"SEQUENCE 之后残余 {len(der) - end} 字节"
        vals, i, longs = [], 0, [lf]
        while i < len(body):
            t, v, i, lf2 = _tlv(body, i)
            longs.append(lf2)
            if t != 0x02:
                return "bad", f"第 {len(vals) + 1} 个元素 tag=0x{t:02X}，应为 INTEGER（0x02）"
            if not v:
                return "bad", "INTEGER 内容为空（X.690 §8.3.1）"
            if v[0] & 0x80:
                return "bad", "INTEGER 为负数（最高位为 1 且无 0x00 前导）"
            if len(v) > 1 and v[0] == 0 and not v[1] & 0x80:
                return "bad", "INTEGER 有冗余前导 0x00（违反 X.690 §8.3.2 最小编码）"
            vals.append(int.from_bytes(v, "big"))
        if len(vals) != 2:
            return "bad", f"SEQUENCE 内有 {len(vals)} 个元素，应为 R、S 两个"
        n = SG.SM2P256V1.n
        for name, x in zip("RS", vals):
            if not 1 <= x <= n - 1:
                return "bad", f"{name} 不在 [1, n−1] 内"
    except ValueError as e:
        return "bad", f"DER 无法解析：{e}"
    if any(longs):
        return "ber_long_length", "结构与取值合法；长度用了非最短编码（BER 允许、DER 不允许）"
    return "der", "SEQUENCE{INTEGER R, INTEGER S}，严格 DER，R、S ∈ [1, n−1]"


def _int_ok(v: bytes):
    if not v:
        return "INTEGER 内容为空"
    if v[0] & 0x80:
        return "INTEGER 为负数"
    if len(v) > 1 and v[0] == 0 and not v[1] & 0x80:
        return "INTEGER 有冗余前导 0x00（X.690 §8.3.2）"
    return None


def sm2cipher_check(der: bytes, pms_len: int = 48) -> tuple:
    """ECC 分支 ClientKeyExchange 中的 SM2 密文，**不需要任何私钥**（袁波 2025 表 1 第 2 行）。

    GB/T 35276—2017 §7.2：SM2Cipher ::= SEQUENCE{ XCoordinate INTEGER, YCoordinate INTEGER,
    HASH OCTET STRING SIZE(32), CipherText OCTET STRING }。返回 (structure, c1, detail)：
      structure ∈ {der, ber_long_length, bad} —— 字段个数/类型/顺序、HASH 32 字节、INTEGER 最小编码，
                  以及 CipherText 长度等于预主密钥长度 48（GB/T 38636 §6.4.5.8：明文就是 PreMasterSecret）；
      c1 ∈ {on_curve, off_curve, unreadable} —— (x, y) 代入 sm2p256v1 曲线方程（GB/T 32918.4 §7.1 B1
                  要求接收方做的那一步，这里由检查方对线上字节先做一遍）。"""
    try:
        tag, body, end, lf = _tlv(der, 0)
        if tag != 0x30 or end != len(der):
            return "bad", "unreadable", "外层不是单个 SEQUENCE（或其后有残余字节）"
        items, i, longs = [], 0, [lf]
        while i < len(body):
            t, v, i, lf2 = _tlv(body, i)
            items.append((t, v)); longs.append(lf2)
    except ValueError as e:
        return "bad", "unreadable", f"DER 无法解析：{e}"
    tags = [t for t, _ in items]
    c1 = "unreadable"
    if len(items) >= 2 and tags[:2] == [0x02, 0x02] and not _int_ok(items[0][1]) and not _int_ok(items[1][1]):
        x, y = (int.from_bytes(v, "big") for _, v in items[:2])
        c1 = "on_curve" if SG.SM2P256V1.on_curve((x, y)) else "off_curve"
    if tags != [0x02, 0x02, 0x04, 0x04]:
        hint = "；疑似 GM/T 0003-2012 旧版 C1‖C2‖C3 顺序" if len(items) == 4 and len(items[3][1]) == 32 else ""
        return "bad", c1, f"字段 tag 序列 {[hex(t) for t in tags]}，应为 INTEGER,INTEGER,OCTET STRING,OCTET STRING{hint}"
    for name, (_, v) in zip(("XCoordinate", "YCoordinate"), items[:2]):
        e = _int_ok(v)
        if e:
            return "bad", c1, f"{name}：{e}"
    if len(items[2][1]) != 32:
        if len(items[3][1]) == 32:
            return "bad", c1, f"HASH 长 {len(items[2][1])} 字节，CipherText 长 32——疑似 C1‖C2‖C3 旧顺序"
        return "bad", c1, f"HASH 长 {len(items[2][1])} 字节，应为 32（SIZE(32)）"
    if len(items[3][1]) != pms_len:
        return "bad", c1, f"CipherText 长 {len(items[3][1])} 字节，应等于预主密钥长度 {pms_len}"
    if any(longs):
        return "ber_long_length", c1, "结构合法；长度用了非最短编码（BER 允许、DER 不允许）"
    return "der", c1, "SM2Cipher 四字段齐备、顺序正确，HASH 32 字节，CipherText 48 字节"


def _sig_rs(der: bytes):
    """SM2Signature ::= SEQUENCE{R INTEGER, S INTEGER}（GB/T 35276 §7.3）。结构判定见缺口 b，此处只取值。"""
    t, body, end = P2.der_read(der, 0)
    it = P2.der_items(body)
    if t != 0x30 or len(it) != 2 or any(x[0] != 0x02 for x in it):
        raise ValueError("签名不是 SEQUENCE{INTEGER, INTEGER}")
    return int.from_bytes(it[0][1], "big"), int.from_bytes(it[1][1], "big")


def _verify(cert_der: bytes, msg: bytes, sig_der: bytes):
    try:
        pub = P2.cert_pubkey(cert_der)
    except Exception as e:                       # noqa: BLE001
        return "undecidable", f"签名证书公钥无法取出：{e}"
    try:
        r, s = _sig_rs(sig_der)
    except Exception as e:                       # noqa: BLE001
        return "undecidable", f"签名值无法解析：{e}"
    ok = SG.verify(SG.SM2P256V1, pub, msg, r, s, P2.DEFAULT_ID)
    return ("valid", "SM2 验签通过") if ok else ("invalid", "SM2 验签未通过（签名者 ID 按 GB/T 35276 第 10 章默认值）")


def check_ske(cr: bytes, sr: bytes, kx: str, ske: dict, ske_body: bytes, certs: list):
    """返回 (verdict, detail)。certs：服务端 Certificate 消息内的证书序列（0 签名、1 加密）。"""
    if not certs:
        return "undecidable", "未观测到服务端签名证书"
    if kx == "ECC":
        if len(certs) < 2:
            return "undecidable", "ECC 签名原文需加密证书，Certificate 消息中只有 1 张"
        body = len(certs[1]).to_bytes(3, "big") + certs[1]
    elif kx == "ECDHE":
        body = ske_body[:4 + ske["point_len"]]
    else:
        return "undecidable", f"密钥交换分支 {kx} 的签名原文本工具未实现"
    return _verify(certs[0], cr + sr + body, ske["sig"])


def check_cv(cmsgs: list, smsgs: list, client_certs: list):
    """cmsgs/smsgs：双方已重组的握手消息（线上顺序）。返回 (verdict, detail) 或 None（无 CV）。"""
    cv = next((m for m in cmsgs if m.msg_type == HS_CV), None)
    if cv is None:
        return None
    if not client_certs:
        return "undecidable", "有 CertificateVerify 但未取得客户端签名证书"
    cm = {m.msg_type: m for m in cmsgs}
    sm = {m.msg_type: m for m in smsgs}
    if HS_CH not in cm or HS_CKE not in cm:
        return "undecidable", "握手消息不全，无法重建 CertificateVerify 签名原文"
    tr = _raw(cm[HS_CH]) + b"".join(_raw(sm[t]) for t in (HS_SH, HS_CERT, HS_SKE, HS_CREQ, HS_SHD) if t in sm)
    tr += _raw(cm[HS_CERT]) + _raw(cm[HS_CKE])
    n = int.from_bytes(cv.body[:2], "big")
    return _verify(client_certs[0], P2.sm3(tr), cv.body[2:2 + n])
