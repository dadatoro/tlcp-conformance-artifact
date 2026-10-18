"""tlsticket.py —— TLS 1.2 会话票据的保护密钥核验（计划 A：CVE-2020-13777 对照，2026-10-02）。

判据：票据是否可被**全零密钥**通过完整性校验。依据 RFC 5077 §5.2（票据 MUST 有强加密与完整性保护）。

只用已观测字节做确定性计算（computed tier）：TLS 1.2 的 NewSessionTicket 在服务端 CCS 之前，明文可见。
支持的票据格式（均为 RFC 5077 §4 推荐结构 key_name(16)‖IV(16)‖len(2)‖encrypted_state‖mac）：
  * GnuTLS 3.6：HMAC-SHA1，MAC 20 字节，MAC 覆盖 key_name‖IV‖len‖encrypted_state
                 （lib/ext/session_ticket.c digest_ticket()；lib/gnutls_int.h TICKET_MAC_ALGO）
  * 通用 RFC 5077 推荐：HMAC-SHA256，MAC 32 字节，同样覆盖范围
结论三值：
  zero_key_confirmed      零密钥 MAC 校验通过（偶然通过概率 ≤ 2^-160）——确定为全零密钥保护
  not_zero_key            结构符合上述某格式，但零密钥校验不通过
  unknown_format          结构不符合任何已知格式——不可判定（不能说"不是零密钥"）
"""
import hashlib
import hmac

_FORMATS = (("hmac_sha1", hashlib.sha1, 20), ("hmac_sha256", hashlib.sha256, 32))

# OpenSSL 票据格式（ssl/t1_lib.c tls_decrypt_ticket，3.0.2 已核对）：key_name(16)‖IV(16)‖密文‖HMAC，
# **没有**内部长度字段，HMAC 覆盖其前全部字节；1.1+/3.x 默认 HMAC-SHA256。
# 结构校验比 RFC 5077 推荐格式弱：只能核对"密文长度是 AES 分组的整数倍"。
_OPENSSL = ("openssl_hmac_sha256", hashlib.sha256, 32)


def parse_new_session_ticket(body: bytes):
    """NewSessionTicket 体：lifetime_hint(4) + ticket<0..2^16-1>（RFC 5077 §3.3）。返回 (ticket, 在 body 内偏移)。"""
    if len(body) < 6:
        return None, None
    n = int.from_bytes(body[4:6], "big")
    if len(body) < 6 + n:
        return None, None
    return bytes(body[6:6 + n]), 6


def zero_key_verdict(ticket: bytes):
    """返回 (verdict, fmt, detail)。"""
    if len(ticket) < 34:
        return "unknown_format", None, f"票据仅 {len(ticket)} 字节，短于 key_name+IV+len"
    L = int.from_bytes(ticket[32:34], "big")
    for fmt, h, mlen in _FORMATS:
        if 34 + L + mlen != len(ticket):
            continue
        body, mac = ticket[:34 + L], ticket[34 + L:]
        # 零密钥：HMAC 的密钥长度不影响全零结果（HMAC 会把短密钥补零到分组长度），故任意长度的全零密钥等价
        if hmac.compare_digest(hmac.new(b"", body, h).digest(), mac):
            kn_zero = ticket[:16] == bytes(16)
            return "zero_key_confirmed", fmt, f"{fmt} 零密钥校验通过；key_name 全零={kn_zero}"
        return "not_zero_key", fmt, f"结构符合 {fmt}，零密钥校验不通过"
    fmt, h, mlen = _OPENSSL
    ct = len(ticket) - 32 - mlen
    if ct > 0 and ct % 16 == 0:
        body, mac = ticket[:-mlen], ticket[-mlen:]
        if hmac.compare_digest(hmac.new(b"", body, h).digest(), mac):
            return "zero_key_confirmed", fmt, f"{fmt} 零密钥校验通过；key_name 全零={ticket[:16] == bytes(16)}"
        return "not_zero_key", fmt, f"结构符合 {fmt}（仅分组对齐可核），零密钥校验不通过"
    return "unknown_format", None, f"总长 {len(ticket)} 不符合已知格式"
