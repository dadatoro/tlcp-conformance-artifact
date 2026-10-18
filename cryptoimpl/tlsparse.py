"""tlsparse — TLS 记录层 / 握手层解析（纯标准库）。

解析范围与 **可观测性边界** 是本模块的核心设计约束：

  * TLS 1.2 及以下：ClientHello / ServerHello / Certificate / ServerKeyExchange
    都在 ChangeCipherSpec 之前明文传输，T0（仅 pcap、无任何密钥）即可解析。
  * TLS 1.3：ServerHello 之后全部加密，**证书不可见**。因此证书类规则在
    TLS 1.3 会话上不是"未命中"，而是"不可判定"（undetermined）。

这一区分必须显式建模。把"看不见"当成"没问题"是实现类检测最常见的错误，
也是三值判定（match / mismatch / undetermined）纪律的由来。

两条工程要点
------------
1. **偏移必须跨记录边界正确映射。** 一条握手消息可能被切进多条 TLS 记录，
   每跨一次边界就多 5 字节记录头。若用 `消息起点 + 字段内偏移` 线性推算，
   证据指向的字节就会错位——而"能回溯到原始字节"是本系统的立身之本。
   因此偏移一律经 `ParsedSide.to_stream()` 换算。
2. **长度字段不可信。** 所有取值经边界检查，越界即抛 `Malformed`，
   由上层转成"解析不完整"事实。畸形流量不能让整个分析进程崩掉。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_CERTIFICATE = 1, 2, 11
HS_SERVER_KEY_EXCHANGE, HS_SERVER_HELLO_DONE = 12, 14
HS_CLIENT_KEY_EXCHANGE = 16

# TLCP / SM2 相关常量（GB/T 38636-2020 + RFC 4492）
NAMED_CURVE_TYPE = 3
CURVE_SM2 = 0x0029

VERSION_NAME = {
    0x0002: "SSL2.0", 0x0300: "SSL3.0", 0x0301: "TLS1.0",
    0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3",
    # GB/T 38636-2020（TLCP）与 GM/T 0024 选用 0x0101 以避开 TLS 的版本空间。
    # ⚠ 只加到名字表，**绝不要加进 facts.VERSION_RANK** —— 详见那里的注释。
    0x0101: "TLCP1.1",
}
# RFC 8446 §4.1.3 规定的降级保护哨兵
DOWNGRADE_SENTINEL_12 = bytes.fromhex("444F574E47524401")
DOWNGRADE_SENTINEL_11 = bytes.fromhex("444F574E47524400")
# RFC 8446 §4.1.3：HelloRetryRequest 的特殊 random 值
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

MAX_RECORD_PLAINTEXT = 2 ** 14
MAX_RECORD_CIPHERTEXT = 2 ** 14 + 2048      # TLS1.2 上限，1.3 为 2^14+256


class Malformed(Exception):
    """流量不符合 TLS 语法（长度字段越界、结构不自洽等）。"""


class R:
    """带边界检查的字节读取器。所有解析都经过它，杜绝越界异常逃逸。"""

    def __init__(self, b: bytes, name: str = ""):
        self.b, self.p, self.name = b, 0, name

    def need(self, n: int) -> None:
        if self.p + n > len(self.b):
            raise Malformed(f"{self.name}: 需要 {n} 字节，仅剩 "
                            f"{len(self.b) - self.p}（偏移 {self.p}）")

    def u8(self) -> int:
        self.need(1); v = self.b[self.p]; self.p += 1; return v

    def u16(self) -> int:
        self.need(2); v = struct.unpack("!H", self.b[self.p:self.p + 2])[0]
        self.p += 2; return v

    def u24(self) -> int:
        self.need(3); v = int.from_bytes(self.b[self.p:self.p + 3], "big")
        self.p += 3; return v

    def take(self, n: int) -> bytes:
        self.need(n); v = self.b[self.p:self.p + n]; self.p += n; return v

    @property
    def left(self) -> int:
        return len(self.b) - self.p


@dataclass
class Record:
    ctype: int
    version: int
    length: int
    stream_off: int          # 记录头在该方向流中的偏移
    payload: bytes


@dataclass
class HandshakeMsg:
    msg_type: int
    buf_off: int             # 消息头在"拼接后的握手缓冲"中的偏移
    body: bytes


@dataclass
class ParsedSide:
    records: list = field(default_factory=list)
    messages: list = field(default_factory=list)
    saw_ccs: bool = False
    alerts: list = field(default_factory=list)      # (level, desc, stream_off)
    truncated: bool = False
    problems: list = field(default_factory=list)
    offmap: list = field(default_factory=list)      # (buf_off, stream_off)
    oversize_records: int = 0

    def to_stream(self, buf_off: int) -> int:
        """把"握手缓冲偏移"换算为"流内偏移"，正确跨越 TLS 记录头。"""
        best = 0
        for bo, so in self.offmap:
            if bo <= buf_off:
                best = so + (buf_off - bo)
            else:
                break
        return best


def parse_records(data: bytes) -> ParsedSide:
    """切分记录层；遇到 ChangeCipherSpec 后不再尝试解析握手（已加密）。"""
    out = ParsedSide()
    off = 0
    while off + 5 <= len(data):
        ctype, ver, ln = struct.unpack("!BHH", data[off:off + 5])
        if ctype not in (CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA):
            out.problems.append(f"偏移 {off} 处记录类型 {ctype} 非法，停止解析")
            break
        if ln > MAX_RECORD_CIPHERTEXT:
            out.oversize_records += 1
            out.problems.append(f"偏移 {off} 处记录长度 {ln} 超出上限")
            break
        if off + 5 + ln > len(data):
            out.truncated = True
            out.problems.append(f"偏移 {off} 处记录声明 {ln} 字节，流中不足")
            break
        rec = Record(ctype, ver, ln, off, data[off + 5:off + 5 + ln])
        out.records.append(rec)
        if ctype == CT_CCS:
            out.saw_ccs = True
        if ctype == CT_ALERT and ln >= 2 and not out.saw_ccs:
            out.alerts.append((rec.payload[0], rec.payload[1], off))
        off += 5 + ln
    if off < len(data) and not out.truncated and not out.problems:
        out.problems.append(f"流尾部有 {len(data) - off} 字节无法解析为记录")
    return out


def reassemble_handshake(side: ParsedSide) -> None:
    """把 CCS 之前的握手记录拼接后再切分为握手消息。

    必须跨记录重组：一条握手消息可能被拆进多条记录（大证书链很常见），
    反之一条记录也可能含多条消息。`offmap` 保存两套坐标的对应关系，
    供后续所有字段偏移换算使用。
    """
    buf = b""
    for rec in side.records:
        if rec.ctype == CT_CCS:
            break
        if rec.ctype != CT_HANDSHAKE:
            continue
        side.offmap.append((len(buf), rec.stream_off + 5))
        buf += rec.payload

    p = 0
    while p + 4 <= len(buf):
        mtype = buf[p]
        mlen = int.from_bytes(buf[p + 1:p + 4], "big")
        if p + 4 + mlen > len(buf):
            side.truncated = True
            side.problems.append(f"握手消息类型 {mtype} 声明 {mlen} 字节，缓冲不足")
            break
        side.messages.append(HandshakeMsg(mtype, p, buf[p + 4:p + 4 + mlen]))
        p += 4 + mlen
    if p < len(buf) and not side.truncated:
        side.problems.append(f"握手缓冲尾部有 {len(buf) - p} 字节残余")


# ----------------------------------------------------------------- 扩展解析
def parse_extensions(blob: bytes, name: str) -> tuple:
    """返回 ([(ext_type, body, rel_off)], complete)。

    `complete=False` 表示扩展块长度不自洽——此时不能对"某扩展缺失"下闭世界
    结论，否则会凭空产生假阳性（例如误报未启用 EMS）。
    """
    out, p = [], 0
    while p + 4 <= len(blob):
        et, el = struct.unpack("!HH", blob[p:p + 4])
        if p + 4 + el > len(blob):
            return out, False
        out.append((et, blob[p + 4:p + 4 + el], p + 4))
        p += 4 + el
    return out, p == len(blob)


def _u16_list(blob: bytes) -> tuple:
    """返回 (值列表, 长度是否为偶数)。奇数长度是协议违规，需上报。"""
    return ([struct.unpack("!H", blob[i:i + 2])[0]
             for i in range(0, len(blob) - 1, 2)], len(blob) % 2 == 0)


def parse_client_hello(msg: HandshakeMsg, side: ParsedSide) -> dict:
    r = R(msg.body, "ClientHello")
    base = msg.buf_off + 4                       # body 在握手缓冲中的起点
    d: dict = {"problems": []}
    d["legacy_version"] = r.u16()
    d["legacy_version_off"] = side.to_stream(base + 0)
    d["random_off"] = side.to_stream(base + r.p)
    d["random"] = r.take(32)
    d["session_id"] = r.take(r.u8())
    cs_off = r.p + 2
    cs_len = r.u16()
    suites, even = _u16_list(r.take(cs_len))
    if not even:
        d["problems"].append("cipher_suites 长度非偶数（协议违规）")
    d["cipher_suites"] = suites
    d["cipher_suites_off"] = side.to_stream(base + cs_off)
    d["compression_methods"] = list(r.take(r.u8()))
    d["extensions"], d["ext_complete"] = [], True
    if r.left >= 2:
        ext_len = r.u16()
        ebase = r.p
        if ext_len > r.left:
            d["ext_complete"] = False
            ext_len = r.left
        exts, complete = parse_extensions(r.take(ext_len), "ClientHello")
        d["ext_complete"] = d["ext_complete"] and complete
        for et, body, rel in exts:
            d["extensions"].append((et, body, side.to_stream(base + ebase + rel)))
    elif r.left:
        d["ext_complete"] = False
    return d


def parse_server_hello(msg: HandshakeMsg, side: ParsedSide) -> dict:
    r = R(msg.body, "ServerHello")
    base = msg.buf_off + 4
    d: dict = {"problems": []}
    d["legacy_version"] = r.u16()
    d["legacy_version_off"] = side.to_stream(base + 0)
    d["random_off"] = side.to_stream(base + r.p)
    d["random"] = r.take(32)
    d["is_hrr"] = d["random"] == HRR_RANDOM
    d["session_id"] = r.take(r.u8())
    cs_off = r.p
    d["cipher_suite"] = r.u16()
    d["cipher_suite_off"] = side.to_stream(base + cs_off)
    d["compression_off"] = side.to_stream(base + r.p)
    d["compression_method"] = r.u8()
    d["extensions"], d["ext_complete"] = [], True
    if r.left >= 2:
        ext_len = r.u16()
        ebase = r.p
        if ext_len > r.left:
            d["ext_complete"] = False
            ext_len = r.left
        exts, complete = parse_extensions(r.take(ext_len), "ServerHello")
        d["ext_complete"] = d["ext_complete"] and complete
        for et, body, rel in exts:
            d["extensions"].append((et, body, side.to_stream(base + ebase + rel)))
    return d


def parse_certificate(msg: HandshakeMsg, side: ParsedSide, tls13: bool) -> list:
    """返回 [(der_bytes, stream_off)]，顺序即链序（0 = 终端实体证书）。"""
    r = R(msg.body, "Certificate")
    base = msg.buf_off + 4
    if tls13:                      # certificate_request_context
        r.take(r.u8())
    total = r.u24()
    if total > r.left:
        raise Malformed(f"证书链声明 {total} 字节，消息体仅剩 {r.left}")
    end = r.p + total
    out = []
    while r.p + 3 <= end:
        clen = r.u24()
        if r.p + clen > end:
            raise Malformed("单张证书长度越过链边界")
        off = side.to_stream(base + r.p)
        out.append((r.take(clen), off))
        if tls13:                  # 每张证书后跟扩展
            if r.p + 2 > end:
                break
            r.take(r.u16())
    return out


def classify_ec_point(pt: bytes) -> str:
    """按 X9.62 §4.4.2 判定 ECPoint 的点编码形式。

    返回值必须落在本体 ``EcPointEncoding`` 的值域内
    ``[uncompressed, compressed, hybrid, unrecognized]``——这个"返回值即值域"
    的约束是 A-P2 踩过的坑：抽取层发了本体没声明的取值，8 份样本全部在
    加载期门禁硬失败，而当时的验证脚本绕过 `check_facts()` 所以一路全绿。

    长度按 SM2（GB/T 32918.5-2017 定义的 256 位素域曲线，分量恒 32 字节）
    硬编码。TLCP 的 ECDHE 只有 curveSM2 一种命名曲线（GB/T 38636 §6.4.5.4），
    所以这里不做曲线分派；**若将来支持别的曲线，这个函数必须带上曲线参数**，
    否则 384 位曲线的合法未压缩点会被判成 unrecognized。

    首字节合法但长度不符时一律 ``unrecognized`` 而不是按首字节归类：
    "首字节像压缩点、长度却是 65"这种情况到底是编码错还是截断，
    从字节上无法区分，归类反而会编造信息——交给 U22 说"判不了"。
    """
    if len(pt) == 65 and pt[0] == 0x04:
        return "uncompressed"
    if len(pt) == 33 and pt[0] in (0x02, 0x03):
        return "compressed"
    if len(pt) == 65 and pt[0] in (0x06, 0x07):
        return "hybrid"
    return "unrecognized"


def parse_tlcp_ske(msg: HandshakeMsg, side: ParsedSide, kx: str) -> dict:
    """TLCP ServerKeyExchange，按 GB/T 38636-2020 §6.4.5.4 的分支语法。

    ECDHE 分支（裸字段，无向量前缀 —— 这与 CKE 侧不同，是标准的规定）：
        [curve_type u8][namedcurve u16][point_len u8][point][sig_len u16][sig]
    ECC 分支：
        [sig_len u16][sig]   sig 为 SM2 签名的 ASN.1 SEQUENCE{INTEGER r, INTEGER s}

    返回字段均带 stream 偏移，供 _ev() 生成字节证据。
    """
    r = R(msg.body, "TLCP_ServerKeyExchange")
    base = msg.buf_off + 4
    out = {"kx": kx}

    if kx in ("ECDHE", "IBSDH"):
        # ECDHE 分支：裸 ECParameters + ECPoint（无向量前缀）
        out["curve_type"] = r.u8()
        out["curve_type_off"] = side.to_stream(base + r.p - 1)
        out["named_curve"] = r.u16()
        out["named_curve_off"] = side.to_stream(base + r.p - 2)
        point_len = r.u8()
        out["point_len"] = point_len
        out["point_off"] = side.to_stream(base + r.p)
        out["point"] = r.take(point_len)
        sig_len = r.u16()
        out["sig_len"] = sig_len
        out["sig_off"] = side.to_stream(base + r.p)
        out["sig"] = r.take(sig_len)
    elif kx in ("ECC", "RSA"):
        # ECC/RSA 分支：直接是 [sig_len u16][sig]
        sig_len = r.u16()
        out["sig_len"] = sig_len
        out["sig_off"] = side.to_stream(base + r.p)
        out["sig"] = r.take(sig_len)
    else:
        raise Malformed(f"TLCP SKE 不支持的密钥交换类型：{kx}")

    return out


def parse_tlcp_cke(msg: HandshakeMsg, side: ParsedSide, kx: str) -> dict:
    """TLCP ClientKeyExchange，按 GB/T 38636-2020 §6.4.5.8。

    ECDHE/IBSDH 分支：opaque ClientECDHEParams<1..2^16-1>
        合规：[u16 总长][curve_type u8][namedcurve u16][point_len u8][point]
        偏差：直接裸写后半段，缺少 u16 前缀     ← Tongsuo Issue #838

    判定方法（不靠长度猜，避免恰好 69/71 字节的其它结构被误判）：
        判据 A（有前缀）：blob[0:2] 解析为 u16 = len(blob)-2，
                        且 blob[2] == 3（curve_type=named_curve），
                        且 blob[5] == len(blob)-6（point 长度自洽）
        判据 B（缺前缀）：blob[0] == 3 且 blob[3] == len(blob)-4
        互斥性已在 A-P0 的形式化证明中确认（见 proofs/cke_discriminant.md）。

    ECC/RSA 分支：ECCEncryptedPreMasterSecret<0..2^16-1>
        合规：[u16 长度前缀][SM2Cipher DER SEQUENCE]
    """
    r = R(msg.body, "TLCP_ClientKeyExchange")
    base = msg.buf_off + 4
    blob = msg.body
    n = len(blob)
    out = {"kx": kx, "body_len": n, "body_off": side.to_stream(base)}

    if kx in ("ECDHE", "IBSDH"):
        # 先尝试判据 A（有前缀）
        if n >= 5:
            vec_len = struct.unpack("!H", blob[0:2])[0]
            if vec_len == n - 2 and blob[2] == NAMED_CURVE_TYPE and n >= 6:
                point_len = blob[5]
                if point_len == n - 6:
                    out["layout"] = "u16_prefixed"
                    out["vec_len"] = vec_len
                    out["vec_len_off"] = side.to_stream(base)
                    out["curve_type"] = blob[2]
                    out["curve_type_off"] = side.to_stream(base + 2)
                    out["named_curve"] = struct.unpack("!H", blob[3:5])[0]
                    out["named_curve_off"] = side.to_stream(base + 3)
                    out["point_len"] = point_len
                    out["point_off"] = side.to_stream(base + 6)
                    out["point"] = blob[6:6 + point_len]
                    return out
        # 判据 B（缺前缀）
        if n >= 4 and blob[0] == NAMED_CURVE_TYPE:
            point_len = blob[3]
            if point_len == n - 4:
                out["layout"] = "bare"
                out["curve_type"] = blob[0]
                out["curve_type_off"] = side.to_stream(base)
                out["named_curve"] = struct.unpack("!H", blob[1:3])[0]
                out["named_curve_off"] = side.to_stream(base + 1)
                out["point_len"] = point_len
                out["point_off"] = side.to_stream(base + 4)
                out["point"] = blob[4:4 + point_len]
                return out
        # 两条判据都不匹配
        out["layout"] = "unparsable"
        return out

    elif kx in ("ECC", "RSA"):
        # ECC/RSA 分支：[u16 长度前缀][SM2Cipher DER]
        if n >= 3:
            enc_len = r.u16()
            out["enc_len"] = enc_len
            out["enc_len_off"] = side.to_stream(base)
            if enc_len == n - 2:
                out["layout"] = "u16_prefixed"
                out["ciphertext_off"] = side.to_stream(base + 2)
                out["ciphertext"] = r.take(enc_len)
                return out
        out["layout"] = "unparsable"
        return out
    else:
        raise Malformed(f"TLCP CKE 不支持的密钥交换类型：{kx}")


def negotiated_version(ch: dict | None, sh: dict | None) -> tuple:
    """返回 (version_code, 判定依据, 偏移, 违规说明列表)。

    RFC 8446 §4.2.1 的两条硬约束必须校验，否则注入 6 字节
    `002B 0002 0304` 就能把一个 TLS 1.0 会话伪装成 TLS 1.3，
    从而抹掉"使用已废止版本"的告警，并把明文可见的证书改判为"加密不可见"：
      * 协商 TLS 1.3 的服务端 MUST 把 legacy_version 置为 0x0303；
      * 协商 1.3 以前版本的服务端 MUST NOT 发送 supported_versions。
    """
    if sh is None:
        return None, "ServerHello 未观测到", 0, []
    violations = []
    sv = None
    sv_off = 0
    for et, body, off in sh["extensions"]:
        if et == 0x002B and len(body) >= 2:
            sv = struct.unpack("!H", body[0:2])[0]
            sv_off = off
    if sv is not None:
        if sh["legacy_version"] != 0x0303:
            violations.append(
                "ServerHello 发送了 supported_versions，但 legacy_version 不是 "
                f"0x0303（实为 0x{sh['legacy_version']:04X}），违反 RFC 8446 §4.2.1；"
                "该扩展不予采信")
        elif sv != 0x0304:
            violations.append(
                f"ServerHello 的 supported_versions 指向 0x{sv:04X}（非 TLS 1.3），"
                "违反 RFC 8446 §4.2.1；该扩展不予采信")
        else:
            return sv, "ServerHello.supported_versions", sv_off, violations
    return (sh["legacy_version"], "ServerHello.legacy_version",
            sh["legacy_version_off"], violations)


def client_max_offered_version(ch: dict) -> tuple:
    """返回 (最高版本, 依据, 该版本值所在的流内偏移)。

    偏移必须指向 **真正支撑结论的那两个字节**。若指向 legacy_version，
    甲方在 Wireshark 里看到的是 0x0303，而结论说"客户端提供了 TLS 1.3"，
    证据表面上在反驳结论。
    """
    for et, body, off in ch["extensions"]:
        if et == 0x002B and len(body) >= 1:
            n = body[0]
            vers, _ = _u16_list(body[1:1 + n])
            best, best_i = None, 0
            for i, v in enumerate(vers):
                if v in VERSION_NAME and (best is None or v > best):
                    best, best_i = v, i
            if best is not None:
                return best, "ClientHello.supported_versions", off + 1 + best_i * 2
    return (ch["legacy_version"], "ClientHello.legacy_version",
            ch["legacy_version_off"])


def vname(code) -> str:
    return VERSION_NAME.get(code, f"0x{code:04X}" if code is not None else "unknown")


# ----------------------------------------------------------------- 剖面分流
def first_handshake_record_version(side: ParsedSide):
    """承载首条握手消息的 TLS 记录的版本字段。

    取服务端侧：客户端首记录常为兼容性考虑写 0x0301，服务端没有这个顾虑。
    这个字节是剖面判定的第二路信号，用来交叉印证 ServerHello.legacy_version。
    """
    for rec in side.records:
        if rec.ctype == CT_HANDSHAKE:
            return rec.version
    return None


def _version_family(v):
    """版本字节属于哪个规范族。None 表示无法归类。"""
    if v is None:
        return None
    if v == 0x0101:
        return "tlcp"
    if v in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
        return "tls"
    return None


def route_profile(ch, sh, sside, suites, neg_version_name):
    """判定会话所属的协议剖面。

    返回 {profile, basis, off, length, conflicts, version_override}。

    三条判定纪律，每一条都是有代价换来的：

    1. **版本字节优先于套件码点。** 版本决定报文语法，套件只是载荷。

    2. **判定必须由多个独立信号相互印证。** 只看 ServerHello.legacy_version
       会被 2 字节注入操纵：把 TLS 1.0 会话的该字段改成 0x0101 伪装成 TLCP。

    3. **冲突时取佐证信号支持的剖面，并且永不放宽。**
       这一条是 2026-09-23 实测 gm15 后改正的——原先的写法是"冲突就判
       unknown"，看似保守，实际恰恰让伪装得逞：所有带剖面前提的规则
       （包括 D01）一并失效，攻击者只要制造矛盾就能逃出适用域。
       正确做法与 `negotiated_version()` 处理 supported_versions 注入
       如出一辙——**对可疑字段不予采信，回落到仍可信的证据**，
       同时把结构违规显式报出来。

    三路信号各投一票：ServerHello.legacy_version、承载它的记录层版本、
    协商套件在参数封闭集中的剖面归属。多数决定规范族；票数相同才判 unknown。
    若 legacy_version 与胜出族不符，说明该字段不可信，
    `version_override` 给出可回落的记录层版本，供版本类规则继续判定。
    """
    if sh is None:
        return {"profile": "unknown", "basis": "未观测到 ServerHello",
                "off": 0, "length": 0, "conflicts": [], "version_override": None}

    v = sh["legacy_version"]
    off, length = sh["legacy_version_off"], 2
    rec_v = first_handshake_record_version(sside)
    code = f"0x{sh['cipher_suite']:04X}"
    suite_prof = (suites.get(code) or {}).get("profile")

    v_fam = _version_family(v)
    rec_fam = _version_family(rec_v)
    suite_fam = {"tlcp": "tlcp", "tls": "tls", "tls13_sm": "tls"}.get(suite_prof)

    votes = [f for f in (v_fam, rec_fam, suite_fam) if f is not None]
    conflicts = []
    if len(set(votes)) > 1:
        if v_fam != rec_fam and rec_fam is not None and v_fam is not None:
            conflicts.append(
                f"ServerHello.legacy_version 为 0x{v:04X}（{v_fam}），但承载它的"
                f"记录层版本为 0x{rec_v:04X}（{rec_fam}）——真实实现两处同族，"
                f"此处更像是对版本字段的伪造")
        if suite_fam is not None and v_fam is not None and suite_fam != v_fam:
            conflicts.append(
                f"协商套件 {code} 属 {suite_prof} 剖面（{suite_fam} 族），"
                f"但版本字节 0x{v:04X} 属 {v_fam} 族——两套握手语义不可混用")

    tally = {f: votes.count(f) for f in set(votes)}
    if not tally:
        return {"profile": "unknown", "basis": f"无法识别的版本字节 0x{v:04X}",
                "off": off, "length": length, "conflicts": conflicts,
                "version_override": None}
    top = max(tally.values())
    winners = [f for f, n in tally.items() if n == top]
    if len(winners) > 1:
        return {"profile": "unknown", "basis": "剖面信号势均力敌，无法判定",
                "off": off, "length": length, "conflicts": conflicts,
                "version_override": None}
    fam = winners[0]

    # legacy_version 与胜出族不符 ⇒ 该字段不予采信，回落到记录层版本。
    # 不这样做，注入 2 字节就能让版本类规则集体失效。
    override = rec_v if (v_fam != fam and rec_fam == fam) else None
    basis = f"ServerHello.legacy_version = 0x{v:04X}"
    if conflicts:
        basis = (f"信号冲突，按多数（{tally}）判为 {fam} 族"
                 + (f"；版本回落到记录层 0x{rec_v:04X}" if override else ""))

    if fam == "tlcp":
        # GB/T 38636-2020 不定义 Hello 扩展；观测到扩展块说明治理该会话的
        # 是 GM/T 0024-2023 而非国标本身。这是两者唯一的线上可观测差异。
        has_ext = bool((ch and ch["extensions"]) or sh["extensions"])
        prof = "tlcp_ext" if has_ext else "tlcp"
        if not conflicts:
            basis = (f"版本 0x{v:04X}，" + ("携带 Hello 扩展（GB/T 38636-2020 未定义扩展）"
                                          if has_ext else "无 Hello 扩展"))
        return {"profile": prof, "basis": basis, "off": off, "length": length,
                "conflicts": conflicts, "version_override": override}

    # tls 族：套件属 tls13_sm 但协商版本不是 1.3 时仍判 tls（版本优先），
    # 由 G13 按 RFC 8998 §3.1 的 MUST NOT 单独报告，不在此处改判。
    if neg_version_name == "TLS1.3" and suite_prof == "tls13_sm":
        return {"profile": "tls13_sm", "basis": f"TLS 1.3 且协商 RFC 8998 套件 {code}",
                "off": off, "length": length, "conflicts": conflicts,
                "version_override": override}
    return {"profile": "tls", "basis": basis, "off": off, "length": length,
            "conflicts": conflicts, "version_override": override}


ALERT_DESC = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired",
    46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
    49: "access_denied", 50: "decode_error", 51: "decrypt_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    90: "user_canceled", 100: "no_renegotiation",
    109: "missing_extension", 112: "unrecognized_name",
    116: "certificate_required", 120: "no_application_protocol",
}
