"""facts — 抽取层：把 pcap 里的字节事实提升为 **本体化事实**。

分层纪律（与三层解耦架构一致）
------------------------------
本模块只做两件事，且严格不越界：

  1. **观测**：从字节流里读出确实存在的事实（版本、套件、扩展、证书 DER……），
     每条事实都带 `frame / file_offset / length` 证据，可回溯到 pcap 原始字节；
  2. **确定性计算**：执行标准规定的确定性算法（RFC 9525 名称匹配、
     有效期天数、通配符跨度、降级哨兵比对）。这类结果是"预言机输出"，
     按工程纪律 **预计算成事实** 而不是做成规则引擎的内置函数——
     因为预言机的输出本身就是证据，必须能进证明树、进报告。

**判断**（这算不算缺陷、有多严重）一律留给规则层。抽取层不下任何结论。

三值纪律
--------
凡是"因为加密/截断/解析失败而看不到"的东西，一律发显式事实，而不是沉默：
`observed(...,"no")`、`cert_unparsable`、`capture_truncated`、`stream_gap`、
`ext_list_incomplete`、`multiple_streams`。规则层以 `observed(...,"yes")`
为前置条件，于是"看不见"自然落为 undetermined，不会被误当成"没问题"。
另有一类要与 undetermined 区分开：**不适用**（not_applicable）。
匿名密钥交换套件本就不发证书，这不是观测能力不足，而是概念上不适用。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import re
import struct

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from . import certder as CD
from . import eccurve as EC
from . import tlsparse as T
from . import weakscalar as WS
from .oracle import registry as oracle_registry
from .pcapio import read_pcap

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

# ⚠ **不要把 TLCP1.1 加进这张表。** 看上去只是"补全一个版本"，实际会造成
#   假阳性：rank 表达的是 **TLS 的线性版本序**，而 GB/T 38636-2020 的 0x0101
#   根本不在这条序上。取 0（即不在表内）时 D01 的 `R > 0` 守卫会挡住它；
#   取 (300,304) 区间内的值会同时点燃 D01、D09、D11 三条规则；取 101 会点燃 D01。
#   **不存在正确的取值** —— TLCP 的版本合规由剖面分流与 G 组规则负责。
#   verify.py 里有一条断言守着这一点。
VERSION_RANK = {"SSL2.0": 200, "SSL3.0": 300, "TLS1.0": 301,
                "TLS1.1": 302, "TLS1.2": 303, "TLS1.3": 304}

# 剖面 → 规范族的维度表。规则用它做适用域门控，避免逐剖面枚举。
PROFILE_FAMILY = {"tls": "tls", "tls13_sm": "tls",
                  "tlcp": "tlcp", "tlcp_ext": "tlcp",
                  "unknown": "unknown"}

# `cryptography` 不认识的签名算法 OID → (算法名, 摘要名)。
# 只列本项目判定用得到的几条，且每条都能在规范里指到出处；
# 不做成"尽量全"的表——表越大越容易混进没核对过的条目，
# 而这张表的取值会直接进 C01 的判定（弱摘要）与报告展示。
SIG_OID_INFO = {
    CD.OID_SM2_WITH_SM3: ("SM2-with-SM3", "SM3"),        # GM/T 0006-2012
    "1.2.156.10197.1.503": ("SM2-with-SHA256", "SHA256"),
    "1.2.156.10197.1.504": ("SM2-with-SHA1", "SHA1"),
}

# 公共后缀表（PSL）精简快照。完整 PSL 有上万条，演示版取覆盖面最广的一部分；
# 生产版本应内置带版本号的完整快照并纳入 provenance——判据依赖的数据必须可溯源。
PUBLIC_SUFFIXES = {
    # 单标签
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name",
    "pro", "io", "co", "me", "tv", "cc", "xyz", "top", "site", "online",
    "app", "dev", "cloud", "tech", "store", "vip", "wang", "ltd", "group",
    "cn", "uk", "us", "de", "fr", "jp", "kr", "ru", "br", "in", "au", "ca",
    "it", "nl", "se", "no", "es", "ch", "at", "be", "dk", "fi", "pl", "hk",
    "tw", "sg", "my", "th", "vn", "id", "ph", "nz", "za", "mx", "ar", "cl",
    # 多标签
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.hk", "org.hk", "edu.hk", "com.tw", "org.tw", "com.sg",
    "com.br", "com.mx", "com.ar", "co.kr", "or.kr", "co.za", "co.nz",
    "co.in", "net.in", "org.in", "github.io", "gitlab.io", "web.app",
}
# 私有/内网命名空间：其中的通配符不是"跨越公共后缀"，但覆盖面依然很宽，
# 两者要分开叙述，否则企业内网流量会被 C07 刷屏且理由是错的。
PRIVATE_TLDS = {"local", "localdomain", "internal", "intranet", "corp",
                "lan", "home", "private", "test", "example", "invalid"}


def load_params() -> dict:
    """加载参数封闭集。

    刻意不叫 `load_registry`：这份文件**不是注册表**。IANA 的 TLS Cipher
    Suites 注册表只有 Value/Description/DTLS-OK/Recommended/Reference/
    Comment 六列，不含 Kx/Au/Enc/Mac 分解；而 aead/pfs/anonymous 与群的
    bits 更是本项目自行推导的。逐字段来源见文件里的 `_tier`，派生字段的
    推导规则见 `_derivations`。
    """
    with open(os.path.join(DATA, "params.json"), encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------- RFC 9525 名称匹配
def is_ip_literal(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def name_syntax_problem(pattern: str) -> str | None:
    """检查 presented identifier 的通配符语法（RFC 9525 §6.3）。

    语法无效的名称 **MUST be ignored**，这与"语法有效但覆盖过宽"是两件事，
    因此分别建模、分别给结论。
    """
    if pattern.count("*") == 0:
        return None
    if pattern == "*":
        return "裸通配符 `*`，可匹配任意单标签名称"
    if pattern.count("*") > 1:
        return "含多个通配符，RFC 9525 §6.3 只允许最左标签有一个"
    labels = pattern.split(".")
    if labels[0] != "*":
        return "通配符不在最左标签或为部分通配（如 f*.example.com）"
    return None


def dns_match(pattern: str, name: str) -> bool:
    """RFC 9525 §6.3 名称匹配：通配符只能是最左标签，且只匹配一个标签。

    另按 §6.4：引用标识是 IP 字面量时，不得用 dNSName（更不得用通配符）匹配。
    """
    if is_ip_literal(name):
        return False
    if name_syntax_problem(pattern) is not None:
        return False
    p = pattern.lower().rstrip(".").split(".")
    n = name.lower().rstrip(".").split(".")
    if len(p) != len(n) or len(p) < 2:
        return False
    for i, (pl, nl) in enumerate(zip(p, n)):
        if pl == "*":
            if i != 0 or not nl:
                return False
            continue
        if "*" in pl or pl != nl:
            return False
    return True


def wildcard_scope(pattern: str) -> tuple:
    """判定通配符覆盖面：返回 (结论, 说明)。

    结论取值：`crosses_public_suffix` / `private_namespace` / `normal`。
    判据是"通配符右侧剩余部分是否恰好就是一个公共后缀"，
    而不是简单数标签数——`*.co.uk`、`*.com.cn`、`*.github.io` 的标签数是 2，
    按数标签的写法会漏掉，而它们恰恰是最危险的一类。
    """
    if not pattern.startswith("*."):
        return "normal", ""
    rest = pattern[2:].lower().rstrip(".")
    if rest in PUBLIC_SUFFIXES:
        return ("crosses_public_suffix",
                f"通配符右侧 `{rest}` 本身就是公共后缀，该证书可冒充其下任意域名")
    if rest in PRIVATE_TLDS:
        return ("private_namespace",
                f"通配符右侧 `{rest}` 是私有/保留命名空间，覆盖整个内网域")
    return "normal", ""


# ------------------------------------------------------------- 证书事实
def cert_role(idx: int, family: str, ca_flag: bool = False) -> str:
    """链序角色。**剖面感知**——这是消除 SH-3 的地方。

    GB/T 38636-2020 的 Certificate 消息里 idx0 是签名证书、idx1 是
    **加密证书**，两者都是终端实体证书，只是用途不同。旧写法
    ``"leaf" if idx == 0 else "chain"`` 把加密证书标成链证书，
    于是 C04/C05/C06/C08/C09/C10 六条 ``cert(S,_,F,"leaf")`` 规则
    全部跳过它——而加密证书承载的恰恰是预主密钥保护。

    ``ca_flag`` 守卫是 2026-09-23 复核后补的：不是每个 TLCP 服务端都发
    双证书，`[签名证书, CA 证书]` 这种链同样合法。按下标一刀切会把 CA 证书
    当成加密证书，凭空得到 G05（未置加密用途位）、C04（self-issued）、
    C10（叶证书上 CA:TRUE）三条假阳性——而它们全都来自我们自己的角色赋值，
    不是流量里的问题。BasicConstraints.cA 是现成的判据，用上它。

    用途角色（签名/加密）由独立谓词 `tlcp_cert_role` 表达，与链序正交：
    一个说"它在链上的位置"，一个说"它派什么用场"，混在一个维度里
    迟早要在某条规则上打架。

    ⚠ 2026-09-29 收窄：`ca_flag` 守卫**只作用于 TLCP 的 idx1**。此前它也作用于 idx0，
    而 idx0 在 TLS（RFC 9846 §4.5.1 / RFC 5246 §7.4.2）与 TLCP 里都是发送方自己的
    终端实体证书——位置本身就定义了角色。把 CA:TRUE 的 idx0 降成 "chain"，
    恰好让 C10（叶证书上 CA:TRUE）在结构上**永远不可能开火**：它的阳性情形被抽取层
    自己吃掉了。C10 因此长期挂在"从未命中"登记里，被当成缺样本；是判据变异消融
    （关掉本体门禁后改坏 cert_ca_flag，无任何断言发现）逼出来的。
    """
    if idx == 0:
        return "leaf"
    if family == "tlcp" and idx == 1 and not ca_flag:
        return "leaf"
    return "chain"


def cert_facts(der: bytes, idx: int, capture_time: dt.datetime,
               family: str = "tls") -> dict:
    c = x509.load_der_x509_certificate(der)
    fp = hashlib.sha256(der).hexdigest()[:16]

    # DER 回退解析对**所有**证书都跑一遍，不只是 SM2：它同时提供四项
    # `cryptography` 给不了的东西——tbsCertificate.signature 的 OID
    # （RFC 5280 §4.1.1.2 要求与外层一致）、SPKI 编码形式、SPKI 字节哈希、
    # 以及每个扩展值的**字节偏移**（证据要指向真正支撑结论的那几个字节）。
    # 解析失败不致命：其余字段照常提取，只是少了这几条事实。
    try:
        di = CD.parse_cert_der(der)
    except Exception as e:
        di, der_err = None, f"{type(e).__name__}: {e}"
    else:
        der_err = ""

    # ---- 签名摘要：最小范围捕获
    try:
        h = c.signature_hash_algorithm
        sig_hash = (h.name if h else "unknown").upper()
    except Exception:
        sig_hash = SIG_OID_INFO.get(di["sig_alg_oid"], ("", "unknown"))[1] if di \
            else "unknown"
    sig_alg = c.signature_algorithm_oid._name
    if di and sig_alg in ("", "Unknown OID"):
        sig_alg = SIG_OID_INFO.get(di["sig_alg_oid"], (di["sig_alg_oid"],))[0]

    # ---- 公钥：三段式。**异常必须在最小范围内捕获**。
    # 旧代码把整个 cert_facts 的调用包在 try 里（facts.py 的 except Exception），
    # 于是 SM2 证书上 public_key() 一抛，整张证书塌缩成 cert_unparsable → U03，
    # 全部 C 组规则无从谈起。这就是 SH-4。
    key_anomaly, spki_form, key_oid, key_param_oid = "", "other", "", ""
    point_validity, point_validity_detail = "", ""
    weak_key, weak_key_detail = "", ""
    if di:
        _ck = CD.classify_key(di)
        spki_form = _ck["form"]
        key_oid, key_param_oid = di["spki_alg_oid"], di["spki_param_oid"]
        # 点的曲线方程判定对**所有**证书都做，不只在 public_key() 抛异常的
        # 那条分支上。G17 曾经就吃了这个亏：它依赖 except 分支，
        # 哪天 `cryptography` 支持了 sm2p256v1，异常不再抛出，规则静默失效。
        point_validity = _ck["point_validity"]
        point_validity_detail = _ck["point_validity_detail"]
        # 小标量私钥（2026-11-04 并入，eMudhra 类）：只对已判 on_curve 的点做——
        # 点非法由 G20/G21/G28 处理，这里不重复下结论。
        # cert_point_validity 目前只对国密集合判曲线方程（NIST 曲线证书记 undecidable，不在本次改动内）；
        # 弱私钥判定需要"点在曲线上"这一前提，对 eccurve 表内的其他曲线在此就地验算，不改 cert_point_validity。
        _on = point_validity == EC.ON_CURVE or (
            EC.curve_of(key_param_oid)[0] is not None
            and EC.validate_point(key_param_oid, di["pubkey_point"])["status"] == EC.ON_CURVE)
        if _on:
            _wk = WS.check(key_param_oid or key_oid, di["pubkey_point"])
            weak_key, weak_key_detail = _wk["status"], _wk["detail"]
    try:
        pk = c.public_key()
    except Exception:
        k = CD.classify_key(di) if di else None
        if k and k["key_type"]:
            ktype, kbits, key_anomaly = k["key_type"], k["bits"], k["point_anomaly"]
        else:
            # 既不是 cryptography 认识的类型，也不是本模块认识的国密类型。
            # 不编造 key_type——报未知比报错值好，C02 类规则自然不匹配，
            # 由 U 组把"看得见但判不了"说出来。
            ktype, kbits = "unknown", 0
            key_anomaly = f"公钥算法 OID {key_oid or '不可解析'} 不在已知集合内"
    else:
        if isinstance(pk, rsa.RSAPublicKey):
            ktype, kbits = "RSA", pk.key_size
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            ktype, kbits = "ECDSA", pk.curve.key_size
        elif isinstance(pk, dsa.DSAPublicKey):
            ktype, kbits = "DSA", pk.key_size
        else:
            ktype, kbits = type(pk).__name__, 0

    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    if capture_time < nb:
        tstatus = "not_yet_valid"
    elif capture_time > na:
        tstatus = "expired"
    else:
        tstatus = "valid"

    sans_dns, sans_ip, san_ext = [], [], False
    try:
        sanv = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans_dns = list(sanv.get_values_for_type(x509.DNSName))
        sans_ip = [str(v) for v in sanv.get_values_for_type(x509.IPAddress)]
        san_ext = True
    except x509.ExtensionNotFound:
        pass
    try:
        ca_flag = bool(c.extensions.get_extension_for_class(
            x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        ca_flag = False
    try:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except IndexError:
        cn = ""

    # ---- KeyUsage / ExtendedKeyUsage：走自写解析器而非 cryptography。
    # 不是因为后者不行（对 SM2 证书它也能读），而是因为规则的结论必须能
    # 展开到 pcap 里的具体字节，那就需要扩展值在 DER 中的偏移。
    # 两条路各读一遍再对账，反而会引入"两个真相"，所以统一走一条。
    ku_ext, ku_bits, eku_ext, eku = False, [], False, []
    ext_errs = []
    if di:
        e = di["extensions"].get(CD.OID_KEY_USAGE)
        if e:
            ku_ext = True
            try:
                ku_bits = CD.key_usage_bits(der, e)
            except CD.DerError as err:
                # 扩展在，值畸形：既不能断言"某位已置"，也不能断言"某位未置"。
                # 降为 ku_ext=False 会让下游规则以为"根本没有这个扩展"，
                # 那是把不可判定说成了不适用——必须同时留下痕迹（见下方
                # cert_der_unparsable 的发出），否则这条证据就凭空消失了。
                ku_ext = False
                ext_errs.append(f"KeyUsage 扩展值畸形：{err}")
        e = di["extensions"].get(CD.OID_EXT_KEY_USAGE)
        if e:
            eku_ext = True
            try:
                eku = [CD.EKU_NAMES.get(o, o) for o in CD.ext_key_usage_oids(der, e)]
            except CD.DerError as err:
                eku_ext = False
                ext_errs.append(f"ExtendedKeyUsage 扩展值畸形：{err}")

    return {
        "fp": fp, "index": idx, "role": cert_role(idx, family, ca_flag),
        "sig_hash": sig_hash, "sig_alg": sig_alg,
        "key_type": ktype, "key_bits": kbits, "key_anomaly": key_anomaly,
        "point_validity": point_validity,
        "point_validity_detail": point_validity_detail,
        "weak_key": weak_key, "weak_key_detail": weak_key_detail,
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "not_before_epoch": int(nb.timestamp()),
        # 向上取整：CA/B BR 的有效期上限精确到秒，地板除会在边界少算一天
        "validity_days": math.ceil((na - nb).total_seconds() / 86400),
        "time_status": tstatus,
        # 注意用词：这里比较的是 issuer == subject，即 **self-issued**。
        # 未做验签，因此不能断言 self-signed（交叉签名的根会被误标）。
        "self_issued": c.issuer == c.subject,
        "ca_flag": ca_flag, "cn": cn, "sans": sans_dns, "sans_ip": sans_ip,
        "san_ext": san_ext,
        "subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
        "serial": f"{c.serial_number:x}",
        # ---- 以下来自 DER 回退解析，`der` 为 None 时整体缺席
        "der": di, "der_err": der_err,
        "spki_form": spki_form, "spki_hash": di["spki_hash"] if di else "",
        "key_oid": key_oid, "key_param_oid": key_param_oid,
        "sig_oid": di["sig_alg_oid"] if di else "",
        "tbs_sig_oid": di["tbs_sig_alg_oid"] if di else "",
        "ku_ext": ku_ext, "ku_bits": ku_bits, "eku_ext": eku_ext, "eku": eku,
        "ext_errs": ext_errs,
    }


# ------------------------------------------------------------- 主抽取流程
class Extraction:
    """一个会话的抽取结果：事实列表 + 证据索引 + 结构化摘要（供报告层）。"""

    def __init__(self, session_id: str):
        self.sid = session_id
        self.facts: list = []           # (rel, tuple, evidence|None)
        self.summary: dict = {"session": session_id}
        self.notes: list = []

    def emit(self, rel: str, *tup, ev=None) -> None:
        self.facts.append((rel, tuple(tup), ev))


def _stapled_ocsp(sside) -> bytes | None:
    """TLS 1.2 CertificateStatus（握手类型 22，RFC 6066 §8）：status_type=1(ocsp) + u24 长度 + OCSPResponse。"""
    for m in sside.messages:
        if m.msg_type == 22 and len(m.body) >= 4 and m.body[0] == 1:
            n = int.from_bytes(m.body[1:4], "big")
            return bytes(m.body[4:4 + n])
    return None


def _pki_facts(x, sid, chain, cert_summ, sside, capture_time, cdir, sdir) -> None:
    from .pki import trust as TR, pathval as PV, revocation as RV
    TR.configure_from_env()
    anchors = TR.CONFIG["anchors"]
    ders = [d for d, _ in chain]
    stapled = _stapled_ocsp(sside)
    for cf in cert_summ:
        if cf["role"] != "leaf":
            continue
        der, off = chain[cf["index"]]
        ev = _ev(cdir, sdir, False, off, len(der), f"证书链第 {cf['index']} 张（DER）")
        try:
            r = PV.validate(der, ders, anchors, capture_time)
        except Exception as e:
            x.emit("cert_path_status", sid, cf["fp"], "undetermined", f"路径验证异常：{type(e).__name__}", ev=ev)
            continue
        detail = r.get("anchor", "") if r["status"] == "valid" else ";".join(r["problems"])[:200]
        x.emit("cert_path_status", sid, cf["fp"], r["status"], detail, ev=ev)
        x.emit("trust_anchors_configured", sid, 1 if r["anchors_configured"] else 0)
        # 证据指向**涉事证书**而不是叶证书（审稿意见 M10，2026-10-17）：problem 串的
        # ":<fp>" 后缀就是涉事证书指纹（pathval 与 cert_facts 同用 sha256(der)[:16]）。
        # 涉事证书在握手里出现过 → 证据落到它的 DER 字节；不在握手里（信任锚）或
        # 问题串不带指纹（name_constraints 等）→ 仍落叶证书，并在标签里写明原因。
        # 只改证据，不改元组 (S, C14, F, Code)，冻结结论不受影响。
        by_fp = {hashlib.sha256(d).hexdigest()[:16]: (i, d, o) for i, (d, o) in enumerate(chain)}
        for p in r["problems"]:
            code, _, tail = p.partition(":")
            # signature_invalid 的尾部是 "子->父"：签名不对的是子证书（签名值在它身上）
            # unknown_critical_extension 的尾部是 "OID@指纹"
            fp = tail.split("->", 1)[0] if "->" in tail else tail.rsplit("@", 1)[-1]
            hit = by_fp.get(fp)
            if hit:
                i, d, o = hit
                pev = _ev(cdir, sdir, False, o, len(d), f"证书链第 {i} 张（DER），{code} 的涉事证书")
            else:
                if re.fullmatch(r"[0-9a-f]{16}", fp):
                    why = "涉事证书不在握手中（信任锚）"
                elif code == "name_constraints_not_permitted":
                    why = "涉事的是叶证书自身的 SAN"
                else:
                    why = f"问题串未标明涉事证书（尾部为 {tail[:40]}）"
                pev = dict(ev, label=ev["label"] + f"；{code}：{why}，证据指向被验证的叶证书")
            x.emit("cert_path_problem", sid, cf["fp"], code, p, ev=pev)
        for h in r["hops"]:
            x.emit("cert_sig_hop", sid, h["child"], h["issuer"], h["verdict"],
                   ",".join(f"{k}={v}" for k, v in sorted(h["by_backend"].items())),
                   h.get("sm2_signer_id") or "", ev=ev)
            if h["disagreement"]:
                x.emit("sig_backend_disagreement", sid, h["child"], h["issuer"], ev=ev)
        x.summary.setdefault("cert_paths", []).append(
            {k: v for k, v in r.items() if k not in ("path_certs",)})
        # 吊销：只在找到了到锚的路径时查——CRL / OCSP 响应的签名要用已验证的签发者来验，
        # 路径不成立时签发者本身不可信，用它验出来的"未吊销"也不可信。
        if r["status"] not in ("valid", "invalid") or len(r.get("path_certs", [])) < 2:
            x.emit("cert_revocation", sid, cf["fp"], "undetermined",
                   "未找到到信任锚的路径，签发者不可信，吊销状态不查", ev=ev)
            continue
        rv = RV.check(der, r["path_certs"][1], capture_time,
                      stapled=stapled if cf["index"] == 0 else None)
        why = rv["reason"] or ""
        if rv["status"] == "undetermined":
            if not rv["has_revocation_pointer"]:
                why = "证书无 CRL 分发点 / OCSP 地址，且未提供本地 CRL"
            elif rv["evidence"]:
                why = "吊销源响应未通过验签或无法解析：" + "; ".join(
                    e.get("why", e["result"]) for e in rv["evidence"])[:160]
            else:
                fails = [f"{a['url']}（{a.get('reason', a['via'])}）" for a in rv["access_log"] if not a["ok"]]
                why = "吊销源不可达：" + "; ".join(fails)[:160]
        x.emit("cert_revocation", sid, cf["fp"], rv["status"], why, ev=ev)
        if rv["stale"]:
            x.emit("cert_revocation_stale", sid, cf["fp"], ev=ev)
        for a in rv["access_log"]:
            x.emit("revocation_access", sid, a["url"], a["via"], "ok" if a["ok"] else "fail")
        x.summary.setdefault("revocation", []).append(
            {"fp": cf["fp"], **{k: v for k, v in rv.items() if k != "evidence"},
             "evidence": [{k: v for k, v in e.items() if k != "sig_by_backend"} for e in rv["evidence"]]})


def _ev(cdir, sdir, from_client, stream_off, length, label):
    d = cdir if from_client else sdir
    frame, foff = d.locate(stream_off)
    snippet = d.data[stream_off:stream_off + min(length, 16)]
    return {"direction": "client→server" if from_client else "server→client",
            "frame": frame, "file_offset": foff, "stream_offset": stream_off,
            "length": length, "bytes": snippet.hex(), "label": label}


def _emit_kx_point_validity(x, sid, slot, group_name, key_bytes, cdir, sdir, from_client, off, where):
    """TLS 1.2/1.3 密钥交换公钥的数学有效性（2026-11-02 扩曲线）。按群分两条路：
    Weierstrass 曲线（secp*、curveSM2）→ ec_point_validity（曲线方程）；
    Montgomery 曲线（x25519/x448）→ montgomery_u_validity（只有 u 坐标，只判低阶点）。
    两个谓词**不能合并**：后者没有 off_curve 这个结论可下。不认识的群不发事实（U23 由 ec_point_validity 的 undecidable 触发，
    但这里"没发"与"发 undecidable"的区别是刻意的：FFDHE 等非椭圆曲线群根本不属于点合法性判据的论域）。"""
    g = (group_name or "").lower()
    if g in EC.MONTGOMERY:
        v = EC.validate_montgomery_u(g, key_bytes)
        x.emit("montgomery_u_validity", sid, slot, v["status"],
               ev=_ev(cdir, sdir, from_client, off, min(len(key_bytes), 8), f"{where} {g} u 坐标：{v['detail']}"))
        return
    key, _ = EC.curve_of(group_name)
    if key is None:
        return
    v = EC.validate_point(group_name, key_bytes)
    x.emit("ec_point_validity", sid, slot, v["status"],
           ev=_ev(cdir, sdir, from_client, off, min(len(key_bytes), 8), f"{where} ECPoint 曲线方程判定：{v['detail']}"))
    _emit_kx_weak_key(x, sid, slot, group_name, key_bytes, v["status"],
                      _ev(cdir, sdir, from_client, off, min(len(key_bytes), 8), where))


def _emit_kx_weak_key(x, sid, slot, curve_name, key_bytes, validity, ev):
    """密钥交换临时公钥的小标量私钥判定（R93，2026-11-04）。只对 on_curve 的 Weierstrass 点做。"""
    if validity != EC.ON_CURVE:
        return
    w = WS.check(curve_name, key_bytes)
    x.emit("kx_weak_key", sid, slot, w["status"],
           ev=dict(ev, label=f"{ev['label']} 临时公钥小标量私钥判定：{w['detail']}"))


def extract(pcap_path: str, registry: dict) -> Extraction:
    sid = os.path.splitext(os.path.basename(pcap_path))[0]
    cdir, sdir, meta = read_pcap(pcap_path)
    x = Extraction(sid)
    x.emit("session", sid)
    if meta.get("server_ip"):
        # 服务端端点是跨会话关联的锚之一：同一张证书出现在几个端点上，
        # 这类问题单会话内在原理上看不到，必须把多次会话合并进图谱才会显形。
        x.emit("server_endpoint", sid, meta["server_ip"], meta["server_port"])
        x.summary["server_endpoint"] = f"{meta['server_ip']}:{meta['server_port']}"
    x.summary["pcap"] = os.path.basename(pcap_path)
    x.summary["frames"] = meta["frames"]
    x.summary["capture_meta"] = meta

    # ---------------- 抓包质量：任何会削弱可观测性的情况都必须成为事实
    if meta["snap_truncated_frames"]:
        x.emit("capture_truncated", sid, meta["snap_truncated_frames"])
        x.notes.append(f"{meta['snap_truncated_frames']} 帧被快照长度截断"
                       f"（tcpdump -s 抓短），字节流不完整")
    if meta["flow_count"] > 1:
        x.emit("multiple_streams", sid, meta["flow_count"])
        x.notes.append(f"pcap 含 {meta['flow_count']} 条 TCP 流，"
                       f"本次只分析载荷最多的一条（{meta['flow_key']}）")
    for label, gaps in (("client", meta["client_gaps"]), ("server", meta["server_gaps"])):
        for off, n in gaps:
            x.emit("stream_gap", sid, label, off, n)
            x.notes.append(f"{label} 方向在流偏移 {off} 处缺失 {n} 字节（未捕获或丢包）")
    if meta["retransmits"] or meta["overlaps"]:
        x.notes.append(f"重传 {meta['retransmits']} 段、重叠 {meta['overlaps']} 段，"
                       f"已按序列号裁剪去重")

    # ---------------- 记录层与握手层
    try:
        cside = T.parse_records(cdir.data)
        sside = T.parse_records(sdir.data)
        T.reassemble_handshake(cside)
        T.reassemble_handshake(sside)
    except T.Malformed as e:
        x.emit("malformed", sid, "record_layer", str(e))
        x.emit("observed", sid, "client_hello", "no")
        x.emit("observed", sid, "server_hello", "no")
        x.emit("observed", sid, "certificate_chain", "no")
        x.notes.append(f"记录层解析失败：{e}")
        x.summary["notes"] = x.notes
        return x

    for side, who in ((cside, "client"), (sside, "server")):
        for p in side.problems:
            x.emit("malformed", sid, who, p)
            x.notes.append(f"{who} 方向解析异常：{p}")
        if side.truncated:
            x.emit("capture_truncated", sid, -1)

    # 采集时刻作为事实：证书有效期判定以 **采集时刻** 为基准而非分析时刻，
    # 否则同一份流量在不同日子分析会得出不同结论。来源也一并记录，
    # 因为这个时间戳可被篡改（改 4 个字节即可把"已过期"翻成"尚未生效"）。
    ts = meta.get("first_frame_ts") or 0.0
    src = "pcap 首帧时间戳"
    if not (946684800 < ts < 4102444800):           # 2000..2100 之外视为不可信
        ts = dt.datetime.now(dt.timezone.utc).timestamp()
        src = "pcap 时间戳不可信，回落到分析时刻"
        x.notes.append("pcap 时间戳超出合理范围，证书时效判定已回落到分析时刻")
    capture_time = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    x.emit("capture_time", sid, int(ts), src)
    x.summary["capture_time"] = capture_time.isoformat()
    x.summary["capture_time_source"] = src

    ch = sh = None
    parse_errs = []
    for m in cside.messages:
        if m.msg_type == T.HS_CLIENT_HELLO:
            try:
                ch = T.parse_client_hello(m, cside)
            except T.Malformed as e:
                parse_errs.append(f"ClientHello: {e}")
            break
    # HelloRetryRequest 与 ServerHello 同为 msg_type=2，必须区分：
    # HRR 的 key_share 是"请求的群"而非协商结果，取错会得出错误的群事实。
    for m in sside.messages:
        if m.msg_type == T.HS_SERVER_HELLO:
            try:
                cand = T.parse_server_hello(m, sside)
            except T.Malformed as e:
                parse_errs.append(f"ServerHello: {e}")
                continue
            if cand.get("is_hrr"):
                x.emit("hello_retry_request", sid)
                x.notes.append("观测到 HelloRetryRequest，已跳过以取真正的 ServerHello")
                continue
            sh = cand
            break
    for e in parse_errs:
        x.emit("malformed", sid, "handshake", e)
        x.notes.append(f"握手消息解析失败：{e}")

    x.emit("observed", sid, "client_hello", "yes" if ch else "no")
    x.emit("observed", sid, "server_hello", "yes" if sh else "no")

    for lvl, desc, off in sside.alerts:
        x.emit("handshake_alert", sid, "server", T.ALERT_DESC.get(desc, str(desc)),
               ev=_ev(cdir, sdir, False, off + 5, 2, "Alert 记录"))
    for lvl, desc, off in cside.alerts:
        x.emit("handshake_alert", sid, "client", T.ALERT_DESC.get(desc, str(desc)),
               ev=_ev(cdir, sdir, True, off + 5, 2, "Alert 记录"))

    ext_names = registry["extension_types"]
    groups = registry["supported_groups"]
    suites = registry["cipher_suites"]

    for name, rank in VERSION_RANK.items():
        x.emit("version_rank", name, rank)
    for prof_id, fam in PROFILE_FAMILY.items():
        x.emit("profile_family", prof_id, fam)

    # ---------------- 协议剖面
    # 必须在任何带剖面前提的事实之前确定：剖面决定条款集、报文语法与规则
    # 适用域。特别地，下面 ClientHello 段落里对"某扩展缺失"的闭世界判定
    # 只在 TLS 族成立——GB/T 38636-2020 根本不定义 Hello 扩展，在那里
    # 断言 EMS 缺失是无意义的。
    _nv = T.negotiated_version(ch, sh)[0] if sh else None
    prof = T.route_profile(ch, sh, sside, suites,
                           T.vname(_nv) if _nv is not None else "")
    profile, family = prof["profile"], PROFILE_FAMILY[prof["profile"]]
    _pev = (_ev(cdir, sdir, False, prof["off"], prof["length"],
                f"剖面判定依据：{prof['basis']}") if sh else None)
    x.emit("protocol_profile", sid, profile, prof["basis"], ev=_pev)
    x.emit("observed", sid, "protocol_profile", "yes" if profile != "unknown" else "no")
    for c in prof["conflicts"]:
        x.emit("profile_conflict", sid, c, ev=_pev)
        x.notes.append(f"剖面冲突：{c}")
    x.summary["profile"] = profile
    x.summary["profile_basis"] = prof["basis"]

    # ---------------- ClientHello
    if ch:
        vmax, how, voff = T.client_max_offered_version(ch)
        x.emit("offered_max_version", sid, T.vname(vmax),
               VERSION_RANK.get(T.vname(vmax), 0),
               ev=_ev(cdir, sdir, True, voff, 2,
                      f"ClientHello 最高提供版本（{how}）"))
        x.summary["client_offered_max"] = T.vname(vmax)
        x.emit("client_random", sid, ch["random"].hex().upper(),
               ev=_ev(cdir, sdir, True, ch["random_off"], 32,
                      "ClientHello.random（32 字节）"))
        x.summary["client_random"] = ch["random"].hex().upper()
        for cs in ch["cipher_suites"]:
            code = f"0x{cs:04X}"
            info = suites.get(code)
            x.emit("offered_suite", sid, code,
                   info["iana_name"] if info else f"UNKNOWN_{code}",
                   ev=_ev(cdir, sdir, True, ch["cipher_suites_off"],
                          len(ch["cipher_suites"]) * 2, "ClientHello 套件列表"))
            if info:
                _emit_suite(x, code, info)
        x.summary["offered_suites"] = len(ch["cipher_suites"])
        for cm in ch["compression_methods"]:
            x.emit("compression_offered", sid, cm)
        for p in ch.get("problems", []):
            x.emit("malformed", sid, "client_hello", p)

        present = set()
        for et, body, off in ch["extensions"]:
            nm = ext_names.get(f"0x{et:04X}", f"ext_0x{et:04X}")
            present.add(nm)
            x.emit("ext_present", sid, "client", nm,
                   ev=_ev(cdir, sdir, True, off, len(body), f"ClientHello 扩展 {nm}"))
            if et == 0x0000 and len(body) >= 5:      # server_name
                nlen = struct.unpack("!H", body[3:5])[0]
                name = body[5:5 + nlen].decode("ascii", "replace")
                x.emit("sni", sid, name,
                       ev=_ev(cdir, sdir, True, off + 5, nlen, "SNI 主机名"))
                x.summary["sni"] = name
            if et == 0x000A and len(body) >= 2:      # supported_groups
                n = min(struct.unpack("!H", body[0:2])[0], len(body) - 2)
                for i in range(2, 2 + n - 1, 2):
                    g = struct.unpack("!H", body[i:i + 2])[0]
                    gi = groups.get(f"0x{g:04X}")
                    x.emit("offered_group", sid, gi["name"] if gi else f"0x{g:04X}",
                           gi["bits"] if gi else 0)
            if et == 0x000D and len(body) >= 2:      # signature_algorithms
                # RFC 9846 §4.3.3：SignatureScheme supported_signature_algorithms<2..2^16-2>
                #
                # 与 key_share 同批补上（2026-09-24）。`sig_scheme_offered` 同样是
                # **被本体声明、被 G14b 当作否定前提消费、却从无代码发出**的谓词。
                # 它比 key_share_group 更隐蔽：G14b 还带一条
                # `observed(S,"signature_schemes","yes")` 的正前提，而这条也没人发，
                # 于是规则**整条静默**——既不误报也永不命中，看起来"很正常"。
                # RFC 8998 §3.3.1.1 对 signature_algorithms 的 MUST 因此一直没落地。
                n = min(struct.unpack("!H", body[0:2])[0], len(body) - 2)
                x.emit("observed", sid, "signature_schemes", "yes",
                       ev=_ev(cdir, sdir, True, off, len(body),
                              "ClientHello signature_algorithms 扩展"))
                for i in range(2, 2 + n - 1, 2):
                    code = f"0x{struct.unpack('!H', body[i:i + 2])[0]:04X}"
                    x.emit("sig_scheme_offered", sid, "client", code,
                           ev=_ev(cdir, sdir, True, off + i, 2,
                                  f"signature_algorithms 条目 {code}"))
            if et == 0x0033 and len(body) >= 2:      # key_share（客户端侧）
                # RFC 9846 §4.3.8：ClientHello 的 key_share 是
                #   KeyShareEntry client_shares<0..2^16-1>，每项
                #   { NamedGroup group; opaque key_exchange<1..2^16-1>; }
                # 与 ServerHello 侧**结构不同**（那边是单个 entry，没有外层向量），
                # 所以不能套用上面 ServerHello 的解析。
                #
                # 这段是 2026-09-24 补的：`key_share_group` 此前被本体声明、
                # 被 G14c 当作否定前提消费，却**从来没有任何代码发出它**。
                # 于是 `!key_share_group(S,"client","curveSM2")` 恒真——
                # 首批 RFC 8998 样本一入册，两份合规握手立刻被误报 G14。
                # 闭世界否定作用在一个永不产生的谓词上，等于无条件成立。
                total = struct.unpack("!H", body[0:2])[0]
                i, end = 2, min(2 + total, len(body))
                while i + 4 <= end:
                    g = struct.unpack("!H", body[i:i + 2])[0]
                    klen = struct.unpack("!H", body[i + 2:i + 4])[0]
                    gi = groups.get(f"0x{g:04X}")
                    x.emit("key_share_group", sid, "client",
                           gi["name"] if gi else f"0x{g:04X}",
                           ev=_ev(cdir, sdir, True, off + i, 2,
                                  "ClientHello key_share 的 NamedGroup"))
                    if i + 4 + klen <= end:
                        _emit_kx_point_validity(x, sid, "client_key_share", gi["name"] if gi else None,
                                                body[i + 4:i + 4 + klen], cdir, sdir, True, off + i + 4,
                                                "ClientHello key_share")
                    i += 4 + klen
        # 闭世界结论的前提有两条：一是"扩展块完整可信"，二是**该剖面确实
        # 定义了这些扩展**。GB/T 38636-2020 不定义 Hello 扩展，在 TLCP 剖面
        # 上断言"EMS 缺失"既无依据也无意义——那会让每个国密会话都凭空
        # 挨一条 D09。闭世界假设的合法性依赖剖面，这是三值纪律的延伸。
        #
        # ⚠ 这里的三分支不可合并成 if/else。A-P0 把剖面门控加进 `if` 的条件
        # 后，`else` 就同时承接了"长度不自洽"和"该剖面没有扩展"两种情形，
        # 于是每个 TLCP 会话都凭空得到一条 `ext_list_incomplete` → U06
        # "扩展块长度不自洽"。那是把 **不适用** 说成了 **不可判定**，
        # 恰恰是本项目反复强调要分开的两件事。
        if not ch.get("ext_complete", True):
            x.emit("ext_list_incomplete", sid, "client")
            x.notes.append("ClientHello 扩展块长度不自洽，"
                           "已放弃对'扩展缺失'的闭世界判定（避免假阳性）")
        elif family == "tls":
            for nm in ("extended_master_secret", "renegotiation_info",
                       "supported_versions", "session_ticket", "encrypt_then_mac"):
                if nm not in present:
                    x.emit("ext_absent", sid, "client", nm)
            # RFC 5746 §3.4：客户端也可用 SCSV 指示重协商能力
            if 0x00FF in ch["cipher_suites"]:
                x.emit("ext_present", sid, "client", "renegotiation_info_scsv")
        else:
            # 扩展块完整（此剖面下就是"没有扩展块"），但该剖面不定义这些扩展。
            # 不发闭世界事实，也不发不可判定——依赖它们的 D09/D11 本身已按
            # 剖面门控，不存在"因为缺事实而被当成阴性"的风险。
            x.notes.append(f"剖面 {profile} 不定义 Hello 扩展，"
                           f"'某扩展缺失'一类闭世界判定在此不适用（非不可判定）")

    # ---------------- ServerHello
    tls13 = False
    if sh:
        nver, how, noff, violations = T.negotiated_version(ch, sh)
        for v in violations:
            x.emit("protocol_violation", sid, "rfc9846_4.3.1", v,
                   ev=_ev(cdir, sdir, False, sh["legacy_version_off"], 2,
                          "ServerHello.legacy_version"))
            x.notes.append(f"协议违规：{v}")
        vn = T.vname(nver)
        # 剖面分流判定 legacy_version 不可信时（与记录层版本、套件剖面矛盾），
        # 回落到记录层版本，并把证据指向真正支撑结论的那两个字节。
        # 不这样做，向 TLS 1.0 会话注入 2 字节 0x0101 就能让 D01 静默消失——
        # 这与 RFC 9846 §4.3.1 的 supported_versions 注入是同一种规避。
        if prof["version_override"] is not None:
            nver = prof["version_override"]
            vn = T.vname(nver)
            how = "记录层版本（ServerHello.legacy_version 与之矛盾，不予采信）"
            _rec = next((r for r in sside.records if r.ctype == T.CT_HANDSHAKE), None)
            if _rec is not None:
                noff = _rec.stream_off + 1        # 记录头第 2-3 字节即版本
        tls13 = (vn == "TLS1.3")
        x.emit("negotiated_version", sid, vn, VERSION_RANK.get(vn, 0),
               ev=_ev(cdir, sdir, False, noff, 2, f"协商版本（{how}）"))
        x.summary["negotiated_version"] = vn

        code = f"0x{sh['cipher_suite']:04X}"
        info = suites.get(code, {})
        x.emit("negotiated_suite", sid, code,
               info.get("iana_name", f"UNKNOWN_{code}"),
               ev=_ev(cdir, sdir, False, sh["cipher_suite_off"], 2,
                      "ServerHello 协商套件"))
        x.summary["negotiated_suite"] = info.get("iana_name", code)
        if info:
            _emit_suite(x, code, info)

        x.emit("compression_negotiated", sid, sh["compression_method"],
               ev=_ev(cdir, sdir, False, sh["compression_off"], 1,
                      "ServerHello 压缩方法"))

        # RFC 9846 §4.2.3 降级保护哨兵
        suffix = sh["random"][24:32]
        sent_ev = _ev(cdir, sdir, False, sh["random_off"] + 24, 8,
                      "ServerHello.random 末 8 字节")
        x.emit("server_random", sid, sh["random"].hex().upper(),
               ev=_ev(cdir, sdir, False, sh["random_off"], 32,
                      "ServerHello.random（32 字节）"))
        x.summary["server_random"] = sh["random"].hex().upper()
        x.emit("server_random_suffix", sid, suffix.hex().upper(), ev=sent_ev)
        if suffix == T.DOWNGRADE_SENTINEL_12:
            x.emit("downgrade_sentinel", sid, "TLS1.2",
                   ev=dict(sent_ev, label="RFC 9846 §4.2.3 降级哨兵 DOWNGRD\\x01"))
        elif suffix == T.DOWNGRADE_SENTINEL_11:
            x.emit("downgrade_sentinel", sid, "TLS1.1",
                   ev=dict(sent_ev, label="RFC 9846 §4.2.3 降级哨兵 DOWNGRD\\x00"))

        # RFC 5077 §5.2 会话票据保护（计划 A：CVE-2020-13777）。只看 TLS 1.2：
        # 1.2 的 NewSessionTicket(4) 在服务端 CCS 之前、明文；1.3 的在加密之后，此处看不到。
        if vn == "TLS1.2":
            from . import tlsticket as TK
            for m in sside.messages:
                if m.msg_type != 4:
                    continue
                tk, toff = TK.parse_new_session_ticket(m.body)
                if tk is None or len(tk) == 0:
                    continue                  # 空票据 = 服务端声明不发票据（RFC 5077 §3.3），无可核验
                verdict, fmt, detail = TK.zero_key_verdict(tk)
                x.emit("session_ticket_key", sid, verdict, fmt or "-", detail,
                       ev=_ev(cdir, sdir, False, sside.to_stream(m.buf_off + 4 + toff), len(tk),
                              "NewSessionTicket.ticket"))
                break

        spresent = set()
        for et, body, off in sh["extensions"]:
            nm = ext_names.get(f"0x{et:04X}", f"ext_0x{et:04X}")
            spresent.add(nm)
            x.emit("ext_present", sid, "server", nm,
                   ev=_ev(cdir, sdir, False, off, len(body), f"ServerHello 扩展 {nm}"))
            if et == 0x0033 and len(body) >= 2:      # key_share
                g = struct.unpack("!H", body[0:2])[0]
                gi = groups.get(f"0x{g:04X}")
                x.emit("negotiated_group", sid, gi["name"] if gi else f"0x{g:04X}",
                       gi["bits"] if gi else 0,
                       ev=_ev(cdir, sdir, False, off, 2, "ServerHello key_share 群"))
                if len(body) >= 4:
                    klen = struct.unpack("!H", body[2:4])[0]
                    if 4 + klen <= len(body):
                        _emit_kx_point_validity(x, sid, "server_key_share", gi["name"] if gi else None,
                                                body[4:4 + klen], cdir, sdir, False, off + 4, "ServerHello key_share")
        if not sh.get("ext_complete", True):        # 同客户端侧的三分支
            x.emit("ext_list_incomplete", sid, "server")
        elif family == "tls":
            for nm in ("extended_master_secret", "renegotiation_info"):
                if nm not in spresent:
                    x.emit("ext_absent", sid, "server", nm)

    # ---------------- ServerKeyExchange：按协商套件的 kx 分派
    kx = (suites.get(f"0x{sh['cipher_suite']:04X}", {}).get("kx", "")
          if sh else "")
    if kx:
        # 密钥交换分支。刻意直接取自参数封闭集的 kx 字段而不另做归一化：
        # 规则要按分支门控适用域（ECC/ECDHE 要双证书、RSA 静态传输要
        # keyEncipherment），而分支名一旦在抽取层被"整理"过，规则里写的
        # 字面量就与封闭集里的取值脱钩，后续加套件时会静默失配。
        x.emit("kx_branch", sid, kx.upper(),
               ev=_ev(cdir, sdir, False, sh["cipher_suite_off"], 2,
                      f"协商套件的密钥交换分支（kx={kx}）"))
    for m in sside.messages:
        if m.msg_type != T.HS_SERVER_KEY_EXCHANGE:
            continue
        b = m.body
        ku = kx.upper()
        if ku.startswith("ECDH") and len(b) >= 3 and b[0] == 3:
            g = struct.unpack("!H", b[1:3])[0]
            gi = groups.get(f"0x{g:04X}")
            x.emit("negotiated_group", sid, gi["name"] if gi else f"0x{g:04X}",
                   gi["bits"] if gi else 0,
                   ev=_ev(cdir, sdir, False,
                          sside.to_stream(m.buf_off + 4 + 1), 2,
                          "ServerKeyExchange 命名群"))
            if family == "tls" and len(b) >= 4 and 4 + b[3] <= len(b):
                _emit_kx_point_validity(x, sid, "server_key_exchange", gi["name"] if gi else None,
                                        b[4:4 + b[3]], cdir, sdir, False, sside.to_stream(m.buf_off + 4 + 4),
                                        "TLS 1.2 ServerKeyExchange")
        elif ku.startswith("DH") and len(b) >= 2:
            # 经典 DHE：以 dh_p 的 2 字节长度开头。不按 kx 分派就会把它
            # 误解成 named_curve，进而发出伪造的群事实（Logjam 类弱 DH 反而漏掉）
            plen = struct.unpack("!H", b[0:2])[0]
            if 0 < plen <= len(b) - 2:
                bits = plen * 8
                # FFDHE 的"安全强度"按 NIST SP 800-57 粗略折算
                strength = {1024: 80, 2048: 112, 3072: 128, 4096: 152,
                            6144: 176, 8192: 200}.get(bits, max(56, bits // 10))
                x.emit("negotiated_group", sid, f"ffdhe-custom-{bits}", strength,
                       ev=_ev(cdir, sdir, False,
                              sside.to_stream(m.buf_off + 4), 2,
                              f"ServerKeyExchange dh_p 长度 {plen} 字节"))
        elif ku:
            x.emit("observed", sid, "kx_group", "no")

        # TLCP 专用：解析 SKE 内部结构（GB/T 38636-2020 §6.4.5.4）
        if family == "tlcp" and ku in ("ECDHE", "IBSDH", "ECC", "RSA"):
            try:
                ske = T.parse_tlcp_ske(m, sside, ku)
                if ku in ("ECDHE", "IBSDH"):
                    # 发出命名曲线，供 G12 检查
                    curve_name = (groups.get(f"0x{ske['named_curve']:04X}", {}).get("name")
                                  or f"0x{ske['named_curve']:04X}")
                    x.emit("tlcp_ske_curve", sid, curve_name,
                           ev=_ev(cdir, sdir, False, ske["named_curve_off"], 2,
                                  "TLCP SKE 命名曲线"))
                    # 点长度作为结构完整性旁证
                    x.emit("tlcp_ske_point_len", sid, ske["point_len"],
                           ev=_ev(cdir, sdir, False, ske["point_off"] - 1, 1,
                                  f"TLCP SKE ECPoint 长度前缀（{ske['point_len']}）"))
                    # 点编码形式，供 G19/U22/V13 判定。证据指向**点本身**
                    # 而非长度前缀：判据看的是首字节与总长，两者都在点里。
                    enc = T.classify_ec_point(ske["point"])
                    x.emit("tlcp_point_encoding", sid, "server_key_exchange", enc,
                           ev=_ev(cdir, sdir, False, ske["point_off"],
                                  min(ske["point_len"], 8),
                                  f"TLCP SKE ECPoint 点编码：{enc}"
                                  f"（{ske['point_len']} 字节，首字节 "
                                  f"0x{ske['point'][0]:02X}）"
                                  if ske["point"] else "TLCP SKE ECPoint 为空"))
                    # 点的**数学**有效性，与上面的编码形式是两个正交属性：
                    # 改掉 X 的一个比特，编码形式分毫不变，点却已离开曲线。
                    # 不发这条事实的话，G19 的"编码合规"会被读成"点没问题"。
                    _v = EC.validate_point(curve_name, ske["point"])
                    x.emit("ec_point_validity", sid, "server_key_exchange",
                           _v["status"],
                           ev=_ev(cdir, sdir, False, ske["point_off"],
                                  min(ske["point_len"], 8),
                                  f"TLCP SKE ECPoint 曲线方程判定：{_v['detail']}"))
                    _emit_kx_weak_key(x, sid, "server_key_exchange", curve_name, ske["point"], _v["status"],
                                      _ev(cdir, sdir, False, ske["point_off"], min(ske["point_len"], 8),
                                          "TLCP SKE ECPoint"))
            except T.Malformed as e:
                x.emit("malformed", sid, "tlcp_ske", str(e))
                x.notes.append(f"TLCP ServerKeyExchange 解析失败：{e}")
        break

    # ---------------- ClientKeyExchange (TLCP only)
    if family == "tlcp" and kx:
        ku = kx.upper()
        for m in cside.messages:
            if m.msg_type != T.HS_CLIENT_KEY_EXCHANGE:
                continue
            x.emit("observed", sid, "client_key_exchange", "yes")
            try:
                cke = T.parse_tlcp_cke(m, cside, ku)
                x.emit("cke_layout", sid, ku, cke["layout"],
                       ev=_ev(cdir, sdir, True, cke["body_off"], cke["body_len"],
                              f"TLCP CKE 结构（{cke['layout']}）"))
                if ku == "ECC" and cke["layout"] == "u16_prefixed":
                    # 缺口 c（袁波 2025 表 1 第 2 行）：不需私钥，被动检查 SM2Cipher 结构与 C1 是否在曲线上
                    from . import hssig as HS
                    st, c1, why = HS.sm2cipher_check(cke["ciphertext"])
                    x.emit("cke_sm2cipher", sid, st, c1,
                           ev=_ev(cdir, sdir, True, cke["ciphertext_off"], len(cke["ciphertext"]),
                                  f"ECC CKE SM2Cipher：{why}；C1 {c1}"))
                if ku in ("ECDHE", "IBSDH") and cke["layout"] in ("u16_prefixed", "bare"):
                    # 发出命名曲线，供后续规则交叉核对
                    curve_name = (groups.get(f"0x{cke['named_curve']:04X}", {}).get("name")
                                  or f"0x{cke['named_curve']:04X}")
                    x.emit("tlcp_cke_curve", sid, curve_name,
                           ev=_ev(cdir, sdir, True, cke["named_curve_off"], 2,
                                  "TLCP CKE 命名曲线"))
                    _v = EC.validate_point(curve_name, cke["point"])
                    x.emit("ec_point_validity", sid, "client_key_exchange",
                           _v["status"],
                           ev=_ev(cdir, sdir, True, cke["point_off"],
                                  min(cke["point_len"], 8),
                                  f"TLCP CKE ECPoint 曲线方程判定：{_v['detail']}"))
                    _emit_kx_weak_key(x, sid, "client_key_exchange", curve_name, cke["point"], _v["status"],
                                      _ev(cdir, sdir, True, cke["point_off"], min(cke["point_len"], 8),
                                          "TLCP CKE ECPoint"))
                    enc = T.classify_ec_point(cke["point"])
                    x.emit("tlcp_point_encoding", sid, "client_key_exchange", enc,
                           ev=_ev(cdir, sdir, True, cke["point_off"],
                                  min(cke["point_len"], 8),
                                  f"TLCP CKE ECPoint 点编码：{enc}"
                                  f"（{cke['point_len']} 字节，首字节 "
                                  f"0x{cke['point'][0]:02X}）"
                                  if cke["point"] else "TLCP CKE ECPoint 为空"))
            except T.Malformed as e:
                x.emit("malformed", sid, "tlcp_cke", str(e))
                x.notes.append(f"TLCP ClientKeyExchange 解析失败：{e}")
            break
    else:
        # 非 TLCP 或无协商套件时，只记录观测状态
        found_cke = any(m.msg_type == T.HS_CLIENT_KEY_EXCHANGE for m in cside.messages)
        x.emit("observed", sid, "client_key_exchange", "yes" if found_cke else "no")
        # TLS 1.2 ECDHE 的 CKE：ClientECDiffieHellmanPublic = [len u8][ECPoint]（RFC 8422 §5.7），群沿用 SKE 的
        if family == "tls" and kx and kx.upper().startswith("ECDH"):
            ske_group = next((m_ for m_ in sside.messages if m_.msg_type == T.HS_SERVER_KEY_EXCHANGE), None)
            if ske_group is not None and len(ske_group.body) >= 3 and ske_group.body[0] == 3:
                gname = (groups.get(f"0x{struct.unpack('!H', ske_group.body[1:3])[0]:04X}") or {}).get("name")
                for m_ in cside.messages:
                    if m_.msg_type == T.HS_CLIENT_KEY_EXCHANGE and m_.body and 1 + m_.body[0] <= len(m_.body):
                        _emit_kx_point_validity(x, sid, "client_key_exchange", gname, m_.body[1:1 + m_.body[0]],
                                                cdir, sdir, True, cside.to_stream(m_.buf_off + 4 + 1),
                                                "TLS 1.2 ClientKeyExchange")
                        break

    # ---------------- Certificate
    chain, cert_err = [], None
    for m in sside.messages:
        if m.msg_type == T.HS_CERTIFICATE:
            try:
                chain = T.parse_certificate(m, sside, tls13)
            except T.Malformed as e:
                cert_err = str(e)
            break

    # ---------------- TLCP 握手签名验签（GB/T 38636 §6.4.5.4 / §6.4.5.9；袁波 2025 表 1 第 1、4 行）
    # 每会话每槽位至多一条 hs_sig 事实（互斥性证明的函数依赖前提，见 tools/formal/fd_assumptions.py）
    if family == "tlcp" and kx and ch and sh and chain:
        from . import hssig as HS
        ku = kx.upper()
        certs = [der for der, _ in chain]
        ske_m = next((m for m in sside.messages if m.msg_type == T.HS_SERVER_KEY_EXCHANGE), None)
        if ske_m is not None and ku in ("ECC", "ECDHE"):
            try:
                ske = T.parse_tlcp_ske(ske_m, sside, ku)
                v, why = HS.check_ske(ch["random"], sh["random"], ku, ske, ske_m.body, certs)
                x.emit("hs_sig", sid, "server_key_exchange", v,
                       ev=_ev(cdir, sdir, False, ske["sig_off"], ske["sig_len"], f"SKE 签名：{why}"))
                sv, swhy = HS.sig_structure(ske["sig"])
                x.emit("hs_sig_struct", sid, "server_key_exchange", sv,
                       ev=_ev(cdir, sdir, False, ske["sig_off"], ske["sig_len"], f"SKE 签名结构：{swhy}"))
            except T.Malformed:
                pass                              # SKE 结构错已由上方 malformed 事实报出
        ccert_m = next((m for m in cside.messages if m.msg_type == T.HS_CERTIFICATE), None)
        try:
            ccerts = [der for der, _ in T.parse_certificate(ccert_m, cside, False)] if ccert_m else []
        except T.Malformed:
            ccerts = []
        r = HS.check_cv(cside.messages, sside.messages, ccerts)
        if r is not None:
            cv_m = next(m for m in cside.messages if m.msg_type == 15)
            x.emit("hs_sig", sid, "certificate_verify", r[0],
                   ev=_ev(cdir, sdir, True, cside.to_stream(cv_m.buf_off + 4), len(cv_m.body),
                          f"CertificateVerify 签名：{r[1]}"))
            n_cv = int.from_bytes(cv_m.body[:2], "big")
            sv, swhy = HS.sig_structure(cv_m.body[2:2 + n_cv])
            x.emit("hs_sig_struct", sid, "certificate_verify", sv,
                   ev=_ev(cdir, sdir, True, cside.to_stream(cv_m.buf_off + 6), n_cv,
                          f"CertificateVerify 签名结构：{swhy}"))

    anon = bool(sh) and suites.get(f"0x{sh['cipher_suite']:04X}",
                                   {}).get("anonymous")
    cert_summ = []
    for idx, (der, off) in enumerate(chain):
        try:
            cf = cert_facts(der, idx, capture_time, family)
        except Exception as e:
            x.emit("cert_unparsable", sid, idx, type(e).__name__)
            x.notes.append(f"证书 #{idx} 解析失败：{e}")
            continue
        fp = cf["fp"]
        ev = _ev(cdir, sdir, False, off, len(der), f"证书链第 {idx} 张（DER）")

        def cev(rel_off: int, rel_len: int, label: str):
            """指向证书 DER 内某个字段的字节证据。

            纪律 5：证据要指向**真正支撑结论的那几个字节**，不是证书起点。
            rel_off 由 certder 给出（相对 DER 起点），加上证书在流中的起始
            偏移即为流内绝对偏移，再由 _ev 换算到帧与文件偏移。
            """
            return _ev(cdir, sdir, False, off + rel_off, rel_len, label)

        x.emit("cert", sid, idx, fp, cf["role"], ev=ev)
        x.emit("cert_sig_hash", fp, cf["sig_hash"], ev=ev)
        x.emit("cert_pubkey", fp, cf["key_type"], cf["key_bits"], ev=ev)
        x.emit("cert_time_status", fp, cf["time_status"], ev=ev)
        x.emit("cert_validity_days", fp, cf["validity_days"], ev=ev)
        x.emit("cert_not_before_epoch", fp, cf["not_before_epoch"], ev=ev)
        x.emit("cert_self_issued", fp, 1 if cf["self_issued"] else 0, ev=ev)
        x.emit("cert_ca_flag", fp, 1 if cf["ca_flag"] else 0, ev=ev)
        x.emit("cert_cn", fp, cf["cn"], ev=ev)
        x.emit("cert_issuer", fp, cf["issuer"], ev=ev)
        x.emit("cert_san_ext", fp, 1 if cf["san_ext"] else 0, ev=ev)

        # ---- DER 回退解析带来的字节级事实
        di = cf["der"]
        if di is None:
            # 能被 cryptography 加载、却过不了自写 DER 解析，说明两个解析器
            # 对同一段字节的理解不一致。这种分歧本身就是要报出来的信息，
            # 不能默默走过去——它正是"解析器差异型"缺陷的信号。
            x.emit("cert_der_unparsable", sid, fp, cf["der_err"], ev=ev)
            x.notes.append(f"证书 #{idx} 的 DER 结构解析失败：{cf['der_err']}"
                           f"（名称/有效期等字段仍可用）")
        else:
            x.emit("cert_key_oid", fp, cf["key_oid"], cf["key_param_oid"],
                   ev=cev(di["spki_alg_off"],
                          max(di["spki_param_off"] + di["spki_param_len"]
                              - di["spki_alg_off"], di["spki_alg_len"]),
                          "SubjectPublicKeyInfo 的 AlgorithmIdentifier"))
            x.emit("cert_sig_oid", fp, cf["sig_oid"], cf["tbs_sig_oid"],
                   ev=cev(di["sig_alg_off"], di["sig_alg_len"],
                          "外层 signatureAlgorithm.algorithm"))
            x.emit("cert_spki_form", fp, cf["spki_form"],
                   ev=cev(di["spki_alg_off"], di["spki_alg_len"],
                          f"SPKI 编码形式判定依据（algorithm={cf['key_oid']}）"))
            x.emit("cert_spki_hash", fp, cf["spki_hash"],
                   ev=cev(di["spki_off"], di["spki_len"],
                          "SubjectPublicKeyInfo 全字节（密钥对分离判定依据）"))
            if cf["key_anomaly"]:
                x.emit("cert_key_anomaly", fp, cf["key_anomaly"],
                       ev=cev(di["pubkey_point_off"], di["pubkey_point_len"],
                              "subjectPublicKey 公钥点"))
            # 证书公钥点的曲线方程判定。**无条件发**（含 undecidable），
            # 不像 cert_key_anomaly 那样"有异常才发"：
            # 下游 G21 的阴性子句需要 on_curve 这个积极事实才能点亮，
            # 只在异常时发会让阴性规则永远等不到前提。
            x.emit("cert_point_validity", fp, cf["point_validity"] or "undecidable",
                   ev=cev(di["pubkey_point_off"], di["pubkey_point_len"],
                          f"公钥点曲线方程判定：{cf['point_validity_detail']}"))
            # 小标量私钥（R92，2026-11-04）：只在点已判 on_curve 时发（weak_key 非空）。
            if cf["weak_key"]:
                x.emit("cert_weak_key", fp, cf["weak_key"],
                       ev=cev(di["pubkey_point_off"], di["pubkey_point_len"],
                              f"公钥点小标量私钥判定：{cf['weak_key_detail']}"))

            kue = di["extensions"].get(CD.OID_KEY_USAGE)
            x.emit("cert_key_usage_ext", fp, 1 if cf["ku_ext"] else 0,
                   ev=cev(kue["ext_off"], kue["ext_len"], "KeyUsage 扩展")
                   if kue else ev)
            for b in cf["ku_bits"]:
                x.emit("cert_key_usage", fp, b,
                       ev=cev(kue["off"], kue["len"], f"KeyUsage 置位 {b}"))
            ekue = di["extensions"].get(CD.OID_EXT_KEY_USAGE)
            x.emit("cert_eku_ext", fp, 1 if cf["eku_ext"] else 0,
                   ev=cev(ekue["ext_off"], ekue["ext_len"], "ExtendedKeyUsage 扩展")
                   if ekue else ev)
            for u in cf["eku"]:
                x.emit("cert_eku", fp, u,
                       ev=cev(ekue["off"], ekue["len"], f"ExtendedKeyUsage 含 {u}"))
            # 扩展存在但值畸形：上面已把 *_ext 降为 0，若就此打住，下游规则
            # 会以为"这张证书根本没有该扩展"——那是把不可判定读成了不适用。
            # 复用 cert_der_unparsable 把分歧显式化，由 U18 落为不可判定。
            for msg in cf["ext_errs"]:
                x.emit("cert_der_unparsable", sid, fp, msg, ev=ev)
                x.notes.append(f"证书 #{idx}：{msg}")

        for s in cf["sans"]:
            x.emit("cert_san", fp, s, ev=ev)
            prob = name_syntax_problem(s)
            if prob:
                x.emit("cert_name_syntax_invalid", fp, s, prob, ev=ev)
            scope, why = wildcard_scope(s)
            if scope != "normal":
                x.emit("cert_wildcard_scope", fp, s, scope, ev=ev)
                x.notes.append(f"通配符 {s}：{why}")
        for s in cf["sans_ip"]:
            x.emit("cert_san_ip", fp, s, ev=ev)

        # RFC 9525 名称匹配：确定性算法，预计算为事实（并携带双向证据）
        sni = x.summary.get("sni")
        if cf["role"] == "leaf" and sni:
            sni_ev = next((f[2] for f in x.facts if f[0] == "sni"), ev)
            match_ev = dict(sni_ev or ev)
            matched = [s for s in cf["sans"] if dns_match(s, sni)]
            if matched:
                match_ev["label"] = (f"SNI `{sni}` 被 SAN 条目 `{matched[0]}` 匹配"
                                     f"（RFC 9525 §6.3）")
                x.emit("name_match", sid, fp, "match", matched[0], ev=match_ev)
            elif not cf["san_ext"] and dns_match(cf["cn"], sni):
                match_ev["label"] = (f"SNI `{sni}` 仅能由 Subject CN `{cf['cn']}` "
                                     f"匹配（CN 回退已被 RFC 9525 废止）")
                x.emit("name_match", sid, fp, "cn_fallback", cf["cn"], ev=match_ev)
            else:
                match_ev["label"] = (f"SNI `{sni}` 不被任何 SAN 条目匹配"
                                     f"（SAN={cf['sans'] or '空'}）")
                x.emit("name_match", sid, fp, "mismatch", sni, ev=match_ev)
        cf["evidence"] = ev
        # 签名值字节证据：只有 DER 回退解析成功时才有精确偏移可指。
        # 只在证书解析出的证据里留痕，不在这里决定要不要跑预言机——
        # 那是链构建完之后的事（见下方"证书签名验签预言机"小节），
        # 这里只是不想在那边重新解析一遍 DER 才能拿到 sigval_off/len。
        if di is not None:
            cf["sigval_evidence"] = cev(di["sigval_off"], di["sigval_len"],
                                        "证书签名值（预言机验签对象）")
        # DER 解析的原始结构（含 bytes 型公钥点）只在本循环内用于定位偏移，
        # 不能进 summary——summary 要序列化成 JSON 供报告层与界面层消费。
        cf.pop("der", None)
        cert_summ.append(cf)

    # observed=yes 必须以"至少一张证书解析成功"为条件。
    # 否则证书解析失败时 C 组规则会真空通过，被计为"未见异常"——
    # 这正是本项目最想避免的失真。
    if cert_summ:
        x.emit("observed", sid, "certificate_chain", "yes")
    else:
        x.emit("observed", sid, "certificate_chain", "no")
        if anon:
            x.emit("cert_not_applicable", sid, "匿名密钥交换套件按定义不发送证书")
        elif cert_err:
            x.emit("cert_unparsable", sid, -1, cert_err)
            x.notes.append(f"Certificate 消息结构异常：{cert_err}")
        elif tls13:
            x.notes.append("TLS 1.3 握手加密，证书不可观测"
                           "（证书类规则判为不可判定，不作阴性结论）")
        else:
            x.notes.append("未观测到 Certificate 消息")

    # ---------------- 证书签名验签预言机（可插拔，默认不跑）
    #
    # 只有调用方在本进程里显式 `oracle_registry.register(...)` 过某个后端，
    # `available_oracles()` 才会非空——不注册任何后端时这段代码存在但从不
    # 发起网络调用，"分析侧零外部依赖"这条纪律对不启用预言机的用户完全
    # 不受影响。设计记录见 docs/oracle-integration-design.md。
    #
    # ⚠ 2026-09-28 当天第二次改动：第一版只验 `chain[0]`（签名证书），
    # 漏了加密证书——用户当面问"是否支持 TLCP 双证书验证"才发现。
    # TLCP 的 Certificate 消息按位置放的是 [签名证书, 加密证书]（GB/T
    # 38636-2020 §6.4.5.3），两者是**同一张 CA 签出的兄弟证书**，互相谁也
    # 不签谁；只有当链里额外带了 CA 自己的证书（本项目 gs 系列合成样本的
    # 三证书布局）时，才有真正的签发者证书可验。现在对链里**每一张非 CA
    # 证书**（`ca_flag` 为假，即签名证书与加密证书都算）各自独立地按
    # `subject == 该证书的 issuer` 在其余证书里找签发者，找到就各自验一次，
    # 不再假设"只有下标 0 需要验"。找不到就不发起调用，等价于该证书没有
    # 可判定的签发关系——这是实测 gs08/gm19 两种链布局后确认的：前者是
    # [sign, enc, ca]，两张非 CA 证书都能各自找到 ca 这张签发者；后者是
    # [sign, enc]（不含 CA），两张都找不到，本就没有可验的对象。
    if oracle_registry.available_oracles() and len(chain) >= 2:
        oracles = oracle_registry.available_oracles()
        for cf in cert_summ:
            if cf["ca_flag"]:
                continue                    # CA 自己的（通常自签）证书不在本轮范围内
            issuer_cf = next((c2 for c2 in cert_summ
                              if c2["index"] != cf["index"]
                              and c2["subject"] == cf["issuer"]),
                             None)
            if issuer_cf is None:
                continue
            der = chain[cf["index"]][0]
            issuer_der = chain[issuer_cf["index"]][0]
            sig_ev = cf.get("sigval_evidence") or cf["evidence"]
            for oc in oracles:
                r = oc.verify_cert_signature(der, issuer_der)
                x.emit("cert_sig_oracle", sid, cf["index"], oc.name,
                       r.verdict.value, r.assumed_signer_id or "",
                       r.caveat or "", ev=sig_ev)

    # ---------------- 证书路径验证 + 吊销查询（2026-09-29，cryptoimpl.pki）
    # 对每张终端实体证书（TLS 的 idx0；TLCP 的签名证书与加密证书）各自：
    # 构建到信任锚的路径并校验（RFC 5280 §6.1 子集，时刻取采集时刻），再查吊销状态。
    # 信任锚、CRL 目录、URL 映射、是否联网由 cryptoimpl.pki.trust.CONFIG 给出。
    if chain and cert_summ:
        _pki_facts(x, sid, chain, cert_summ, sside, capture_time, cdir, sdir)

    # ---------------- TLCP 双证书角色
    # 按 GB/T 38636-2020 §6.4.5.3，Certificate 消息里第一张是签名证书、
    # 第二张是加密证书，角色**由位置确定**。该证书的 KeyUsage 是否与这个
    # 位置相称，是 G04/G05 要判的事，不能在抽取层就替规则下结论——
    # 否则"按 KeyUsage 推角色、再用角色查 KeyUsage"会转成一个循环论证，
    # 任何样本都不可能违规。
    if family == "tlcp":
        for cf in cert_summ:
            # ca_flag 为真的证书不给用途角色：它是链上的 CA，不是双证书里的
            # 任何一张。不加这个守卫，`[签名证书, CA 证书]` 这种合法链会让
            # CA 证书被当成"加密证书"而挨一条 G05。
            if cf["ca_flag"]:
                continue
            role = {0: "sign", 1: "enc"}.get(cf["index"], "chain")
            x.emit("tlcp_cert_role", sid, cf["fp"], role, ev=cf["evidence"])
        x.emit("observed", sid, "cert_roles",
               "yes" if any(not c["ca_flag"] for c in cert_summ) else "no")

    x.summary["certs"] = cert_summ
    x.summary["notes"] = x.notes

    # 数值 → 字符串的维度表。规则要在 number 上比阈值，又要把数值放进
    # symbol 类型的结论字段，中间需要一次显式转换；用维度表连接可以让
    # 自研引擎与 Soufflé 跑完全相同的规则文本。
    nums = {v for _rel, tup, _ev in x.facts for v in tup if isinstance(v, int)}
    for n in sorted(nums):
        x.emit("num_label", n, str(n))
    return x


def _emit_suite(x: Extraction, code: str, info: dict) -> None:
    anon = 1 if (info.get("anonymous") or
                 str(info.get("au", "")).upper() in ("NONE", "NULL")) else 0
    x.emit("suite", code, info["iana_name"], info["kx"], info["au"],
           info["enc_algo"], info["enc_bits"], info["enc_mode"], info["mac"],
           1 if info["aead"] else 0, 1 if info["pfs"] else 0, anon)
    x.emit("suite_profile", code, info.get("profile", "tls"))
