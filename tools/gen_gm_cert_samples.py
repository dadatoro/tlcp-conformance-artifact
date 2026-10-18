#!/usr/bin/env python3
"""gen_gm_cert_samples.py — 合成 TLCP 证书层样本（A-P1）。

为什么是"合成"而不是真实握手
------------------------------
本项目的基准纪律是"样本来自真实密码库的真实握手"（见 gen_samples.py 的
方法学说明）。TLCP 握手要 Tongsuo，属 A-P2；但证书层（G04–G10、G17）的
判定**只依赖 Certificate 消息里的 DER 字节**，与握手的密码学过程无关。
所以这里走一条折中路线，并把折中的边界划得很清楚：

  * **证书是真的**：由 stock OpenSSL 以真实 SM2 密钥签发，不是伪造 DER。
    §1.3 的实测结论使这一步不需要 Tongsuo——SM2 曲线、SM3、SM2-with-SM3
    签名 OpenSSL 3.0 全都支持。
  * **握手报文是合成的**：ClientHello / ServerHello / Certificate /
    ServerHelloDone 按 GB/T 38636-2020 的线上语法手工拼装。
  * **样本 ID 一律以 `gs` 开头**（gm-synthetic），与真实握手样本 `gm01–gm17`
    在文件名、报告、统计口径上都能一眼区分。ground_truth 的 `_provenance`
    里 `method` 写明 synthetic_handshake。

这条边界必须显式，理由与"stock OpenSSL 签的 SM2 证书会污染 G10 标签"
是同一条：**生成工具的实现选择会污染标签，必须写出来而不是默认它无害。**
A-P2 拿到 Tongsuo 后，这批样本应被真实握手取代，合成版降级为回归夹具。

每个样本各自签发独立的 CA 与证书
--------------------------------
否则 X01（同一证书出现在多个端点）与 X02（签发者波及面）会被基准自身的
构造方式触发。这是既有基准已经踩过的坑，此处一并遵守。
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptoimpl.pcapio import PcapWriter            # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(SAMPLES, "pki_gm")

# 是否强制重新生成密钥（默认复用，见 gen_key 的说明）。由 main() 按命令行置位。
REGEN_KEYS = False

# GB/T 38636-2020 的版本号与本次使用的套件
TLCP_VERSION = 0x0101
SUITE_ECC_SM4_GCM_SM3 = 0xE053          # ECC 分支，AEAD，无前向保密
SUITE_ECC_SM4_CBC_SM3 = 0xE013
SUITE_RSA_SM4_GCM_SM3 = 0xE059          # RSA 分支——kx 字段恰为 "RSA"，与 TLS 同名

CT_HANDSHAKE = 0x16
HS_CLIENT_HELLO, HS_SERVER_HELLO = 1, 2
HS_CERTIFICATE, HS_SERVER_HELLO_DONE = 11, 14


# ------------------------------------------------------------ 证书签发
def _run(args: list, **kw) -> None:
    r = subprocess.run(args, capture_output=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])}… 失败：\n"
                           f"{r.stderr.decode(errors='replace')[-600:]}")


def gen_key(path: str, kind: str) -> None:
    """生成密钥。

    `kind` 的两个取值对应本次实测出的**两种 SPKI 编码**，这是 G10 的判据：

      ``sm2_ec``  ``genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2``
                  → 证书内 SPKI 为 {id-ecPublicKey, sm2p256v1}，符合 GM/T 0015
      ``sm2_alg`` ``genpkey -algorithm SM2``
                  → 证书内 SPKI 为 {sm2, sm2}，触发 G10

    ⚠ 这与早前"stock OpenSSL 签发的 SM2 证书必触发 G10"的判断不同：
    编码形式由**密钥生成方式**决定，不是 `req -x509 -sm3` 必然改写。
    另注意 `openssl x509 -text` 打印的 Public Key Algorithm 经 EVP 重新
    编码后显示，对两种形式没有区分度——核对必须直接对 DER 做 asn1parse。

    **密钥已存在则复用，不重新生成**（2026-09-26 补）。原先每次跑都换新密钥，
    于是重新生成一次样本，全部 gs* 证书的**公钥**就变一遍，SPKI 哈希、
    G06（密钥对未分离）一类以公钥为主键的断言随之全部位移。
    复用密钥后这些都稳住了。

    ⚠ **但这不等于证书 DER 幂等**：`openssl req -x509` 每次生成随机序列号，
    notBefore 又取当前时刻，所以证书指纹仍会变。已实测确认（连跑两次，
    finding 有 40 条元组位移，全部是同一批 (会话, 规则) 只换了指纹）。
    不再往下修的理由是：真正幂等要连证书一起复用，而那会带来一个**更坏**的
    静默失效——改了 EXT_SIGN 之类的证书策略却不生效，门禁还在旧证书上全绿。
    两害相权，选"指纹会变但改动一定生效"，并让 `regress.py` 自己把
    "仅指纹位移"与"行为变化"区分开来报告（见该脚本的 classify_drift）。
    要换密钥请显式传 `--regen-keys`。
    """
    if os.path.exists(path) and not REGEN_KEYS:
        return
    if kind == "sm2_ec":
        _run(["openssl", "genpkey", "-algorithm", "EC",
              "-pkeyopt", "ec_paramgen_curve:SM2", "-out", path])
    elif kind == "sm2_alg":
        _run(["openssl", "genpkey", "-algorithm", "SM2", "-out", path])
    elif kind == "p256":
        _run(["openssl", "genpkey", "-algorithm", "EC",
              "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path])
    else:
        raise ValueError(kind)


# 按 GM/T 0015-2023 表 C.3 逐位置位：签名证书要 digitalSignature **与**
# nonRepudiation 两位，其余用途位清零，KeyUsage 标记为关键。
# 原先只写 digitalSignature 是照着未核对的假设来的，核对原文后补上。
EXT_SIGN = ("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,nonRepudiation\n")
# 按 GM/T 0015-2023 表 C.4：三位全置（不是"任一"），签名类位清零。
EXT_ENC = ("basicConstraints=critical,CA:FALSE\n"
           "keyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\n")
# 不带 KeyUsage：RFC 5280 下的语义是"用途不受限"，G04/G05 的闭世界前提不成立
EXT_NONE = "basicConstraints=critical,CA:FALSE\n"
# 带 EKU 但只有 clientAuth：用于验证 C13 的剖面门控确实在挡事
EXT_SIGN_EKU = (EXT_SIGN + "extendedKeyUsage=clientAuth\n")


def make_ca(tag: str, kind: str = "sm2_ec", digest: str = "-sm3") -> tuple:
    key = os.path.join(PKI, f"{tag}_ca.key")
    crt = os.path.join(PKI, f"{tag}_ca.crt")
    gen_key(key, kind)
    _run(["openssl", "req", "-x509", "-new", "-key", key, digest,
          "-days", "3650", "-subj", f"/C=CN/O=CryptoImpl-Bench GM Demo/CN={tag} GM Root CA",
          "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign",
          "-out", crt])
    return key, crt


def make_leaf(tag: str, name: str, ca: tuple, *, kind: str = "sm2_ec",
              ext: str = EXT_SIGN, csr_digest: str = "-sm3",
              ca_digest: str = "-sm3", key_path: str | None = None) -> str:
    """签发一张 CA 签名的端实体证书，返回证书 PEM 路径。

    **必须走 `req -x509 -CA`，不能走 `req -new` + `x509 -req` 的 CSR 两步法。**
    这是实跑才暴露的：CSR 里的 SPKI 是 {id-ecPublicKey, sm2p256v1}，但
    `openssl x509 -req` 会把它经 EVP 重新编码成 {sm2, sm2} 再写进证书，
    于是每一张 CA 签发的 SM2 证书都变成 G10 的阳性样本，阴性基线根本建不起来。
    OpenSSL 3.0 的 `req -x509 -CA` 直接从密钥出证书，不经这次重编码。

    （这同时修正了一条旧结论："stock OpenSSL 签发的 SM2 证书必触发 G10"
      只在 CSR 路径上成立，不是 OpenSSL 的固有行为。）

    两个摘要参数分开的原因：`csr_digest` 受**主体密钥**类型限制、
    `ca_digest` 受 **CA 密钥**类型限制。合成"SM2 公钥 + 非国密签名算法"
    这类样本必须能分别指定——那是 G07 与 G08 判据独立性的验证点。

    `key_path` 不为空时复用既有密钥——G06（签名/加密证书密钥对未分离）
    就靠它构造：用同一把私钥签出两张证书。
    """
    ca_key, ca_crt = ca
    key = key_path or os.path.join(PKI, f"{tag}_{name}.key")
    if key_path is None:
        gen_key(key, kind)
    crt = os.path.join(PKI, f"{tag}_{name}.crt")
    args = ["openssl", "req", "-x509", "-new", "-key", key, ca_digest,
            "-CA", ca_crt, "-CAkey", ca_key, "-days", "180",
            "-subj", f"/C=CN/O=CryptoImpl-Bench GM Demo/CN=gm-{tag}-{name}.example.com"]
    for line in ext.strip().split("\n"):
        args += ["-addext", line.strip()]
    args += ["-out", crt]
    _run(args)
    return crt


def der_of(pem_path: str) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as t:
        tmp = t.name
    try:
        _run(["openssl", "x509", "-in", pem_path, "-outform", "DER", "-out", tmp])
        return open(tmp, "rb").read()
    finally:
        os.unlink(tmp)


# --------------------------------------------------- TLCP 握手报文合成
def _hs(msg_type: int, body: bytes) -> bytes:
    return struct.pack("!BBH", msg_type, len(body) >> 16, len(body) & 0xFFFF) + body


def _rec(payload: bytes) -> bytes:
    """一条 TLCP 握手记录。记录层版本同为 0x0101——剖面分流的信号 S2
    取自承载 ServerHello 的记录头，服务端无兼容性顾虑，必为本协议版本。"""
    return struct.pack("!BHH", CT_HANDSHAKE, TLCP_VERSION, len(payload)) + payload


def client_hello(rnd: bytes, suites: list) -> bytes:
    """GB/T 38636-2020 的 ClientHello：**不带扩展块**。

    这不是偷懒——国标本身不定义 Hello 扩展，带扩展的才是 GM/T 0024-2023
    （剖面 tlcp_ext）。抽取层据此区分两个剖面，故这里必须如实地不写扩展。
    """
    b = struct.pack("!H", TLCP_VERSION) + rnd + b"\x00"
    b += struct.pack("!H", len(suites) * 2) + b"".join(
        struct.pack("!H", c) for c in suites)
    b += b"\x01\x00"                       # compression_methods: null
    return _hs(HS_CLIENT_HELLO, b)


def server_hello(rnd: bytes, suite: int) -> bytes:
    b = (struct.pack("!H", TLCP_VERSION) + rnd + b"\x00"
         + struct.pack("!H", suite) + b"\x00")
    return _hs(HS_SERVER_HELLO, b)


def certificate(ders: list) -> bytes:
    """Certificate 消息。顺序即 GB/T 38636-2020 §6.4.5.3 的角色顺序：
    第一张签名证书、第二张加密证书、其后为链证书。"""
    body = b""
    for d in ders:
        body += struct.pack("!I", len(d))[1:] + d
    return _hs(HS_CERTIFICATE, struct.pack("!I", len(body))[1:] + body)


def build_pcap(path: str, ders: list, *, suite: int, server_ip: str,
               c_rnd: bytes, s_rnd: bytes, ts: float) -> int:
    w = PcapWriter(path, server_ip=server_ip)
    w.ts = ts
    w.handshake_open()
    cli = _rec(client_hello(c_rnd, [suite, SUITE_ECC_SM4_CBC_SM3]))
    srv = _rec(server_hello(s_rnd, suite) + certificate(ders)
               + _hs(HS_SERVER_HELLO_DONE, b""))
    w.data(True, cli, ts + 0.001)
    w.data(False, srv, ts + 0.003)
    w.close()
    return len(cli) + len(srv)


# ------------------------------------------------------------ 字节注入
def patch(der: bytes, off: int, new: bytes) -> bytes:
    """定长就地替换。长度不变是刻意的约束：改长度会牵动外层所有 TLV 的
    长度字段，那就不再是"注入一个缺陷"而是造了一份新报文。"""
    assert off + len(new) <= len(der)
    return der[:off] + new + der[off + len(new):]


def replace_pubkey_point(der: bytes, new_point: bytes) -> bytes:
    """把证书 SPKI 里的公钥点换成 ``new_point``，并修正全部外层 TLV 长度。

    `patch()` 的定长约束在压缩点上走不通：未压缩点 65 字节、压缩点 33 字节，
    长度必然改变，BIT STRING → SubjectPublicKeyInfo → tbsCertificate →
    Certificate 四层的长度字段都要跟着改。这不是"定长注入"的偷懒版，
    而是**另一类注入**：gs08 注入的是"结构不变、首字节非法"，
    gs08b 注入的是"一个语法上完全自洽、只是采用了压缩编码的证书"——
    后者才是现实中会被某个库真的签出来的形态，也正因为自洽，
    任何靠"解析失败"来发现问题的工具都发现不了它。

    **签名因此失效**（tbs 字节变了），这与 gs08 同理：本方法不验签
    （U15 已显式声明这条边界），证书层判据只看 DER 结构。
    如果将来接入验签预言机，这两个样本都要重新签发而不是继续打补丁。

    实现上只改长度字段的**取值**，并断言长度字段的**字节数**不变——
    一旦某层跨过 127/255 边界导致头部长度变化，外层偏移会整体平移，
    那时必须重新签发而不是在这里悄悄补救，所以宁可让断言炸掉。
    """
    info = parse_for_point(der)
    old_len = info["pubkey_point_len"]
    delta = len(new_point) - old_len
    if delta == 0:
        return patch(der, info["pubkey_point_off"], new_point)

    from cryptoimpl import certder as CD

    # 自根向下找出所有包含公钥点的祖先 TLV（Certificate → tbs → … → BIT STRING）
    target = info["pubkey_point_off"]
    path, node = [], 0
    while True:
        tag, hdr, ln, voff, end = CD.read_tlv(der, node)
        if not (voff <= target < end):
            raise AssertionError(f"偏移 {node} 处的 TLV 不含公钥点")
        path.append((node, hdr, ln))
        if tag & 0x20 == 0:            # 基本型（BIT STRING）：到底了
            break
        nxt = None
        for ch in CD.children(der, voff, ln):
            if ch["voff"] <= target < ch["end"]:
                nxt = ch["off"]
                break
        if nxt is None:
            break
        node = nxt

    out = bytearray(der)
    # 从内到外改：先替换内容，再自内向外改长度，避免偏移在改的过程中漂移
    out[info["pubkey_point_off"]:info["pubkey_point_off"] + old_len] = new_point
    for off, hdr, ln in reversed(path):
        new_ln = ln + delta
        body = new_ln.to_bytes(max(1, (new_ln.bit_length() + 7) // 8), "big")
        enc = bytes([new_ln]) if new_ln < 0x80 else bytes([0x80 | len(body)]) + body
        assert len(enc) == hdr - 1, (
            f"偏移 {off} 处长度字段字节数由 {hdr - 1} 变为 {len(enc)}，"
            f"外层偏移会整体平移——此路不通，应重新签发证书")
        out[off + 1:off + hdr] = enc
    return bytes(out)


def parse_for_point(der: bytes) -> dict:
    from cryptoimpl import certder as CD
    return CD.parse_cert_der(der)


def compress_point(pt: bytes) -> bytes:
    """把未压缩点 ``04||X||Y`` 换算成 X9.62 压缩点 ``02/03||X``。

    首字节由 Y 的奇偶决定（Y 为偶 → 0x02，奇 → 0x03）。用真实的 Y 而不是
    随手写 0x02，是为了让样本**确实是同一个公钥的另一种合法编码**：
    它在 X9.62/RFC 5480 下完全合法，OpenSSL 能解回同一个点。
    不合规的只是"国密剖面要求未压缩形式"这一条。
    """
    assert len(pt) == 65 and pt[0] == 0x04, "只接受 65 字节未压缩点"
    return bytes([0x02 + (pt[64] & 1)]) + pt[1:33]


def main() -> int:
    global REGEN_KEYS
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--regen-keys", action="store_true",
                    help="强制重新生成 PKI 密钥（默认复用既有密钥，"
                         "以保证样本重新生成后结论元组幂等、回归比对有意义）")
    REGEN_KEYS = ap.parse_args().regen_keys
    if REGEN_KEYS:
        print("⚠ --regen-keys：将重新生成全部密钥，"
              "所有 gs* 证书指纹随之改变，回归基线需要重存")
    os.makedirs(PKI, exist_ok=True)
    from cryptoimpl import certder as CD

    # 采集时刻必须落在**证书签发之后**。证书有效期以采集时刻为基准判定
    # （facts.py 的 capture_time），这一点两个方向都踩过：
    #   · 写死一个过去的时间戳 → 刚签发的证书全落进 not_yet_valid；
    #   · 统一减去两小时 → 同样早于签发时刻，还是 not_yet_valid。
    # 正解是每个样本在自己的证书签好之后取当时的 time.time() 再留一点余量
    # （openssl 的 notBefore 截断到秒，且是脚本运行中的"现在"）。
    # 固定的随机值种子：样本必须可复现，同时各样本之间**必须互不相同**，
    # 否则 X03/X05（随机源跨会话复用）会被基准自身的构造触发。
    used_seeds: set = set()

    def rnd(seed: int) -> bytes:
        # 种子唯一性在这里强制。gs04 与 gs05 曾因改动期望值时顺手动了种子而
        # 撞号，结果两个样本的 ClientHello/ServerHello.random 逐字节相同，
        # 凭空触发 X03/X05——"注入什么缺陷，就只应引入什么缺陷"。
        # 靠人记住不够，做成断言。
        if seed in used_seeds:
            raise SystemExit(f"种子 {seed} 重复使用：会让样本间随机值相同，"
                             f"凭空触发 X03/X05")
        used_seeds.add(seed)
        import random
        return bytes(random.Random(seed).randrange(256) for _ in range(32))

    specs = []          # (sid, 描述, 构造函数)
    gt = {}

    def build(sid: str, tag: str, desc: str, ders: list, expect: list,
              absent: list, ip: str, seed: int, injection: str = "",
              note: str = "", suite: int = SUITE_ECC_SM4_GCM_SM3) -> None:
        path = os.path.join(SAMPLES, f"{sid}.pcap")
        n = build_pcap(path, ders, suite=suite, server_ip=ip,
                       c_rnd=rnd(seed), s_rnd=rnd(seed + 1),
                       ts=time.time() + 60.0)
        # expected_weakness 由**套件**机械推出，不手写：
        # 所有 gs 样本都是 TLCP 的 ECC_*（或 RSA_*）套件，一律无前向安全性
        # → G15；CBC 套件再加 G16。
        # ⚠ 这一段是补出来的教训：G15/G16 落地时是**手工**往 ground_truth.json
        # 里补的 expected_weakness，而本生成器整段重写 gs* 条目，
        # 于是下一次重新生成样本就把那些断言**静默冲掉**了
        # （T18 的 weak_extra 当场变红才发现）。凡由生成器产出的样本，
        # 其断言就必须由生成器产出，否则两者迟早脱节，而脱节的方向
        # 恰好是"断言消失 = 门禁变松"。
        weak = ["G15"] + (["G16"] if suite == SUITE_ECC_SM4_CBC_SM3 else [])
        entry = {"description": desc, "expected_rules": expect,
                 "expected_absent": absent, "expected_weakness": weak,
                 "profile": "tlcp",
                 "server_ip": ip, "capture_bytes": n, "status": "ok",
                 "synthetic": ("握手报文按 GB/T 38636-2020 线上语法合成；"
                               "证书为 stock OpenSSL 真实签发的 SM2 证书")}
        if injection:
            entry["injection"] = injection
        if note:
            entry["note"] = note
        gt[sid] = entry
        print(f"· {sid}  {n} 字节  预期 {expect or '—'}")

    # 所有 gs 样本共同的"预期不命中"：剖面门控若失效，这几条会立刻开火。
    # 这正是 expected_absent 存在的理由——剖面隔离只能用"预期不命中"验证。
    ABSENT = ["D01", "D04", "D06", "D09", "D11", "C05", "C06", "C12", "C13"]

    # ---- gs01 合规基线 ----------------------------------------------
    ca = make_ca("gs01")
    sign = make_leaf("gs01", "sign", ca, ext=EXT_SIGN)
    enc = make_leaf("gs01", "enc", ca, ext=EXT_ENC)
    build("gs01_tlcp_cert_baseline", "gs01",
          "TLCP ECC_SM4_GCM_SM3 + 合规双证书（签名/加密分离、SM2、"
          "id-ecPublicKey 形式 SPKI）——证书层阴性样本",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          [], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G10", "G17"],
          "10.0.1.11", 101,
          note="本样本的价值全在 expected_absent：证书层 8 条规则一条都不该命中。"
               "阴性样本守不住，阳性样本的 100% 检出率就没有意义。")

    # ---- gs02 双证书角色互换 ----------------------------------------
    # 把加密证书放在第一位、签名证书放在第二位。角色由位置确定，于是
    # 位置 0 的证书（实为加密证书）缺 digitalSignature → G04，
    # 位置 1 的证书（实为签名证书）缺加密/协商用途位 → G05。
    ca = make_ca("gs02")
    sign = make_leaf("gs02", "sign", ca, ext=EXT_SIGN)
    enc = make_leaf("gs02", "enc", ca, ext=EXT_ENC)
    build("gs02_cert_role_swap", "gs02",
          "签名证书与加密证书在 Certificate 消息中的位置互换",
          [der_of(enc), der_of(sign), der_of(ca[1])],
          ["G04", "G05"], ABSENT + ["G06", "G07", "G08", "G09", "G10", "G17"],
          "10.0.1.12", 103,
          note="两张证书本身都合规，缺陷在于用途与位置不相称。"
               "这正是必须按位置定角色的理由：若改用 KeyUsage 反推角色，"
               "这个样本会被判为完全正常。")

    # ---- gs03 密钥对未分离 -------------------------------------------
    ca = make_ca("gs03")
    shared = os.path.join(PKI, "gs03_shared.key")
    gen_key(shared, "sm2_ec")
    sign = make_leaf("gs03", "sign", ca, ext=EXT_SIGN, key_path=shared)
    enc = make_leaf("gs03", "enc", ca, ext=EXT_ENC, key_path=shared)
    build("gs03_cert_key_reuse", "gs03",
          "签名证书与加密证书使用同一把 SM2 密钥对（密钥用途分离失效）",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          ["G06"], ABSENT + ["G04", "G05", "G07", "G08", "G09", "G10", "G17"],
          "10.0.1.13", 105,
          note="两张证书的 KeyUsage 各自正确，G04/G05 都不该命中；"
               "缺陷只在 SubjectPublicKeyInfo 字节相同。")

    # ---- gs04 签名证书公钥不是 SM2 -----------------------------------
    ca = make_ca("gs04")
    sign = make_leaf("gs04", "sign", ca, kind="p256", ext=EXT_SIGN,
                     ca_digest="-sm3")
    enc = make_leaf("gs04", "enc", ca, ext=EXT_ENC)
    build("gs04_cert_not_sm2", "gs04",
          "位置 0 的签名证书为 P-256/ECDSA 证书，而非 SM2 证书",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          ["G07"], ABSENT + ["G04", "G05", "G06", "G08", "G09", "G10", "G17"],
          "10.0.1.14", 107,       # ⚠ 种子必须各样本唯一，否则 X03/X05 会被基准自身触发
          note="**G08 在此不该命中**：证书仍由国密 CA 以 SM2-with-SM3 签发，"
               "被换掉的只有公钥。与 gs05（公钥是 SM2、签名算法不是）恰好互为"
               "镜像，两个样本合起来证明 G07 与 G08 的判据真的独立——"
               "任一条误把另一条的证据当成自己的，这一对里必有一个翻车。")

    # ---- gs05 SM2 公钥但签名算法非国密 -------------------------------
    # CA 用 P-256 密钥、以 ecdsa-with-SHA256 签发 SM2 公钥的证书。
    # 公钥仍是 SM2 → G07 不该命中；签名算法不是 SM2-with-SM3 → G08 命中。
    ca = make_ca("gs05", kind="p256", digest="-sha256")
    sign = make_leaf("gs05", "sign", ca, ca_digest="-sha256", ext=EXT_SIGN)
    enc = make_leaf("gs05", "enc", ca, ca_digest="-sha256", ext=EXT_ENC)
    build("gs05_cert_sig_not_sm2", "gs05",
          "证书公钥为 SM2，但 CA 以 ecdsa-with-SHA256 签发",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          ["G08"], ABSENT + ["G04", "G05", "G06", "G07", "G09", "G10", "G17"],
          "10.0.1.15", 109,
          note="与 gs04 配对：那里公钥与签名算法都不是国密，这里只有签名算法不是。"
               "G07 在此**不该**命中——两条规则的判据必须真的独立，"
               "否则一处出错会连带另一处误报。")

    # ---- gs06 SPKI 编码形式偏差 --------------------------------------
    ca = make_ca("gs06")
    sign = make_leaf("gs06", "sign", ca, kind="sm2_alg", ext=EXT_SIGN)
    enc = make_leaf("gs06", "enc", ca, kind="sm2_alg", ext=EXT_ENC)
    build("gs06_spki_algorithm_oid", "gs06",
          "SPKI 的 algorithm 位写成 SM2 曲线 OID 而非 id-ecPublicKey"
          "（GM/T 0015-2012 编码偏差）",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          [], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G17", "G18"],
          "10.0.1.16", 111,
          note="**本样本的含义在核对原文后反转了。** 原先它是 G10（SPKI 编码偏差）"
               "的阳性样本；但 GM/T 0015-2023 的规范性附录把 id-ecPublicKey 与 "
               "SM2 OID **并列为合法取值**（2012 版正文更是未替换的占位符、"
               "两个附录互相矛盾），G10 因此整条撤销。现在它是一个阴性样本，"
               "证明两种 SPKI 编码都不该被判违规——留着它正是为了防止"
               "将来有人凭直觉把这条判据加回来。编码形式仍作为事实入图谱，"
               "由 U19 声明为标准二义、不判定。")

    # ---- gs07 外层与 tbs 签名算法不一致（字节注入）-------------------
    ca = make_ca("gs07")
    sign_p = make_leaf("gs07", "sign", ca, ext=EXT_SIGN)
    enc_p = make_leaf("gs07", "enc", ca, ext=EXT_ENC)
    sign_der = der_of(sign_p)
    info = CD.parse_cert_der(sign_der)
    # 把**外层** signatureAlgorithm 的 OID 末字节 0x85(501) 改掉。
    # 只动外层：tbsCertificate 内那一份在签名覆盖范围内，改它等于改被签名
    # 的内容；真实攻击面恰恰是"改签名覆盖不到的那一份"。
    tag, hdr, ln, voff, _ = CD.read_tlv(sign_der, info["sig_alg_off"])
    sign_bad = patch(sign_der, voff + ln - 1, bytes([sign_der[voff + ln - 1] ^ 0x02]))
    assert CD.parse_cert_der(sign_bad)["sig_alg_oid"] != info["tbs_sig_alg_oid"]
    build("gs07_cert_sigalg_mismatch", "gs07",
          "证书外层 signatureAlgorithm 与 tbsCertificate.signature 的算法标识不一致",
          [sign_bad, der_of(enc_p), der_of(ca[1])],
          # G08 与 G09 一并命中：外层 OID 被改后已不是 SM2-with-SM3，而 G08
          # 判的正是外层那一份。两条同时开火是判据的正确表现，不是重复告警。
          # 直接写进这里，不要跑完再回头打补丁——那是让标注去迁就实现。
          ["G09", "G08"], ABSENT + ["G04", "G05", "G06", "G07", "G10", "G17"],
          "10.0.1.17", 113,
          injection="字节级注入：翻转签名证书**外层** signatureAlgorithm "
                    "OID 的末字节一个比特。正常签发工具造不出这种证书；"
                    "只改外层是刻意的——tbs 内那一份受签名保护，"
                    "可被篡改的恰恰是外层。",
          note="G08 与 G09 都命中，且指向同一张证书的同一处字节："
               "G09 说的是『外层与内层不一致』，G08 说的是『外层那一份不是国密算法』。")

    # ---- gs08 公钥点结构异常（字节注入）------------------------------
    ca = make_ca("gs08")
    sign_p = make_leaf("gs08", "sign", ca, ext=EXT_SIGN)
    enc_p = make_leaf("gs08", "enc", ca, ext=EXT_ENC)
    sign_der = der_of(sign_p)
    info = CD.parse_cert_der(sign_der)
    assert info["pubkey_point_len"] == 65 and info["pubkey_point"][0] == 0x04
    sign_bad = patch(sign_der, info["pubkey_point_off"], b"\x06")
    build("gs08_cert_point_anomaly", "gs08",
          "SM2 公钥点的首字节不是 0x04（未压缩点标识）",
          [sign_bad, der_of(enc_p), der_of(ca[1])],
          ["C15", "G17"], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G10"],
          "10.0.1.18", 115,
          injection="字节级注入：把签名证书公钥点的首字节由 0x04 改为 0x06，"
                    "长度不变。定长替换是刻意的——改长度会牵动外层全部 TLV，"
                    "那就不是注入一个缺陷而是造了一份新报文。",
          note="位长仍折算为 256，故 G17b（位长不符）不命中，只有 G17（点结构异常）"
               "命中。两条子规则的证据来源不同：一个是字节结构，一个是位长折算。")

    # ---- gs11 公钥点编码完全合规、但点不在曲线上（G21）---------------
    #
    # 这份样本要证明的事与 gs08 / gs08b **正好相反**：那两份改的是编码形式，
    # G17 能报；这里把 X 分量翻一个比特，**首字节仍是 0x04、长度仍是 65**，
    # `classify_key()` 的 `point_anomaly` 为空、G17 一声不吭，
    # 而这个点已经不是 sm2p256v1 上的点了。
    #
    # 在 G21 出现之前，这份证书在本工具下是"干净"的 —— 编码判据替一件
    # 它从未检查过的事（点的数学有效性）盖了章。这就是补 G21 的全部理由，
    # 也是这份样本必须常驻基准的理由：它是那处静默失效的**可执行证据**。
    #
    # 翻位后用 eccurve 复核确实离开曲线，不靠"概率上几乎必然"撑着。
    ca = make_ca("gs11")
    sign_p = make_leaf("gs11", "sign", ca, ext=EXT_SIGN)
    enc_p = make_leaf("gs11", "enc", ca, ext=EXT_ENC)
    sign_der = der_of(sign_p)
    info = CD.parse_cert_der(sign_der)
    assert info["pubkey_point_len"] == 65 and info["pubkey_point"][0] == 0x04
    _pt = bytearray(info["pubkey_point"])
    _pt[32] ^= 0x01                      # X 分量最后一字节的最低位
    sign_off = replace_pubkey_point(sign_der, bytes(_pt))
    _c = CD.parse_cert_der(sign_off)
    _k = CD.classify_key(_c)
    assert _c["pubkey_point_len"] == 65 and _c["pubkey_point"][0] == 0x04, \
        "编码形式意外改变——本样本的要害正是编码不变"
    assert not _k["point_anomaly"], \
        "point_anomaly 非空说明编码判据被触发了，那就不是这份样本要演示的情形"
    assert _k["point_validity"] == "off_curve", "翻位后仍被判在曲线上"
    build("gs11_cert_point_off_curve", "gs11",
          "SM2 签名证书的公钥点编码形式完全合规（04‖X‖Y，65 字节），"
          "但 (x, y) 不满足 sm2p256v1 的曲线方程 —— 该点不是合法 SM2 公钥",
          [sign_off, der_of(enc_p), der_of(ca[1])],
          ["C15", "G21"], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09",
                             "G17", "G19", "G20"],
          "10.0.1.24", 124,
          injection="定长字节注入：把签名证书公钥点 X 分量最后一字节的最低位翻转。"
                    "长度、首字节、四层 TLV 结构全部不变，DER 完全自洽，"
                    "openssl x509 照常解析 —— **靠解析失败和编码判据都发现不了它**。",
          note="expected_absent 里的 G17 是本样本最重要的一条断言："
               "它断言**编码判据确实没有被触发**，从而证明 G21 报出的不是"
               "G17 已经能报的东西，两条规则判的是正交的属性。"
               "G20 也在 absent 里：证书里的点与线上 ECPoint 是两处独立判据，"
               "本样本只动了前者，G20 若在此开火说明证据来源串了。")

    # ---- gs08b 公钥点采用压缩编码（结构自洽的合法 X9.62 编码）--------
    # gs08 走的是 0x06 混合点：长度不变、只改首字节。压缩点走不了那条路——
    # 65 → 33 字节，外层四层 TLV 的长度都要改，于是单独一个样本。
    # 两个样本分开的理由不止是构造方式：
    #   · 0x06 混合点在 X9.62 下合法但**罕见**，几乎只可能是人为注入；
    #   · 02/03 压缩点是**现实中会被真的签出来的**形态（省 32 字节，
    #     RFC 5480 明确允许，多数通用 PKI 工具链一路放行）。
    # 后者才是这条判据真正要守的场景，而在补上它之前，
    # `classify_key()` 的压缩点分支**从未被任何样本走到过**。
    ca = make_ca("gs08b")
    sign_p = make_leaf("gs08b", "sign", ca, ext=EXT_SIGN)
    enc_p = make_leaf("gs08b", "enc", ca, ext=EXT_ENC)
    sign_der = der_of(sign_p)
    info = CD.parse_cert_der(sign_der)
    assert info["pubkey_point_len"] == 65 and info["pubkey_point"][0] == 0x04
    sign_cmp = replace_pubkey_point(sign_der, compress_point(info["pubkey_point"]))
    _c = CD.parse_cert_der(sign_cmp)          # 必须仍能完整解析——这正是关键
    assert _c["pubkey_point_len"] == 33 and _c["pubkey_point"][0] in (0x02, 0x03)
    assert CD.classify_key(_c)["point_anomaly"], "压缩点未被 classify_key 识别"
    build("gs08b_cert_point_compressed", "gs08b",
          "SM2 签名证书的公钥点采用 X9.62 压缩编码 02/03‖X（33 字节），"
          "而非 GB/T 35276-2017 §7.1 要求的未压缩 04‖X‖Y",
          [sign_cmp, der_of(enc_p), der_of(ca[1])],
          ["C15", "G17"], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G19"],
          "10.0.1.21", 121,
          injection="结构级注入：把签名证书的公钥点由 65 字节未压缩点换成"
                    "同一公钥的 33 字节压缩点，并同步修正 BIT STRING / SPKI / "
                    "tbsCertificate / Certificate 四层的长度字段。"
                    "产出的 DER **完全自洽**，openssl x509 能正常解析——"
                    "这正是该样本的要害：靠『解析失败』发现不了它。",
          note="与 gs08 互为一对，覆盖 `classify_key()` 的两条不同分支："
               "gs08 是 65 字节 0x06 混合点（定长注入），gs08b 是 33 字节 02/03 "
               "压缩点（变长注入）。**补它的直接原因**是压缩点分支此前只有"
               "单测、没有端到端样本——代码在、逻辑对、门禁却不知道它存在。"
               "位长同样折算为 256，故 G17b 不命中。"
               "expected_absent 里的 G19 是刻意的：证书里的点编码与线上 "
               "ECPoint 的点编码是**两处独立的判据**，本样本只动了前者，"
               "G19 若在此开火说明两条规则的证据来源串了。")

    # ---- gs09 证书不带 KeyUsage 扩展 ---------------------------------
    # G04/G05 都以 `cert_key_usage_ext(F, 1)` 为闭世界前提：扩展缺席时，
    # RFC 5280 的语义是"用途不受限"，不是"什么都不允许"。没有这个样本，
    # 把那条前提整句删掉也不会有任何门禁失败——前提写对了，还得有样本
    # 证明它在工作。gs09 就是那个样本：证书完全合规、只是不带 KeyUsage，
    # G04/G05 必须保持沉默。
    ca = make_ca("gs09")
    sign = make_leaf("gs09", "sign", ca, ext=EXT_NONE)
    enc = make_leaf("gs09", "enc", ca, ext=EXT_NONE)
    build("gs09_cert_no_keyusage", "gs09",
          "TLCP 双证书均不带 KeyUsage 扩展——G04/G05 的闭世界前提不成立而沉默，"
          "缺席本身由 G18 接住",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          ["G18"], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G17"],
          "10.0.1.19", 117,
          note="一个样本同时验证两件事。**其一**：G04/G05 都以 "
               "`cert_key_usage_ext(F,1)` 为闭世界前提，扩展缺席时它们必须沉默"
               "——没有这个样本，把那句前提整句删掉也不会有门禁失败。"
               "**其二**：缺席这件事不能就此溜走。RFC 5280 下缺席意味着"
               "『用途不受限』、不构成违规，但 GM/T 0015 把 KeyUsage 列在"
               "『必须的扩展』段下，国密剖面下缺席即违规 —— 由 G18 接住。"
               "前提照旧成立，只是不再有事实从缝里漏掉。")

    # ---- gs10 剖面门控的承重样本 -------------------------------------
    # 前九个样本证明不了 C12/C13 的剖面门控在工作：它们的 kx 是 ECC
    # （不在 RFC 5246 §7.4.2 的分支表内）、证书也没有 EKU 扩展，把 C12/C13
    # 的 `profile_family(P,"tls")` 前提整条删掉，全部门禁照样全绿。
    #
    # gs10 是专门造来承这个重的：TLCP 的 RSA_SM4_GCM_SM3 分支 kx 恰为 "RSA"
    # ——与 TLS 的静态 RSA 密钥传输同名——而证书只置 digitalSignature、
    # EKU 只有 clientAuth。剖面门控一撤，C12（RSA 分支要 keyEncipherment）
    # 与 C13（EKU 无 serverAuth）立刻双双开火。
    # 这才是 expected_absent 该有的用法：断言的不是"碰巧没命中"，
    # 而是"门控不在就一定会命中"。
    ca = make_ca("gs10")
    sign = make_leaf("gs10", "sign", ca, ext=EXT_SIGN_EKU)
    enc = make_leaf("gs10", "enc", ca, ext=EXT_ENC)
    build("gs10_profile_gate_load_bearing", "gs10",
          "TLCP RSA_SM4_GCM_SM3（kx 恰为 RSA）+ 证书仅置 digitalSignature、"
          "EKU 仅 clientAuth——C12/C13 的剖面门控若失效必然开火",
          [der_of(sign), der_of(enc), der_of(ca[1])],
          [], ABSENT + ["G04", "G05", "G06", "G07", "G08", "G09", "G10", "G17"],
          "10.0.1.20", 119, suite=SUITE_RSA_SM4_GCM_SM3,
          note="本样本的全部价值在 expected_absent 里的 C12 与 C13。"
               "RFC 5246 §7.4.2 的对照表适用域是 TLS，GB/T 38636-2020 对"
               "RSA 分支的证书要求另有规定（待 A-X 核对原文）；"
               "把 TLS 的表套到国密会话上是适用域的范畴错误。")

    # ---- 写回 ground_truth -------------------------------------------
    gtp = os.path.join(SAMPLES, "ground_truth.json")
    data = json.load(open(gtp, encoding="utf-8"))
    data.update(gt)
    data.setdefault("_provenance_synthetic", {})
    data["_provenance_synthetic"] = {
        "applies_to": sorted(gt),
        "method": "synthetic_handshake：握手报文按 GB/T 38636-2020 §6.4.5 的线上"
                  "语法手工拼装；证书由 stock OpenSSL 以真实 SM2 密钥签发",
        "why": "TLCP 真实握手依赖 Tongsuo（A-P2）。证书层规则只依赖 Certificate "
               "消息内的 DER 字节，与握手的密码学过程无关，故先以合成报文打通。",
        "limits": "这批样本不能用于支持任何关于 TLCP 握手实现的结论，也不参与"
                  "「对独立第三方实现的外部有效性」论证。A-P2 拿到真实握手后应"
                  "予取代，合成版降级为回归夹具。",
        "openssl": subprocess.run(["openssl", "version"], capture_output=True)
                             .stdout.decode().strip(),
        "cert_issuer_tool": "stock OpenSSL（每个样本各自签发独立 CA 与证书，"
                            "避免 X01/X02 被基准自身构造触发）",
        "spki_encoding": "gs01–gs05/gs07/gs08 为 {id-ecPublicKey, sm2p256v1}；"
                         "gs06 为 {sm2, sm2}（G10 的阳性样本）",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    json.dump(data, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"\n已写入 ground_truth.json（新增 {len(gt)} 个 gs 样本）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
