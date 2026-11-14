#!/usr/bin/env python3
"""gen_gap_samples.py —— 为判据变异分析（docs/mutation-score.md）暴露的"从未被考到的子句"补样本。

    python3 tools/gen_gap_samples.py            # 生成并写入 ground_truth.json
    python3 tools/gen_gap_samples.py --dry-run  # 只生成 pcap、打印实际命中，不写标注

每份样本只为点亮**一条**此前整条删掉也无人发现的子句，且尽量走真实握手：

  真实 OpenSSL 握手（本脚本签发证书）
    b29  C02b  ECDSA 证书，曲线 P-192（96 位强度 < min_ecdsa_bits 224）
    b30  C03b  证书 notBefore 在未来（尚未生效）
    b31  C07b  通配符 *.corp——右侧是私有命名空间，覆盖整个内网域

  由 b02_baseline_tls12（真实 OpenSSL TLS 1.2 握手）派生、单点注入
    b32  D09   客户端 ClientHello 不带 extended_master_secret
    b33  D11b  客户端发 SCSV(0x00FF)，服务端 ServerHello 不回 renegotiation_info
    b34  D11   客户端发 renegotiation_info 扩展（而非 SCSV），服务端不回

为什么 D09/D11 只能注入：OpenSSL 3.0 的 s_client/s_server 没有关闭 EMS 或
renegotiation_info 的开关，现役工具链造不出这三种握手——它们恰是旧实现或
被裁剪实现的特征（与 gen_client_policy_samples.py 的 D10/D13/D14 同一处境）。

注入纪律（沿用既有做法）：
  * 扩展"移除"一律改写为 GREASE 码点（RFC 8701，接收方必须忽略），**定长**，
    扩展块依然自洽，不会误触 U06（扩展块长度不自洽）；
  * 唯一变长的是 b34（去掉 2 字节 SCSV、加 5 字节 RI 扩展），逐层改写
    cipher_suites / extensions / handshake / record 四处长度，pcap 由 PcapWriter
    整体重建，TCP 序号与校验和全部重算；
  * Hello.random 全部按固定种子重写（否则继承源样本的 random 会点燃 X03/X05）；
  * 服务端 IP 与既有样本互不相同（否则 ip+SNI 相同会点燃 X04）。
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec             # noqa: E402
from cryptography.x509.oid import NameOID                            # noqa: E402

from gen_samples import capture, write_pem                           # noqa: E402
from cryptoimpl.pcapio import PcapWriter                             # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(SAMPLES, "pki")
GREASE_EXT = 0x3A3A          # RFC 8701 GREASE 扩展码点
EMS, RI, SCSV = 0x0017, 0xFF01, 0x00FF


# ---------------------------------------------------------------- 证书签发

def load_ca():
    key = serialization.load_pem_private_key(open(os.path.join(PKI, "ca.key"), "rb").read(), None)
    cert = x509.load_pem_x509_certificate(open(os.path.join(PKI, "ca.pem"), "rb").read())
    return key, cert


def issue(tag, *, key, cn, sans, nb_days, days, ca=False):
    ca_key, ca_cert = load_ca()
    now = dt.datetime.now(dt.timezone.utc)
    nb = now + dt.timedelta(days=nb_days)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoImpl-Bench TEST ONLY"),
                x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    kf, cf = os.path.join(PKI, f"{tag}.key"), os.path.join(PKI, f"{tag}.pem")
    write_pem(kf, cf, key, [cert, ca_cert])
    return cf, kf
# ---------------------------------------------------------------- 派生：按方向拆流 → 改 Hello → 重建

def read_chunks(path):
    """与 gen_samples.rebuild_with_patches 同一拆法：[(from_client, ts, bytearray)]。"""
    blob = open(path, "rb").read()
    out, pos = [], 24
    while pos + 16 <= len(blob):
        sec, usec, caplen, _ = struct.unpack("<IIII", blob[pos:pos + 16])
        fr = blob[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        if len(fr) < 34:
            continue
        ip = fr[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        doff = (ip[ihl + 12] >> 4) * 4
        pl = ip[ihl + doff:total]
        if pl:
            sport = struct.unpack("!H", ip[ihl:ihl + 2])[0]
            out.append([sport != 443, sec + usec / 1e6, bytearray(pl)])
    return out


class Hello:
    """chunk 开头那条 TLS 记录里的 Client/ServerHello，只做本脚本要用的几种改写。"""

    def __init__(self, buf: bytearray, hs_type: int):
        if buf[0] != 0x16 or buf[5] != hs_type:
            raise ValueError(f"chunk 开头不是 Hello(type={hs_type})")
        self.b, self.t = buf, hs_type
        p = 5 + 4 + 2 + 32
        p += 1 + buf[p]                                    # session_id
        if hs_type == 1:
            self.cs = p
            p += 2 + struct.unpack("!H", buf[p:p + 2])[0]  # cipher_suites
            p += 1 + buf[p]                                # compression_methods
        else:
            p += 2 + 1                                     # cipher_suite + compression
        self.ext = p                                       # extensions<> 的长度字段

    def _outer(self, delta: int):
        """handshake 与 record 两层长度。"""
        b = self.b
        b[6:9] = (int.from_bytes(b[6:9], "big") + delta).to_bytes(3, "big")
        struct.pack_into("!H", b, 3, struct.unpack("!H", b[3:5])[0] + delta)

    def _grow(self, delta: int):
        """扩展块内增删：extensions<> 长度 + 外两层。"""
        struct.pack_into("!H", self.b, self.ext,
                         struct.unpack("!H", self.b[self.ext:self.ext + 2])[0] + delta)
        self._outer(delta)

    def exts(self):
        p, end = self.ext + 2, self.ext + 2 + struct.unpack("!H", self.b[self.ext:self.ext + 2])[0]
        while p + 4 <= end:
            t, n = struct.unpack("!HH", self.b[p:p + 4])
            yield p, t, n
            p += 4 + n

    def drop_ext(self, etype: int):
        for p, t, n in self.exts():
            if t == etype:
                del self.b[p:p + 4 + n]
                self._grow(-(4 + n))
                return
        raise ValueError(f"Hello(type={self.t}) 里没有扩展 0x{etype:04X}")

    def add_ext(self, etype: int, body: bytes):
        end = self.ext + 2 + struct.unpack("!H", self.b[self.ext:self.ext + 2])[0]
        self.b[end:end] = struct.pack("!HH", etype, len(body)) + body
        self._grow(4 + len(body))

    def drop_suite(self, code: int):
        n = struct.unpack("!H", self.b[self.cs:self.cs + 2])[0]
        for q in range(self.cs + 2, self.cs + 2 + n, 2):
            if struct.unpack("!H", self.b[q:q + 2])[0] == code:
                del self.b[q:q + 2]
                struct.pack_into("!H", self.b, self.cs, n - 2)
                self.ext -= 2
                self._outer(-2)
                return
        raise ValueError(f"ClientHello 里没有套件 0x{code:04X}")

    def set_random(self, r: bytes):
        self.b[11:43] = r


def derive(src, dst, server_ip, seed: bytes, edit_ch=None, edit_sh=None):
    ch = read_chunks(src)
    c0 = next(c for c in ch if c[0])
    s0 = next(c for c in ch if not c[0])
    cH, sH = Hello(c0[2], 1), Hello(s0[2], 2)
    cH.set_random(hashlib.sha256(seed + b"/client").digest())
    sH.set_random(hashlib.sha256(seed + b"/server").digest())
    if edit_ch:
        edit_ch(cH)
    if edit_sh:
        edit_sh(sH)
    w = PcapWriter(dst, server_ip=server_ip)
    w.ts = ch[0][1] - 0.01
    w.handshake_open()
    for fc, ts, pl in ch:
        w.data(fc, bytes(pl), ts)
    w.close()
# ---------------------------------------------------------------- 用例

AEAD = "ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0"
ECDSA = "ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0"
SAN = ["demo.example.com"]


def real_cases():
    from cryptography.hazmat.primitives.asymmetric import rsa
    rk = lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return [
        dict(id="b29_cert_ecdsa_p192", clause="C02b", expect=["C02", "D13"],
             desc="服务端 ECDSA 证书曲线为 P-192（96 位强度，低于 224 位下限）。TLS 1.2 要求客户端在 "
                  "supported_groups 里列出证书曲线，故 D13（客户端提供弱群）同时成立，属真实后果；"
                  "群偏好把 X25519 放前，避免协商到 P-192 而连带 D08",
             cert=lambda: issue("gap_p192", key=ec.generate_private_key(ec.SECP192R1()),
                                cn="demo.example.com", sans=SAN, nb_days=-1, days=179),
             sopts=["-tls1_2", "-cipher", ECDSA, "-groups", "X25519:P-192"],
             copts=["-tls1_2", "-cipher", ECDSA, "-groups", "X25519:P-192"],
             ip="10.0.0.92", sni="demo.example.com"),
        dict(id="b30_cert_not_yet_valid", clause="C03b", expect=["C03", "C14"],
             desc="服务端证书 notBefore 在 30 天后（尚未生效）",
             cert=lambda: issue("gap_future", key=rk(), cn="demo.example.com", sans=SAN,
                                nb_days=30, days=179),
             sopts=["-tls1_2", "-cipher", AEAD], copts=["-tls1_2", "-cipher", AEAD],
             ip="10.0.0.93", sni="demo.example.com"),
        dict(id="b31_cert_wildcard_private", clause="C07b", expect=["C07"],
             desc="通配符 *.corp：右侧为私有命名空间，覆盖整个内网域",
             cert=lambda: issue("gap_wildcorp", key=rk(), cn="*.corp", sans=["*.corp"],
                                nb_days=-1, days=179),
             sopts=["-tls1_2", "-cipher", AEAD], copts=["-tls1_2", "-cipher", AEAD],
             ip="10.0.0.94", sni="app.corp"),
        # C10 / C11：此前一直在"从未命中"登记里。消融 A2 暴露了代价：C10 是 cert_ca_flag
        # 的唯一消费者，关掉本体门禁后把该事实改坏，没有任何断言能发现。
        dict(id="b35_cert_leaf_ca_true", clause="C10", expect=["C10"],
             desc="服务端叶证书 BasicConstraints 为 CA:TRUE（叶证书可再签发证书）",
             cert=lambda: issue("gap_leafca", key=rk(), cn="demo.example.com", sans=SAN,
                                nb_days=-1, days=179, ca=True),
             sopts=["-tls1_2", "-cipher", AEAD], copts=["-tls1_2", "-cipher", AEAD],
             ip="10.0.0.98", sni="demo.example.com"),
        dict(id="b36_cert_partial_wildcard", clause="C11", expect=["C08", "C11"],
             desc="SAN 为部分通配 f*.example.com（RFC 9525 §6.3：语法无效，MUST be ignored）。"
                  "该名称被忽略后证书对 SNI foo.example.com 无可用标识，C08 同时成立，属真实后果",
             cert=lambda: issue("gap_partialwild", key=rk(), cn="f*.example.com",
                                sans=["f*.example.com"], nb_days=-1, days=179),
             sopts=["-tls1_2", "-cipher", AEAD], copts=["-tls1_2", "-cipher", AEAD],
             ip="10.0.0.99", sni="foo.example.com"),
    ]


# 派生样本**沿用源样本的端点**（与 gm27/gm28 沿用 gm02 端点同一纪律）：它们在语义上是
# 同一台服务端的另一次握手，证书也是同一张。首版给了新 IP（10.0.0.95–97），于是 b02 的证书
# "出现在四个端点"，X01 被基准自身的构造点燃——门禁没红（X01 本就在期望集合里），
# 是 regress.py 的全输出比对抓出来的（2026-09-29）。
SRC_IP = "10.0.0.22"


def derived_cases():
    src = os.path.join(SAMPLES, "b02_baseline_tls12.pcap")
    return [
        dict(id="b32_no_ems", clause="D09", expect=["D09"], src=src, ip=SRC_IP,
             desc="TLS 1.2 双方均未协商 extended_master_secret（由 b02 派生：两侧删除 EMS 扩展）",
             ch=lambda h: h.drop_ext(EMS), sh=lambda h: h.drop_ext(EMS)),
        dict(id="b33_scsv_no_ri", clause="D11b", expect=["D11"], src=src, ip=SRC_IP,
             desc="客户端以 SCSV 表示支持安全重协商，服务端 ServerHello 不回 renegotiation_info"
                  "（由 b02 派生：删除服务端 RI 扩展）",
             ch=None, sh=lambda h: h.drop_ext(RI)),
        dict(id="b34_ri_ext_no_ri", clause="D11", expect=["D11"], src=src, ip=SRC_IP,
             desc="客户端以 renegotiation_info 扩展（空 renegotiated_connection）表示支持安全重协商，"
                  "服务端不回（由 b02 派生：客户端 SCSV 换成 RI 扩展，删除服务端 RI）",
             ch=lambda h: (h.drop_suite(SCSV), h.add_ext(RI, b"\x00")),
             sh=lambda h: h.drop_ext(RI)),
    ]


def fired(path):
    from cryptoimpl.analyze import analyze_pcap, load_rules
    from cryptoimpl.facts import load_params
    r = analyze_pcap(path, load_params(), load_rules())
    return (sorted({f["rule"] for f in r["findings"]}),
            sorted({u["reason"][:30] for u in r["undetermined"]}), r)


def tlcp_cases(dry: bool) -> dict:
    """TLCP 证书层的两条未考到子句。沿用 gen_gm_cert_samples 的合成握手与签发方式
    （证书为 stock OpenSSL 真实签发，握手报文按 GB/T 38636 线上语法拼装）。

      gs12  G06b  服务端把**同一张**签名证书发了两遍（位置 0 与位置 1 是同一 DER）
      gs13  G07c  签名证书公钥为 RSA-2048——既非 id-ecPublicKey 也非 SM2 OID
    """
    import random
    import subprocess
    import time
    import gen_gm_cert_samples as GM
    GM.REGEN_KEYS = False

    def rsa_key(path):
        if not os.path.exists(path):
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                            "rsa_keygen_bits:2048", "-out", path], check=True, capture_output=True)
        return path

    ABSENT = ["D01", "D04", "D06", "D09", "D11", "C05", "C06", "C12", "C13"]
    specs = []
    ca = GM.make_ca("gs12")
    sign = GM.make_leaf("gs12", "sign", ca, ext=GM.EXT_SIGN)
    specs.append(dict(
        id="gs12_cert_sent_twice", clause="G06b", ip="10.0.1.25", seed=131,
        ders=[GM.der_of(sign), GM.der_of(sign), GM.der_of(ca[1])],
        expect=["G05", "G06"], absent=ABSENT + ["G04", "G07", "G08", "G09", "G10", "G17"],
        desc="Certificate 消息里位置 0 与位置 1 是同一张签名证书（签名证书被当加密证书重发）",
        note="G06b 的阳性样本：F1 == F2 的退化复用，G06 主子句因 F1 != F2 不命中，必须由 G06b 接住。"
             "位置 1 的证书只置签名用途位，按加密证书角色判必然缺 keyEncipherment 等——G05 同时成立，属真实后果。"))
    ca = GM.make_ca("gs13")
    sign = GM.make_leaf("gs13", "sign", ca, ext=GM.EXT_SIGN,
                        key_path=rsa_key(os.path.join(GM.PKI, "gs13_sign_rsa.key")))
    enc = GM.make_leaf("gs13", "enc", ca, ext=GM.EXT_ENC)
    specs.append(dict(
        id="gs13_cert_sign_rsa", clause="G07c", ip="10.0.1.26", seed=133,
        ders=[GM.der_of(sign), GM.der_of(enc), GM.der_of(ca[1])],
        expect=["G07"], absent=ABSENT + ["G04", "G05", "G06", "G08", "G09", "G10", "G17"],
        desc="位置 0 的签名证书公钥为 RSA-2048（算法 OID 既非 id-ecPublicKey 也非 SM2）",
        note="G07c 的阳性样本。此前 G07 只有主子句（id-ecPublicKey + 非 SM2 曲线，gs04）有样本，"
             "算法 OID 本身就不是 EC 的那一支从未被考到。CA 仍以 SM2-with-SM3 签发，故 G08 不该命中。"))

    from cryptoimpl.analyze import analyze_pcap, load_rules
    from cryptoimpl.facts import load_params
    reg, rb = load_params(), load_rules()
    out = {}
    for c in specs:
        path = os.path.join(SAMPLES, c["id"] + ".pcap")
        r = lambda s: bytes(random.Random(s).randrange(256) for _ in range(32))
        n = GM.build_pcap(path, c["ders"], suite=GM.SUITE_ECC_SM4_GCM_SM3, server_ip=c["ip"],
                          c_rnd=r(c["seed"]), s_rnd=r(c["seed"] + 1), ts=time.time() + 60.0)
        res = analyze_pcap(path, reg, rb)
        got = sorted({f["rule"] for f in res["findings"]})
        hit_absent = sorted(set(got) & set(c["absent"]))
        print(f"· {c['id']:28s} 目标 {c['clause']:5s} 命中 {got}")
        if got != sorted(c["expect"]) or hit_absent:
            raise SystemExit(f"{c['id']}：实际命中 {got}，与声明 {c['expect']} 不符，拒绝写标注")
        out[c["id"]] = dict(description=c["desc"], expected_rules=sorted(c["expect"]),
                            expected_absent=c["absent"], expected_weakness=["G15"],
                            profile="tlcp", server_ip=c["ip"], capture_bytes=n, status="ok",
                            target_clause=c["clause"], note=c["note"],
                            synthetic="握手报文按 GB/T 38636-2020 线上语法合成；证书为 stock OpenSSL 真实签发")
    return out


def main() -> int:
    dry = "--dry-run" in sys.argv
    if "--tlcp" in sys.argv:
        new = tlcp_cases(dry)
        if not dry:
            gtp = os.path.join(SAMPLES, "ground_truth.json")
            gt = json.load(open(gtp, encoding="utf-8"))
            gt.update(new)
            json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
            print(f"已写入 ground_truth.json（{len(new)} 个）")
        return 0
    gtp = os.path.join(SAMPLES, "ground_truth.json")
    gt = json.load(open(gtp, encoding="utf-8"))
    used = {v.get("server_ip") for v in gt.values() if isinstance(v, dict)}
    new = {}
    only = next((a.split("=", 1)[1].split(",") for a in sys.argv if a.startswith("--only=")), None)
    for c in real_cases() + derived_cases():
        if only and not any(c["id"].startswith(o) for o in only):
            continue
        if c["ip"] in used and c["id"] not in gt and "src" not in c:
            raise SystemExit(f"服务端 IP {c['ip']} 已被占用，会误触 X04")
        path = os.path.join(SAMPLES, c["id"] + ".pcap")
        if "src" in c:
            derive(c["src"], path, c["ip"], c["id"].encode(), c["ch"], c["sh"])
            rec = {"injection": "由 b02_baseline_tls12 派生的单点注入；Hello.random 按样本 ID 为种子重写"}
        else:
            cf, kf = c["cert"]()
            info = capture(path, c["sopts"], c["copts"], cf, kf,
                           servername=c["sni"], server_ip=c["ip"])
            rec = {"capture_bytes": info["bytes"]}
        rules, und, _ = fired(path)
        print(f"· {c['id']:28s} 目标 {c['clause']:5s} 命中 {rules}  不可判定 {und}")
        # 标注是事先声明的，不是"跑出什么就标什么"——后者会让错的规则把错写进标注里
        if rules != sorted(c["expect"]) or und:
            raise SystemExit(f"{c['id']}：实际命中 {rules}/不可判定 {und}，与声明 {c['expect']} 不符，拒绝写标注")
        new[c["id"]] = dict(description=c["desc"], expected_rules=sorted(c["expect"]), profile="tls",
                            server_ip=c["ip"], sni=c.get("sni", "demo.example.com"),
                            status="ok", target_clause=c["clause"],
                            note="为判据变异分析中整条删除无人发现的子句补的样本（2026-09-29）",
                            **rec)
    if dry:
        print("\n--dry-run：未写入 ground_truth.json")
        return 0
    gt.update(new)
    json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"\n已写入 ground_truth.json（{len(new)} 个）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
