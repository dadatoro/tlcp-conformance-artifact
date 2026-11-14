#!/usr/bin/env python3
"""verify.py — 自检门禁：用独立手段验证工具自身，而不是只验证被测流量。

一个检测工具最危险的失效不是崩溃，而是 **静默地给出漂亮结论**。
因此本脚本的每一项都在刻意制造"本该被发现却可能被漏掉"的情形，
并断言系统给出正确反应：要么照样告警，要么明确判为不可判定。

检查项
------
T1  证书字段交叉验证：把从流量里抠出的证书 DER 交给 `openssl x509` 独立解析，
    逐字段比对（签名算法、公钥长度、有效期、SAN）。第三方工具说的和我们说的
    必须一致。
T2  抗规避（RFC 9846 §4.3.1）：向 TLS 1.0 会话注入 6 字节 supported_versions，
    企图把它伪装成 TLS 1.3 以抹掉 D01。断言 D01 仍然命中，且额外报出 P01 违规。
T3  证书解析失败不得被当成阴性：破坏叶证书 DER 首字节，断言结果里没有
    "干净"结论，而是出现 undetermined。
T4  快照截断不得被当成阴性：模拟 `tcpdump -s 60`，断言判为不可判定。
T5  乱序重组：交换服务端两帧顺序，断言结论与基线完全一致（按序列号重组）。
T6  跨记录偏移：把 ServerHello 切成两条 TLS 记录，断言证据偏移指向的字节
    仍然是真正的密码套件值——每跨一个记录边界就差 5 字节，这条不过，
    "可回溯到字节"就是空话。
T7  畸形输入模糊测试：随机变异握手字节 400 次，断言没有未捕获异常。
T8  可复现性：同一输入两次分析结果逐字节一致。
T9  本体门禁：未声明关系 / 元数不符 / 值域越界必须被拦截，合法事实必须放行；
    每条规则必须绑定到真实存在的规范条款。
T10 跨会话推理：X 组结论必须真的来自图上的实体对齐——改掉 b19 的一个随机字节，
    X03 必须随之消失，证明它不是按样本名写死的。
T11 Soufflé 导出：.decl 元数与 .facts 列数必须一致，否则换引擎就会炸。
T12 剖面隔离（双向）：既有 TLS 样本不得被 G 组命中，合成 TLCP 样本不得被
    TLS 族专属规则命中；且"不适用"不得被写成"不可判定"。
T13 参数封闭集来源分级：每个字段都要声明 tier，每条 derived 字段都要有推导规则。
T14 SM2 证书交叉验证：把 certder.py 读出的三处 OID **连同绝对字节偏移**交给
    `openssl asn1parse` 独立核对。值对而偏移错，"可展开到字节"就是空话。
T15 证书层单点扰动敏感性：翻一个 KeyUsage 比特，G04 必须精确出现；被撤销的
    判据（原 G10）必须保持撤销；闭世界前提必须真的在挡事。证明结论来自字节
    与条款，而不是样本标签或直觉。
T19 ECPoint 的数学有效性（G20/G21）：**编码形式合规不蕴含点合法**。最值钱的
    断言不是"G20 能命中"，而是同一份样本上"G19 仍给出编码合规的阴性结论"——
    它证明旧判据确实会给一个不在曲线上的点放绿灯。另含曲线参数的独立复核
    （用 n·G=O + Hasse 界严格推出 h=1，而不是抄表里的数字）、undecidable 不得
    变成违规、以及 U24"不判对端是否校验"这条结构性边界的显式声明。

T18 合规但弱（compliant-but-weak）语义隔离：G15/G16 产出的是 weakness 而非
    finding。断言两条通路不合流（检出率分母不被污染）、剖面门控对新规则同样
    生效、只改 ServerHello 那 2 字节套件码点结论即翻转、类别一致性门禁不是
    摆设（摘掉 class=weak 必须加载失败），以及**注释里引用的规则编号必须真的
    存在**——后者的由来是 gm.dl 文件头长期承诺"另设 G15/G16"而实现并不存在。
T20 汽车工具映射矩阵：**2026-11-04 起冻结，只打印提示、不计入门禁**（下段为冻结前的说明）。
    automotive/mapping.yaml 记录每条规则在汽车通信流量
    密码检测工具（ATC）下的定位。最危险的失效不是缺条目，而是**判据被改了而映射
    还停留在旧判据的结论上**——矩阵完整、门禁绿，而"该规则属于直接复用"已不成立。
    故除漏项与孤项外，另断言判据指纹一致、指纹具备区分力（53 条互不相同）、
    每条规则都归集到子句，以及无 %@ 标注的兄弟子句（G11/G12/G19 的 IBSDH 镜像）
    确实被纳入——只认标注就会漏掉它们，那正是本项要防的静默失同步。
T21 U15/G22 证书签名验签预言机：需要真实网络（Kali VM 上的 Tongsuo/GmSSL/
    openHiTLS，经 `CRYPTOIMPL_ORACLE_*_HOST` 配置），无网络环境自动降级为跳过。
    断言默认（不注册预言机）行为与接入前完全一致；真实链（gv01）三后端一致
    valid -> G22 confirmed；已知签名失效样本（gs08/gs08b）-> G22 finding 且
    文本含 ID 假设免责声明；真实 TLCP 双证书链（gm19，不含 CA）验证"按 DN
    匹配找签发者"这道安全网本身不会误把兄弟证书当签发者去验。
"""

from __future__ import annotations

import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from cryptoimpl import ontology as onto_mod
from cryptoimpl import tlsparse as T
from cryptoimpl import analyze as analyze_mod
from cryptoimpl.analyze import analyze_dir, analyze_pcap, load_rules
from cryptoimpl.facts import load_params
from cryptoimpl.pcapio import read_pcap

SAMPLES = os.path.join(ROOT, "samples")
REG = load_params()
BUNDLE = load_rules()
# 路径与吊销：与 analyze_dir 用同一份基准信任锚（否则经 run() 的门禁与基准结论不同口径）
from cryptoimpl.pki import trust as _TR
_TR.configure_for_samples(os.path.join(ROOT, "samples"))

PASS, FAIL = [], []


def check(name: str, ok: bool, detail: str = "") -> None:
    (PASS if ok else FAIL).append(name)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def run(path: str) -> dict:
    return analyze_pcap(path, REG, BUNDLE)


# ----------------------------------------------------------- pcap 编辑工具
def load_frames(path: str) -> tuple:
    with open(path, "rb") as f:
        blob = f.read()
    hdr, pos, frames = blob[:24], 24, []
    while pos + 16 <= len(blob):
        sec, usec, caplen, origlen = struct.unpack("<IIII", blob[pos:pos + 16])
        frames.append([sec, usec, caplen, origlen, blob[pos + 16:pos + 16 + caplen]])
        pos += 16 + caplen
    return hdr, frames


def save_frames(hdr: bytes, frames: list, path: str) -> None:
    with open(path, "wb") as f:
        f.write(hdr)
        for sec, usec, caplen, origlen, data in frames:
            f.write(struct.pack("<IIII", sec, usec, caplen, origlen))
            f.write(data)


def rebuild_tcp(frame: bytes, new_payload: bytes) -> bytes:
    """替换以太网帧里的 TCP 载荷并修正 IP 总长与校验和。"""
    from cryptoimpl.pcapio import _checksum
    eth, ip = frame[:14], bytearray(frame[14:])
    ihl = (ip[0] & 0x0F) * 4
    doff = (ip[ihl + 12] >> 4) * 4
    new_ip = ip[:ihl + doff] + new_payload
    struct.pack_into("!H", new_ip, 2, len(new_ip))
    new_ip[10:12] = b"\x00\x00"
    ck = _checksum(bytes(new_ip[:ihl]))
    struct.pack_into("!H", new_ip, 10, ck)
    # TCP 校验和置零（Wireshark 会标 bad，但我们的解析器不校验）
    new_ip[ihl + 16:ihl + 18] = b"\x00\x00"
    return eth + bytes(new_ip)


def tcp_payload(frame: bytes) -> bytes:
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack("!H", ip[2:4])[0]
    doff = (ip[ihl + 12] >> 4) * 4
    return ip[ihl + doff:total]


def server_frames(frames: list) -> list:
    """返回服务端方向（载荷非空）的帧下标。"""
    out = []
    for i, fr in enumerate(frames):
        data = fr[4]
        if len(data) < 34:
            continue
        ip = data[14:]
        ihl = (ip[0] & 0x0F) * 4
        sport = struct.unpack("!H", ip[ihl:ihl + 2])[0]
        if sport == 443 and len(tcp_payload(data)):
            out.append(i)
    return out


# ------------------------------------------------------------------ T1
def t1_cert_cross_check() -> None:
    print("\nT1 证书字段交叉验证（对照 openssl x509）")
    cases = {"b10_cert_sha1": "SHA1", "b11_cert_rsa1024": None,
             "b12_cert_expired": None, "b15_cert_overbroad_wildcard": None}
    for sid in cases:
        path = os.path.join(SAMPLES, f"{sid}.pcap")
        if not os.path.exists(path):
            continue
        cdir, sdir, meta = read_pcap(path)
        sside = T.parse_records(sdir.data)
        T.reassemble_handshake(sside)
        der = None
        for m in sside.messages:
            if m.msg_type == T.HS_CERTIFICATE:
                der = T.parse_certificate(m, sside, False)[0][0]
                break
        if der is None:
            check(f"{sid} 提取证书", False, "未找到 Certificate")
            continue
        txt = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout",
                              "-text", "-modulus"], input=der,
                             capture_output=True).stdout.decode("utf-8", "replace")
        r = run(path)
        cert = r["summary"]["certs"][0]
        ok_sig = cert["sig_hash"].lower() in txt.lower().replace("-", "")
        ok_bits = (f"{cert['key_bits']} bit" in txt) or cert["key_bits"] == 0
        ok_san = all(s in txt for s in cert["sans"])
        check(f"{sid} 签名摘要/公钥长度/SAN 与 openssl 一致",
              ok_sig and ok_bits and ok_san,
              f"sig={cert['sig_hash']} bits={cert['key_bits']} san={cert['sans']}")


# ------------------------------------------------------------------ T2
def t2_version_spoof() -> None:
    print("\nT2 抗规避：注入 supported_versions 伪装 TLS 1.3（RFC 9846 §4.3.1）")
    src = os.path.join(SAMPLES, "b03_tls10_legacy.pcap")
    base = run(src)
    base_rules = {f["rule"] for f in base["findings"]}
    hdr, frames = load_frames(src)
    idx = server_frames(frames)
    if not idx:
        check("定位 ServerHello 帧", False); return
    i = idx[0]
    pl = bytearray(tcp_payload(frames[i][4]))
    # ServerHello：记录头 5B + 握手头 4B，扩展块长度在末尾；简单地把
    # supported_versions(0x002B) 追加进扩展块并同步三处长度字段
    ext = bytes.fromhex("002b00020304")
    rec_len = struct.unpack("!H", pl[3:5])[0]
    hs_len = int.from_bytes(pl[6:9], "big")
    # 扩展块总长度位于 ServerHello 体内，定位方式：跳过 version/random/sid/suite/comp
    p = 9 + 2 + 32
    p += 1 + pl[p]
    p += 2 + 1
    ext_total_off = p
    ext_total = struct.unpack("!H", pl[p:p + 2])[0]
    new = (pl[:ext_total_off] + struct.pack("!H", ext_total + len(ext)) +
           pl[ext_total_off + 2:9 + hs_len] + ext + pl[9 + hs_len:])
    new = bytearray(new)
    struct.pack_into("!H", new, 3, rec_len + len(ext))
    new[6:9] = (hs_len + len(ext)).to_bytes(3, "big")
    frames[i][4] = rebuild_tcp(frames[i][4], bytes(new))
    frames[i][2] = frames[i][3] = len(frames[i][4])
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "spoof.pcap")
        save_frames(hdr, frames, out)
        r = run(out)
    got = {f["rule"] for f in r["findings"]}
    check("注入后仍判定为 TLS1.0（不采信非法扩展）",
          r["summary"].get("negotiated_version") == "TLS1.0",
          f"判定={r['summary'].get('negotiated_version')}")
    check("注入后 D01 仍然命中（高危告警未被抹掉）", "D01" in got,
          f"命中={sorted(got)}")
    check("注入行为本身被报为 P01 协议违规", "P01" in got)
    check("基线告警未丢失", base_rules <= got, f"基线={sorted(base_rules)}")


# ------------------------------------------------------------------ T3
def t3_cert_corrupt() -> None:
    print("\nT3 证书解析失败不得被当成阴性")
    src = os.path.join(SAMPLES, "b10_cert_sha1.pcap")
    hdr, frames = load_frames(src)
    # 找到含证书 DER 的帧，把 SEQUENCE 标签 0x30 改成 0x31
    done = False
    for i in server_frames(frames):
        pl = bytearray(tcp_payload(frames[i][4]))
        j = pl.find(b"\x30\x82", 20)
        if j > 0:
            pl[j] = 0x31
            frames[i][4] = rebuild_tcp(frames[i][4], bytes(pl))
            frames[i][2] = frames[i][3] = len(frames[i][4])
            done = True
            break
    if not done:
        check("定位证书 DER", False); return
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "corrupt.pcap")
        save_frames(hdr, frames, out)
        r = run(out)
    clean = not r["findings"] and not r["undetermined"]
    check("证书损坏时不给出\"干净\"结论", not clean,
          f"findings={len(r['findings'])} undetermined={len(r['undetermined'])}")
    check("明确判为不可判定", bool(r["undetermined"]),
          "; ".join(u["reason"][:40] for u in r["undetermined"]) or "无")


# ------------------------------------------------------------------ T4
def t4_snaplen() -> None:
    print("\nT4 快照截断不得被当成阴性")
    src = os.path.join(SAMPLES, "b03_tls10_legacy.pcap")
    hdr, frames = load_frames(src)
    for i in server_frames(frames):
        frames[i][4] = frames[i][4][:60]
        frames[i][2] = 60                 # caplen < origlen
        break
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "snap.pcap")
        save_frames(hdr, frames, out)
        r = run(out)
    check("截断被显式判为不可判定", bool(r["undetermined"]),
          "; ".join(u["reason"][:36] for u in r["undetermined"]) or "无")


# ------------------------------------------------------------------ T5
def t5_reorder() -> None:
    print("\nT5 乱序帧按序列号正确重组")
    src = os.path.join(SAMPLES, "b03_tls10_legacy.pcap")
    base = run(src)
    hdr, frames = load_frames(src)
    idx = server_frames(frames)
    if len(idx) < 2:
        # 服务端只有一帧时，手工把它拆成两帧再倒序，才构成有效测试
        i = idx[0]
        pl = tcp_payload(frames[i][4])
        half = len(pl) // 2
        ip = frames[i][4][14:]
        ihl = (ip[0] & 0x0F) * 4
        seq = struct.unpack("!I", ip[ihl + 4:ihl + 8])[0]
        f1 = list(frames[i]); f2 = list(frames[i])
        f1[4] = rebuild_tcp(frames[i][4], pl[:half])
        raw2 = bytearray(frames[i][4])
        struct.pack_into("!I", raw2, 14 + ihl + 4, (seq + half) & 0xFFFFFFFF)
        f2[4] = rebuild_tcp(bytes(raw2), pl[half:])
        for f in (f1, f2):
            f[2] = f[3] = len(f[4])
        frames[i:i + 1] = [f2, f1]        # 故意倒序
    else:
        frames[idx[0]], frames[idx[1]] = frames[idx[1]], frames[idx[0]]
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "reorder.pcap")
        save_frames(hdr, frames, out)
        r = run(out)
    same = ({f["rule"] for f in r["findings"]} ==
            {f["rule"] for f in base["findings"]})
    check("乱序后结论与基线一致", same,
          f"基线={sorted({f['rule'] for f in base['findings']})} "
          f"乱序后={sorted({f['rule'] for f in r['findings']})}")


# ------------------------------------------------------------------ T6
def t6_record_split() -> None:
    print("\nT6 跨记录边界的字节偏移仍然准确")
    src = os.path.join(SAMPLES, "b02_baseline_tls12.pcap")
    hdr, frames = load_frames(src)
    i = server_frames(frames)[0]
    pl = tcp_payload(frames[i][4])
    ctype, ver, rlen = struct.unpack("!BHH", pl[:5])
    body = pl[5:5 + rlen]
    cut = 20                              # 把 ServerHello 拆成 20 + 其余
    split = (struct.pack("!BHH", ctype, ver, cut) + body[:cut] +
             struct.pack("!BHH", ctype, ver, rlen - cut) + body[cut:] +
             pl[5 + rlen:])
    frames[i][4] = rebuild_tcp(frames[i][4], split)
    frames[i][2] = frames[i][3] = len(frames[i][4])
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "split.pcap")
        save_frames(hdr, frames, out)
        r = run(out)
        # 取"协商套件"那条事实的证据偏移，回读 pcap 原始字节比对
        cdir, sdir, _ = read_pcap(out)
        sside = T.parse_records(sdir.data)
        T.reassemble_handshake(sside)
        sh = None
        for m in sside.messages:
            if m.msg_type == T.HS_SERVER_HELLO:
                sh = T.parse_server_hello(m, sside)
                break
        with open(out, "rb") as f:
            blob = f.read()
        frame_no, foff = sdir.locate(sh["cipher_suite_off"])
        actual = blob[foff:foff + 2]
    expected = struct.pack("!H", sh["cipher_suite"])
    check("拆分记录后协商版本/套件判定不变",
          r["summary"].get("negotiated_suite", "").startswith("TLS_ECDHE"),
          r["summary"].get("negotiated_suite", ""))
    check("证据偏移回读的字节 == 真实套件值",
          actual == expected,
          f"回读={actual.hex()} 期望={expected.hex()}")


# ------------------------------------------------------------------ T7
def t7_fuzz(n: int = 400) -> None:
    print(f"\nT7 畸形输入模糊测试（{n} 次随机变异）")
    rng = random.Random(20260922)
    src = os.path.join(SAMPLES, "b02_baseline_tls12.pcap")
    hdr, frames0 = load_frames(src)
    crashes = []
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "fuzz.pcap")
        for k in range(n):
            frames = [list(f) for f in frames0]
            targets = server_frames(frames) + [
                i for i, f in enumerate(frames) if len(tcp_payload(f[4]))]
            i = rng.choice(targets)
            pl = bytearray(tcp_payload(frames[i][4]))
            if not pl:
                continue
            for _ in range(rng.randint(1, 4)):
                pos = rng.randrange(0, min(len(pl), 400))
                pl[pos] = rng.randrange(0, 256)
            frames[i][4] = rebuild_tcp(frames[i][4], bytes(pl))
            frames[i][2] = frames[i][3] = len(frames[i][4])
            save_frames(hdr, frames, out)
            r = run(out)
            if r.get("error"):
                crashes.append((k, r["summary"]["notes"][:1]))
    check(f"无未捕获异常（{n} 次变异）", not crashes,
          f"{len(crashes)} 次异常：{crashes[:2]}")


# ------------------------------------------------------------------ T8
def t8_reproducible() -> None:
    print("\nT8 可复现性")
    src = os.path.join(SAMPLES, "b13_cert_selfsigned_nosan.pcap")
    a, b = run(src), run(src)

    def norm(r):
        return json.dumps({"f": [(x["rule"], x["subject"], x["detail"],
                                  [p["line"] for p in x["proof"]])
                                 for x in r["findings"]],
                           "u": r["undetermined"]},
                          ensure_ascii=False, sort_keys=True)
    check("两次分析结论与证明树逐字节一致", norm(a) == norm(b))


# ------------------------------------------------------------------ T9
def t9_ontology_gate() -> None:
    """本体门禁必须真的拦得住 —— 不能是写在文档里的承诺。"""
    print("\nT9 本体门禁（未声明关系 / 元数不符 / 值域越界）")
    onto = onto_mod.load()
    cases = [
        ("未声明的关系", "cert_sighash", ("abc", "SHA1")),
        ("元数不符", "cert_sig_hash", ("abc",)),
        ("枚举值域越界", "observed", ("s1", "client_hello", "maybe")),
        ("数值参数给了字符串", "cert_validity_days", ("abc", "many")),
    ]
    for label, rel, tup in cases:
        try:
            onto.check_fact(rel, tup)
            check(f"{label} 被拦截", False, "未报错，门禁失效")
        except onto_mod.OntologyError as e:
            check(f"{label} 被拦截", True, str(e)[:52])
    # 合法事实必须放行
    try:
        onto.check_fact("cert_sig_hash", ("abc", "SHA1"))
        onto.check_fact("observed", ("s1", "client_hello", "yes"))
        check("合法事实正常放行", True)
    except onto_mod.OntologyError as e:
        check("合法事实正常放行", False, str(e)[:60])
    # 每条规则都必须绑定到真实存在的条款
    try:
        ids = onto.check_rule_clauses(BUNDLE["meta"])
        check(f"全部规则均绑定到真实条款（共 {len(ids)} 条被引用）", True)
    except onto_mod.OntologyError as e:
        check("规则条款溯源门禁", False, str(e)[:80])

    # 门禁④：`%@ ID` 标注必须与规则头一致。
    # 标注写错不影响求值，于是永远不会有人发现 —— 但界面会把 A 规则的
    # 原文指给 B 规则。所以这里真的改一份源码试试，确认它拦得住。
    ann = BUNDLE["annotations"]
    kinds = {}
    for a in ann:
        kinds[a["kind"]] = kinds.get(a["kind"], 0) + 1
    check(f"规则标注全部归类（判定 {kinds.get('finding', 0)} / "
          f"合规但弱 {kinds.get('weakness', 0)} / "
          f"边界 {kinds.get('boundary', 0)} / 视图 {kinds.get('view', 0)}）",
          sum(kinds.values()) == len(ann) and kinds.get("finding", 0) > 0)
    # 只有判定规则带严重度；边界声明与中间视图带了就是分类错了。
    # weakness 属判定规则的一种（它判了，只是判定结果不是"违规"），故同样带
    # 严重度——那是该风险属性的分级，不是违规的分级。U 组与 V 组则必须为空：
    # 给"我判不了"安一个严重度，等于把观测失败误报成缺陷。
    stray = [a["clause_id"] for a in ann
             if a["kind"] not in ("finding", "weakness") and a["severity"]]
    check("边界声明与中间视图均不带严重度", not stray,
          f"越界的子句={stray}" if stray else "14 条非告警子句均为空")

    src = BUNDLE["local_src"].replace("%@ D01", "%@ D99", 1)
    try:
        analyze_mod.index_annotations(src, "local", BUNDLE["meta"])
        bad = [a for a in analyze_mod.index_annotations(src, "local", BUNDLE["meta"])
               if a["kind"] == "finding" and a["head_id"]
               and a["head_id"] != a["rule"]]
        check("标注与规则头不一致能被检出", bool(bad),
              f"故意改坏 %@D01→%@D99，检出 {len(bad)} 处")
    except Exception as e:      # noqa: BLE001
        check("标注与规则头不一致能被检出", False, str(e)[:60])


# ------------------------------------------------------------------ T10
def t10_cross_session() -> None:
    """跨会话结论必须真的来自图上的实体对齐，而不是写死的样本名。"""
    print("\nT10 跨会话推理（知识图谱独有能力）")
    b = analyze_dir(SAMPLES)
    gfs = {g["rule"]: g for g in b["global"]["findings"]}
    check("X03 检出 ClientHello.random 跨会话重复", "X03" in gfs,
          f"涉及会话={gfs.get('X03', {}).get('sessions', [])}")
    check("X03 恰好只涉及注入的那一对会话",
          sorted(gfs.get("X03", {}).get("sessions", [])) ==
          ["b18_rng_reuse_a", "b19_rng_reuse_b"])
    check("X01 检出同一证书部署在多个端点", "X01" in gfs,
          f"涉及会话={gfs.get('X01', {}).get('sessions', [])}")
    check("X04 检出同一身份由不同证书提供", "X04" in gfs)

    # 反证：把 b19 的 random 改掉一个字节，X03/X05 必须随之消失
    hdr, frames = load_frames(os.path.join(SAMPLES, "b19_rng_reuse_b.pcap"))
    done = False
    for i, fr in enumerate(frames):
        pl = bytearray(tcp_payload(fr[4]))
        if len(pl) > 50 and pl[:1] == b"\x16" and pl[5] == 1:   # ClientHello
            pl[11] ^= 0xFF                                       # random 首字节
            frames[i][4] = rebuild_tcp(fr[4], bytes(pl))
            frames[i][2] = frames[i][3] = len(frames[i][4])
            done = True
            break
    if not done:
        check("定位 b19 的 ClientHello.random", False)
        return
    with tempfile.TemporaryDirectory() as td:
        import shutil as _sh
        for name in os.listdir(SAMPLES):
            if name.endswith(".pcap"):
                _sh.copy(os.path.join(SAMPLES, name), os.path.join(td, name))
        _sh.copy(os.path.join(SAMPLES, "ground_truth.json"), td)
        save_frames(hdr, frames, os.path.join(td, "b19_rng_reuse_b.pcap"))
        b2 = analyze_dir(td)
    rules2 = {g["rule"] for g in b2["global"]["findings"]}
    check("改掉一个字节后 X03 随之消失（结论确实来自字节比对）",
          "X03" not in rules2, f"改动后仍命中={sorted(rules2)}")


# ------------------------------------------------------------------ T11
def t11_souffle_export() -> None:
    print("\nT11 Soufflé 导出自洽性")
    # 两条互补的护栏，都是被实跑打过脸才加上的：
    #
    # ① 推导关系不得进 .input。Soufflé 会把输入事实与规则结果取并集，
    #    于是我们引擎的结论成了对方的前提，双引擎比对变成自我确认——
    #    而且全绿。A-P1 新增两个中间视图时就这样漏了，靠 .facts 恰好为空
    #    才没出错。
    # ② 抽取层发出的关系不得标 kind: derived。标错了本地毫无异常，
    #    但 Soufflé 侧收不到 .facts，以它为前提的规则集体失效。
    #    `kx_branch` 栽过一次，害 G07/G08 在 Soufflé 上少报 4 条 finding。
    onto = onto_mod.load()
    derived = {p.name for p in onto.predicates.values() if p.kind == "derived"}
    heads = {r.head.rel for r in BUNDLE["local"] + BUNDLE["global"]}
    dl = os.path.join(ROOT, "out", "souffle", "cryptoimpl.dl")
    if os.path.exists(dl):
        src = open(dl, encoding="utf-8").read()
        ins = {ln.split()[1] for ln in src.splitlines()
               if ln.startswith(".input ")}
        check("推导出的关系未被声明为 .input（否则比对变成自我确认）",
              not (ins & heads), f"既是 .input 又被推导：{sorted(ins & heads)}")
    else:
        check("已生成 out/souffle/cryptoimpl.dl", False, "先跑 tools/export_souffle.py")

    b = analyze_dir(os.path.join(ROOT, "samples"))
    emitted = {rel for r in b["results"]
               for rel, _t, _e in r.get("_facts_ev", [])}
    bad_kind = sorted(emitted & derived)
    check("抽取层发出的关系均未被标为 kind: derived",
          not bad_kind,
          f"错标为 derived：{bad_kind}（会让 Soufflé 侧收不到这些事实）")
    # 强制子进程用 UTF-8 输出：Windows 上默认按系统 locale(cp936) 写管道，
    # 这边按 utf-8 读就是一片乱码方块
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    r = subprocess.run([sys.executable, os.path.join(HERE, "export_souffle.py")],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env)
    ok = r.returncode == 0 and "自洽性校验通过" in r.stdout
    check("导出的 .decl 元数与 .facts 列数一致", ok,
          (r.stdout.strip().splitlines() or [""])[-1][:60])


def t31_dual_engine_agreement() -> None:
    """T31 双引擎逐元组一致（2026-10-06 新增）。

    论文 §8.3 说两个引擎的六个输出关系"必须逐元组一致"。此前这句话没有门禁兑现：
    export_souffle --compare 不一致时返回 2，但冻结流程不看返回码，也没有门禁读比对结果，
    凭证照发。本项读 out/souffle/compare_summary.json，断言三件事：比对存在且一致；
    比对所依据的判据指纹与当前判据一致；基准指纹与当前基准一致。
    任一不满足即判红——过期的 identical=true 不能当证据。
    """
    print("\nT31 双引擎逐元组一致")
    from cryptoimpl import selftest as _ST
    p = os.path.join(ROOT, "out", "souffle", "compare_summary.json")
    if not os.path.exists(p):
        check("T31：存在双引擎比对结果 out/souffle/compare_summary.json", False,
              "先在装有 Soufflé 的环境跑 export_souffle.py --compare")
        return
    c = json.load(open(p, encoding="utf-8"))
    check("T31：六个输出关系逐元组一致", c.get("identical") is True and len(c.get("relations", {})) >= 6,
          f"identical={c.get('identical')}，关系数 {len(c.get('relations', {}))}")
    bad = {r: (x.get("only_ours", [])[:1], x.get("only_souffle", [])[:1])
           for r, x in c.get("relations", {}).items() if not x.get("identical")}
    check("T31：无任何关系存在单边元组", not bad, f"{bad}")
    check("T31：比对所依据的判据指纹与当前判据一致",
          c.get("criteria_fingerprint") == _ST.criteria_fingerprint()["digest"],
          f"比对时 {str(c.get('criteria_fingerprint'))[:8]}，当前 {_ST.criteria_fingerprint()['digest'][:8]}")
    check("T31：比对所依据的基准指纹与当前基准一致",
          c.get("benchmark_fingerprint") == _ST.benchmark_fingerprint()["digest"],
          f"比对时 {str(c.get('benchmark_fingerprint'))[:8]}，当前 {_ST.benchmark_fingerprint()['digest'][:8]}")


def t32_evidence_enforced() -> None:
    """T32 证据声明被强制执行，路径问题的证据落到涉事证书（审稿意见 M10，2026-10-17 新增）。

    此前本体的 ``evidence: required`` 只存不查（论文 AF1 如实写了"无门禁读它"）。
    现由 ``Ontology.check_evidence`` 在加载事实时强制；本项用变异确认它真的会拒，
    并确认 C14 的 issuer_not_ca 证据指向中间证书而不是叶证书。
    """
    print("\nT32 证据声明强制 + 涉事证书定位")
    from cryptoimpl import analyze as _A, ontology as _O
    onto = _A.load_rules()["onto"]
    req = sorted(n for n, p in onto.predicates.items() if p.evidence == "required")
    check("T32：存在 evidence: required 的谓词", len(req) > 0, f"{len(req)} 个")
    rel = req[0]; arity = onto.predicates[rel].arity
    good = {"frame": 3, "file_offset": 100, "length": 4}
    for desc, ev, want_reject in (("证据缺失", None, True), ("帧号为 -1", dict(good, frame=-1), True),
                                  ("长度为 0", dict(good, length=0), True), ("合法证据", good, False)):
        try:
            onto.check_evidence(rel, ev, "T32")
            rejected = False
        except _O.OntologyError:
            rejected = True
        check(f"T32：{desc} → {'拒载' if want_reject else '放行'}", rejected == want_reject, f"{rel}/{arity}")
    # 唯一豁免：未见 ServerHello 时 protocol_profile 只能是 unknown 且无字节可指；其它取值仍须有证据
    for desc, tup, want_reject in (("protocol_profile=unknown 无证据 → 放行（豁免）", ("s", "unknown", "x"), False),
                                   ("protocol_profile=tlcp 无证据 → 拒载", ("s", "tlcp", "x"), True)):
        try:
            onto.check_evidence("protocol_profile", None, "T32", tup); rejected = False
        except _O.OntologyError:
            rejected = True
        check(f"T32：{desc}", rejected == want_reject)
    from cryptoimpl import facts as _F
    from cryptoimpl.pki import trust as _TR
    _TR.configure_for_samples(os.path.join(ROOT, "samples"))
    x = _F.extract(os.path.join(ROOT, "samples", "p04_pki_issuer_not_ca.pcap"), _A.load_params())
    evs = [ev for r, t, ev in x.facts if r == "cert_path_problem" and t[2] == "issuer_not_ca"]
    check("T32：p04 的 issuer_not_ca 证据指向链上第 1 张（中间证书）",
          len(evs) == 1 and "证书链第 1 张" in evs[0].get("label", ""),
          evs[0].get("label", "") if evs else "无该事实")

    # 审稿意见 M12：凭证绑定代码指纹。代码指纹不符 → 校准项失败（与判据指纹不符同等对待）。
    from cryptoimpl import selftest as _ST
    c1, c2 = _ST.code_fingerprint(), _ST.code_fingerprint()
    check("T32：代码指纹可复算且覆盖判据 I–III 工具", c1["digest"] == c2["digest"] and c1["files"] >= 20,
          f"{c1['digest'][:16]}…，{c1['files']} 个文件")
    bak = open(_ST.CERT_PATH, "rb").read() if os.path.exists(_ST.CERT_PATH) else None
    try:
        good_cert = {"criteria_fingerprint": _ST.criteria_fingerprint()["digest"],
                     "benchmark_fingerprint": _ST.benchmark_fingerprint()["digest"]}
        for desc, codefp, want in (("代码指纹相符 → 校准通过", c1["digest"], "operational"),
                                   ("代码指纹不符 → 判未校准", "0" * 64, "uncalibrated")):
            with open(_ST.CERT_PATH, "w", encoding="utf-8") as f:
                json.dump(dict(good_cert, code_fingerprint=codefp), f)
            st = _ST.power_on_self_test(allow_uncalibrated=True, full=False)
            check(f"T32：{desc}", st["state"] == want, st["state"])
    finally:
        if bak is not None:
            open(_ST.CERT_PATH, "wb").write(bak)


def t12_profile_isolation() -> None:
    """剖面隔离与抗规避。

    剖面是这次扩展新引入的**适用域边界**，而边界就是新的攻击面——
    与 T2 针对 supported_versions 注入的动机完全相同。这一组要证明三件事：
      ① 剖面门控没有把既有 TLS 会话判错；
      ② 伪造版本字节冒充 TLCP 不能让 D 组规则失效（gm15）；
      ③ `expected_absent` 断言的"预期不命中"全部守住——剖面隔离的正确性
         只能这样验证，用"预期命中"验证不了"D04 不该在国密会话上开火"。
    """
    print("\nT12 剖面隔离与抗规避")
    from cryptoimpl import analyze as _an
    bundle = _an.analyze_dir(os.path.join(ROOT, "samples"))
    by = {r["session"]: r for r in bundle["results"]}

    profs = {s: r["summary"].get("profile") for s, r in by.items()
             if s.startswith("b")}
    check(f"既有 {len(profs)} 个 TLS 样本全部判为 tls 剖面",
          set(profs.values()) == {"tls"}, str(sorted(set(profs.values()))))

    gm_rules = {s: {f["rule"] for f in r["findings"]}
                for s, r in by.items() if s.startswith("gm")}
    # 2026-11-02 起 G 组不再全是国密规则：G28/G29 是 TLS 族的点合法性规则（b37 就是 G29 的阳性样本）。
    # 本断言守的仍是原来那件事——**国密专属**的 G 规则不得在 TLS 样本上开火——所以把两条 TLS 族规则排除在外，
    # 而不是把断言整条删掉。
    # 2026-11-04：G30/G31（小标量私钥）剖面不限，国际与国密曲线都覆盖（b41 是 G30 的国际侧阳性），同样排除。
    G_TLS_FAMILY = {"G28", "G29", "G30", "G31"}
    check("国密专属的 G 组规则未在任何既有 TLS 样本上命中（G28–G31 为跨剖面规则，不在此列）",
          not any(any(x.startswith("G") and x not in G_TLS_FAMILY for x in {f["rule"] for f in r["findings"]})
                  for s, r in by.items() if s.startswith("b")))

    # 反向：合成 TLCP 样本上，TLS 族专属的规则一条都不该命中。
    # 剖面隔离是双向的——只验一个方向，另一个方向的门控写漏了也发现不了。
    tls_only = {"D01", "D04", "D06", "D09", "D11", "C05", "C06", "C12", "C13"}
    leak = {s: sorted({f["rule"] for f in r["findings"]} & tls_only)
            for s, r in by.items() if s.startswith("gs")
            and {f["rule"] for f in r["findings"]} & tls_only}
    check(f"TLS 族专属规则未在 "
          f"{len([s for s in by if s.startswith('gs')])} 个 TLCP 样本上命中",
          not leak, str(leak))

    # "不适用" 与 "不可判定" 不得混为一谈：TLCP 不定义 Hello 扩展，
    # 这是适用域问题，不该表现为 U06「扩展块长度不自洽」。
    bogus = [s for s, r in by.items() if s.startswith("gs")
             and any(u.get("scope") == "ext-absence"
                     for u in r.get("undetermined", []) + r.get("constant_limits", []))]
    check("TLCP 样本未被误判为『扩展块长度不自洽』（不适用 ≠ 不可判定）",
          not bogus, str(bogus))

    m = gm_rules.get("gm15_tlcp_masquerade", set())
    check("gm15：伪造 legacy_version=0x0101 冒充 TLCP 后，D01 仍然命中",
          "D01" in m, f"检出={sorted(m)}")
    check("gm15：同时报出剖面结构违规 G01", "G01" in m)
    ver = by.get("gm15_tlcp_masquerade", {}).get("summary", {}).get("negotiated_version")
    check("gm15：版本回落到记录层的 TLS1.0，而非采信被篡改的字段",
          ver == "TLS1.0", f"negotiated_version={ver}")

    m14 = gm_rules.get("gm14_profile_confusion", set())
    check("gm14：TLS 版本 + TLCP 套件的剖面混淆被 G01 检出", "G01" in m14)

    sb = _an.score(bundle)
    check(f"expected_absent 断言全部守住（{sb['absent_ok']} 项）",
          sb["absent_violated"] == 0, f"被违反 {sb['absent_violated']} 项")


def t13_params_tier() -> None:
    """参数封闭集的来源分级完整性。

    `data/params.json` 不是注册表：只有码点→标识符一层是 IANA 登记内容，
    算法分解来自 OpenSSL 的实现侧镜像，而 aead/pfs/anonymous 与群的 bits
    是本项目自行推导的。这些推导值恰恰是 D02/D03/D04/D06/D08/D12 的判定
    依据，因此每个字段都必须声明来源等级、每条派生字段都必须留下推导规则。
    """
    print("\nT13 参数封闭集来源分级")
    tier = REG.get("_tier", {})
    deriv = REG.get("_derivations", {})
    check("params.json 声明了 _tier 与 _derivations", bool(tier) and bool(deriv))

    missing = []
    for table, fields in (("cipher_suites", tier.get("cipher_suites", {})),
                          ("supported_groups", tier.get("supported_groups", {})),
                          ("signature_schemes", tier.get("signature_schemes", {}))):
        sample = next(iter(REG[table].values()))
        for k in sample:
            if k.startswith("_") or k == "source":
                continue
            if k not in fields:
                missing.append(f"{table}.{k}")
    check("每个字段都声明了 tier", not missing, f"未声明：{missing}")

    no_rule = []
    for table, fields in tier.items():
        for f, lv in fields.items():
            if lv == "derived" and f"{table}.{f}" not in deriv and \
               not any(k.startswith(f"{table}.{f}@") for k in deriv):
                no_rule.append(f"{table}.{f}")
    check("每条 derived 字段都有对应的推导规则", not no_rule, f"缺规则：{no_rule}")

    # 防回归：TLCP 的版本不在 TLS 的线性版本序上，加进去必然产生假阳性
    from cryptoimpl.facts import VERSION_RANK
    check("VERSION_RANK 未被『好心补全』加入 TLCP1.1",
          "TLCP1.1" not in VERSION_RANK,
          "详见 facts.py 中该表上方的注释与方案 §2.2 SH-1")

    gm = [c for c, r in REG["cipher_suites"].items() if r.get("profile") == "tlcp"]
    check(f"参数封闭集含 {len(gm)} 条 TLCP 套件且标明非 IANA 注册条目",
          len(gm) == 12 and all(not REG["cipher_suites"][c].get("_registered")
                                for c in gm))

    # derived 字段不是"标了 tier 就万事大吉"：它的**取值**也得跟推导规则自洽。
    # `pfs` 曾有三条手工录入的 ECDHE_/DHE_ 套件被写成 false，而 C12 正是用
    # 它选择 RFC 5246 §7.4.2 的分支——一个数据错误直接变成证书层的错误结论
    # （要求 ECDHE_RSA 证书置 keyAgreement 而非 digitalSignature）。
    # 这类错误 tier 门禁一个都拦不住，必须单独对账。
    bad_pfs = [c for c, v in REG["cipher_suites"].items()
               if ("_ECDHE_" in v["iana_name"] or "_DHE_" in v["iana_name"])
               != bool(v["pfs"]) and v.get("profile", "tls") == "tls"
               and not v["iana_name"].startswith("TLS_AES")
               and not v["iana_name"].startswith("TLS_CHACHA")
               and "_anon_" not in v["iana_name"]]
    check("pfs 取值与 IANA 名中的 ECDHE_/DHE_ 标识自洽",
          not bad_pfs, f"不自洽：{[(c, REG['cipher_suites'][c]['iana_name']) for c in bad_pfs[:4]]}")

    # C12 的分支表必须覆盖它声称覆盖的 kx。表外的 kx 属适用域之外（不判定），
    # 但 rule_meta 的 spec 里声称覆盖的那几个必须真的在表里。
    src = BUNDLE["local_src"]
    declared = {ln.split('"')[1] for ln in src.splitlines()
                if ln.startswith("kx_requires_ku(")}
    check("C12 的 kx_requires_ku 覆盖 RFC 5246 §7.4.2 表中的 RSA / RSA_PSK / DH / ECDH",
          {"RSA", "RSAPSK", "DH", "ECDH"} <= declared, f"表内={sorted(declared)}")


def certs_of(path: str) -> list:
    """从 pcap 里抠出 Certificate 消息里的全部证书 DER。"""
    _cdir, sdir, _meta = read_pcap(path)
    sside = T.parse_records(sdir.data)
    T.reassemble_handshake(sside)
    for m in sside.messages:
        if m.msg_type == T.HS_CERTIFICATE:
            return [d for d, _off in T.parse_certificate(m, sside, False)]
    return []


def asn1_objects(der: bytes) -> dict:
    """用 `openssl asn1parse` 独立解析，返回 {绝对偏移: OBJECT 的打印名}。

    这是一个**真正独立的预言机**：OpenSSL 的解析器与本项目的 certder.py
    没有任何共享代码，却都要对同一段字节给出"哪个偏移上是哪个 OID"。
    两者一致，才能说 certder 的偏移不是自洽的胡说。
    """
    out = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-i"],
                         input=der, capture_output=True).stdout.decode(
                             "utf-8", "replace")
    objs = {}
    for line in out.splitlines():
        if "prim:" not in line or "OBJECT" not in line:
            continue
        # asn1parse 的一行形如
        #     37:d=3  hl=2 l=   8 prim:    OBJECT            :SM2-with-SM3
        # 注意 `prim:` 与 `OBJECT` 之间有空格，按 ":OBJECT" 切会切不中，
        # 得到空值——那会让这道门禁变成"永远通过"。
        head, _, val = line.partition("OBJECT")
        try:
            off = int(head.split(":", 1)[0].strip())
        except ValueError:
            continue
        name = val.split(":", 1)[-1].strip()
        if name:
            objs[off] = name
    return objs


# OID → OpenSSL 打印名。只列本次判定链上用到的，不求全——
# 没核对过的条目混进来，交叉验证就会变成"两边都照抄同一张错表"。
OID_PRINT_NAME = {
    "1.2.156.10197.1.501": "SM2-with-SM3",
    "1.2.156.10197.1.301": "sm2",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.3.1.7": "prime256v1",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.1": "rsaEncryption",
}


def t14_sm2_cert_cross_check() -> None:
    """SM2 证书的字段与**偏移**交叉验证。

    与 T1 同构，但多验一件事：T1 只比对字段值，这里还要比对
    `certder.py` 给出的**绝对字节偏移**是否落在 OpenSSL 认为的同一个
    OBJECT 上。偏移对不上，"结论可展开到 pcap 字节"这句话就是空的——
    界面上高亮的那几个字节会指向别处，而值恰好对了还看不出来。

    之所以现在能做这件事：stock OpenSSL 3.0 完整支持 SM2 证书解析（实测），
    于是我们对自写的 DER 解析器有一个真正独立的第三方预言机。
    """
    print("\nT14 SM2 证书字段与偏移交叉验证（对照 openssl asn1parse / x509）")
    from cryptoimpl import certder as CD

    gs = sorted(f[:-5] for f in os.listdir(SAMPLES)
                if f.startswith("gs") and f.endswith(".pcap"))
    check(f"发现 {len(gs)} 个合成 TLCP 证书样本", len(gs) >= 8, str(gs[:3]))

    n_cert, bad_off, bad_val, bad_field = 0, [], [], []
    odd_point = []        # openssl 连点都渲染不出来的证书
    off_curve_agree = []  # 我们判不在曲线上、openssl 也加载不出公钥的证书
    for sid in gs:
        ders = certs_of(os.path.join(SAMPLES, f"{sid}.pcap"))
        for i, der in enumerate(ders):
            n_cert += 1
            info = CD.parse_cert_der(der)
            objs = asn1_objects(der)
            for key_off, key_oid, label in (
                    ("sig_alg_off", "sig_alg_oid", "外层 signatureAlgorithm"),
                    ("tbs_sig_alg_off", "tbs_sig_alg_oid", "tbs.signature"),
                    ("spki_alg_off", "spki_alg_oid", "SPKI.algorithm")):
                off, oid = info[key_off], info[key_oid]
                if off not in objs:
                    bad_off.append(f"{sid}#{i} {label} 偏移 {off} 处 OpenSSL 不认为是 OBJECT")
                    continue
                want = OID_PRINT_NAME.get(oid, oid)
                if objs[off] != want:
                    bad_val.append(f"{sid}#{i} {label}: 我们={oid}({want}) "
                                   f"OpenSSL={objs[off]}")
            # 有效期、公钥位长、KeyUsage、EKU 与 `openssl x509 -text` 比对
            txt = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-noout", "-text"],
                input=der, capture_output=True).stdout.decode("utf-8", "replace")
            k = CD.classify_key(info)
            if k.get("point_validity") == "off_curve":
                # **这一次拿第三方当预言机是正当的，理由与上面两次失败相反。**
                # 前两次要求 openssl 认同的是"点编码是否符合国密剖面的偏好"
                # ——那是剖面规定，openssl 没有义务知道。
                # 这里要求它认同的是"(x,y) 是否满足曲线方程"，
                # 这是**实现无关的数学事实**：任何正确的 EC 实现都必须同意。
                # 实测 openssl x509 对该证书打印 `Unable to load Public Key`，
                # 与我们的 G21 判定方向一致 —— 这是来自独立实现的交叉确认，
                # 比我们自己算一遍要硬。
                if ("Public-Key: (256 bit)" in txt
                        and "Unable to load Public Key" not in txt):
                    bad_field.append(
                        f"{sid}#{i} 我们判该点不在曲线上，openssl 却成功加载了"
                        f"公钥——两者必有一错，且这是纯数学问题，不存在剖面分歧")
                else:
                    off_curve_agree.append(f"{sid}#{i}")
            elif k["key_type"] == "SM2" and not k["point_anomaly"]:
                if "Public-Key: (256 bit)" not in txt:
                    bad_field.append(f"{sid}#{i} 公钥位长与 openssl 不符")
                if info["pubkey_point_len"] != 65:
                    bad_field.append(f"{sid}#{i} 公钥点长 {info['pubkey_point_len']} ≠ 65")
            elif k["point_anomaly"]:
                # 这里的断言前后被实跑推翻过两次，记下来免得重蹈：
                #   ① 最初断言"我们判为点异常的证书，openssl 也必须拒绝"——错。
                #      gs08 注入的首字节 0x06 是 X9.62 的**混合点**编码，
                #      在 X9.62 下合法，openssl 加载该证书退出码为 0。
                #   ② 改成"openssl 打印的公钥点必须与我们读的逐字节相同"——也错。
                #      openssl 对这类点**退出码 0、却根本不打印公钥段**，
                #      既不报错也不输出，无从比对。
                # 两次都栽在同一件事上：**拿第三方工具的"判断"当预言机**。
                # 正确用法是只取它的**字节**：它打印了点就逐字节比对，没打印
                # 就如实记下"它也渲染不出来"——那是对我们判为异常的一个旁证，
                # 但不能反过来要求它必须拒绝。
                txt_hex = re.sub(r"[^0-9a-f]", "", txt.lower())
                ours = info["pubkey_point"].hex()
                if "pub:" in txt and ours not in txt_hex:
                    bad_field.append(f"{sid}#{i} openssl 打印了公钥点，"
                                     f"但与我们从 DER 读出的不一致")
                elif "pub:" not in txt:
                    odd_point.append(f"{sid}#{i}")
            e = info["extensions"].get(CD.OID_KEY_USAGE)
            if e:
                ours = set(CD.key_usage_bits(der, e))
                # openssl 打印的用途名与 RFC 5280 的比特名大小写/空格不同，
                # 做一次归一化再比；不归一化会得到"永远通过"的假门禁。
                norm = txt.lower().replace(" ", "").replace("-", "")
                alias = {"digitalSignature": "digitalsignature",
                         "nonRepudiation": "nonrepudiation",
                         "keyEncipherment": "keyencipherment",
                         "dataEncipherment": "dataencipherment",
                         "keyAgreement": "keyagreement",
                         "keyCertSign": "certificatesign",
                         "cRLSign": "crlsign"}
                for b in ours:
                    if alias.get(b, b.lower()) not in norm:
                        bad_field.append(f"{sid}#{i} KeyUsage `{b}` openssl 未列出")
    check(f"{n_cert} 张证书的三处 OID 偏移与 openssl asn1parse 逐一对齐",
          not bad_off, "；".join(bad_off[:3]))
    check("三处 OID 的取值与 openssl 一致", not bad_val, "；".join(bad_val[:3]))
    check("公钥位长 / 点长 / KeyUsage 置位集合与 openssl x509 一致",
          not bad_field, "；".join(bad_field[:3]))
    # 不是断言，是把观测记下来：我们判为点结构异常的证书，openssl 也渲染不出
    # 公钥段。方向一致，可作旁证；但 openssl 并不拒绝该证书，所以这条
    # **只报告不判定**——第三方工具的判断不能当作本剖面的判据。
    # 与上一条的区别必须说清：上一条是"仅作旁证、不判定"，因为它涉及的是
    # 剖面偏好；这一条**是判定**，因为点是否在曲线上是实现无关的数学事实。
    check(f"我们判『点不在曲线上』的证书，openssl 也加载不出公钥"
          f"（独立实现的交叉确认，非剖面偏好）",
          not [x for x in bad_field if "openssl 却成功加载" in x],
          f"{len(off_curve_agree)} 张一致：{off_curve_agree[:3]}"
          if off_curve_agree else "本批无点不在曲线上的证书")
    check(f"点结构异常的证书 openssl 亦无法渲染公钥（方向一致，仅作旁证）",
          True, f"{len(odd_point)} 张：{odd_point[:3]}" if odd_point else "本批无此类证书")

    # 两种 SPKI 编码都要被正确区分——这是 G10 的全部判据。
    # ⚠ 只断言"两种形式的计数都 > 0"是**对称**的：把 classify_key 里两个
    #   分支整体互换，计数依旧都 > 0，这一项照样通过。所以必须拿 OpenSSL
    #   独立读出的那对 OID 来判定形式，再与我们的 form 逐张对账。
    forms, form_bad = {}, []
    for sid in gs:
        for der in certs_of(os.path.join(SAMPLES, f"{sid}.pcap")):
            info = CD.parse_cert_der(der)
            ours = CD.classify_key(info)["form"]
            forms[ours] = forms.get(ours, 0) + 1
            objs = asn1_objects(der)
            alg = objs.get(info["spki_alg_off"], "")
            prm = objs.get(info["spki_param_off"], "")
            if alg == "id-ecPublicKey" and prm == "sm2":
                want = "ec_named_curve"
            elif alg == "sm2":
                want = "algorithm_oid"
            else:
                want = "other"
            if ours != want:
                form_bad.append(f"{sid}: 我们={ours} openssl 读出=({alg},{prm})→{want}")
    check("每张证书的 SPKI 编码形式判定与 openssl 独立读出的 OID 对一致",
          not form_bad, "；".join(form_bad[:3]))
    check("基准同时覆盖 ec_named_curve 与 algorithm_oid 两种 SPKI 编码",
          forms.get("ec_named_curve", 0) > 0 and forms.get("algorithm_oid", 0) > 0,
          str(forms))


def t15_cert_sensitivity() -> None:
    """证书层结论的单点扰动敏感性。

    与 T10（改一个 random 字节 X03 必须消失）同一方法论：证明结论来自
    **字节内容**，而不是样本文件名或某处写死的标签。这里做两件事：

      ① 把 gs01（阴性基线）签名证书的 KeyUsage 比特翻掉 digitalSignature，
         断言 G04 精确出现；
      ② 把 gs06（G10 阳性）换成 gs01 的证书，断言 G10 精确消失。

    做法是重建整个 pcap 而不是就地改字节，这样 TCP/IP 校验和会重算，
    产出的样本仍可用 Wireshark 打开复核。
    """
    print("\nT15 证书层结论的单点扰动敏感性")
    from cryptoimpl import certder as CD
    import tools.gen_gm_cert_samples as G          # noqa: PLC0415

    base = os.path.join(SAMPLES, "gs01_tlcp_cert_baseline.pcap")
    if not os.path.exists(base):
        check("gs01 基线存在", False, "缺少合成样本，先跑 gen_gm_cert_samples.py")
        return
    ders = certs_of(base)
    r0 = run(base)
    rules0 = {f["rule"] for f in r0["findings"]}
    check("gs01 基线上证书层规则一条都不命中",
          not any(x in rules0 for x in
                  ("G04", "G05", "G06", "G07", "G08", "G09", "G10", "G17")),
          f"检出={sorted(rules0)}")

    # ① KeyUsage 单比特扰动
    info = CD.parse_cert_der(ders[0])
    e = info["extensions"][CD.OID_KEY_USAGE]
    tag, hdr, ln, voff, _ = CD.read_tlv(ders[0], e["off"])
    # BIT STRING 内容：[unused bits][数据…]，digitalSignature 是第一个数据
    # 字节的最高位。只翻这一个比特，别的什么都不动。
    flipped = bytearray(ders[0])
    flipped[voff + 1] ^= 0x80
    before = set(CD.key_usage_bits(ders[0], e))
    after = set(CD.key_usage_bits(bytes(flipped), e))
    check("翻转一个比特后 KeyUsage 解析结果恰好少了 digitalSignature",
          before - after == {"digitalSignature"} and not after - before,
          f"{sorted(before)} → {sorted(after)}")

    # 每次调用独占一个目录。原来写死 /tmp/t15_ku_flip.pcap：mutation_gates.py 多分片并行复跑时，
    # 各分片共用 /tmp，一个分片可能读到另一个分片写了一半的 pcap → 门禁被**假性**判红。
    # 2026-09-30 在 docker 12 分片下实测多"杀"了 2 个变异体（gm.dl #355、#672），串行复跑证实二者不红。
    tmp = os.path.join(tempfile.mkdtemp(prefix="t15_"), "t15_ku_flip.pcap")
    G.build_pcap(tmp, [bytes(flipped)] + ders[1:],
                 suite=G.SUITE_ECC_SM4_GCM_SM3, server_ip="10.0.9.91",
                 c_rnd=bytes(range(32)), s_rnd=bytes(range(32, 64)),
                 ts=r0["summary"]["capture_meta"]["first_frame_ts"])
    r1 = run(tmp)
    rules1 = {f["rule"] for f in r1["findings"]}
    # 改 KeyUsage 一个比特就改了 TBS 字节，CA 对原 TBS 的签名随之失效——引入证书路径验证后
    # C15（到不了信任锚）同时出现是真实后果，不是连带误报。证书层其它结论仍不得出现。
    check("扰动后 G04 精确出现，且除签名失效带来的 C15 外未连带出现其它证书层结论",
          rules1 - rules0 == {"G04", "C15"}, f"新增={sorted(rules1 - rules0)}")

    # ② 被撤销的判据必须保持撤销。gs06 的两张端实体证书用的是
    #    {SM2 OID, SM2 OID} 形式的 SPKI，原 G10 曾判它"编码偏差"；
    #    核对 GM/T 0015-2023 原文后发现规范性附录把 id-ecPublicKey 与
    #    SM2 OID **并列为合法取值**，该判据不成立、整条撤下。
    #    这条断言守的就是"别再凭直觉把它加回来"。
    g6 = os.path.join(SAMPLES, "gs06_spki_algorithm_oid.pcap")
    if os.path.exists(g6):
        r6 = run(g6)
        m6 = {f["rule"] for f in r6["findings"]}
        forms = [c["spki_form"] for c in r6["summary"]["certs"]]
        check("gs06：SPKI 为 algorithm_oid 形式的证书不产生任何结论"
              "（G10 已按原文撤销）",
              not m6 and "algorithm_oid" in forms,
              f"检出={sorted(m6)} 形式={forms}")
        # 编码形式仍须作为事实留在图谱里，供复核层查看——撤销的是结论，
        # 不是观测。同时 U19 必须把"标准二义"这件事说出来。
        scopes = {u.get("scope") for u in
                  r6.get("undetermined", []) + r6.get("constant_limits", [])}
        check("gs06：编码形式仍作为事实保留，且 U19 声明了标准在此二义",
              "spki-encoding" in scopes, f"边界={sorted(scopes)}")
    else:
        check("gs06 样本存在", False, "先跑 tools/gen_gm_cert_samples.py")

    # ③ 剖面感知的角色赋值：TLCP 下第二张证书必须也是 leaf（消除 SH-3）
    roles = [c["role"] for c in r0["summary"]["certs"]]
    check("TLCP 剖面下 idx0/idx1 均为 leaf、idx2 为 chain（加密证书不再逃检）",
          roles[:3] == ["leaf", "leaf", "chain"], str(roles))
    b02 = run(os.path.join(SAMPLES, "b02_baseline_tls12.pcap"))
    troles = [c["role"] for c in b02["summary"]["certs"]]
    check("TLS 剖面下仍为 idx0=leaf、其余 chain（角色赋值未被改错）",
          troles[0] == "leaf" and set(troles[1:]) <= {"chain"}, str(troles))

    # ④ 闭世界前提必须真的在挡事——每条带否定的证书规则都要有一个
    #    "前提不成立所以沉默"的样本，否则把前提删掉也不会有门禁失败。
    g9 = os.path.join(SAMPLES, "gs09_cert_no_keyusage.pcap")
    if os.path.exists(g9):
        r9 = run(g9)
        # 只看两张端实体证书：链上的 CA 证书带 keyCertSign/cRLSign 是正常的，
        # 把它算进来这条断言就永远不可能成立。
        ku = [c["ku_ext"] for c in r9["summary"]["certs"] if c["role"] == "leaf"]
        m9 = {f["rule"] for f in r9["findings"]}
        check("gs09：证书无 KeyUsage 扩展时 G04/G05 保持沉默（闭世界前提生效）",
              ku and not any(ku) and not ({"G04", "G05"} & m9),
              f"leaf ku_ext={ku} 检出={sorted(m9)}")
    else:
        check("gs09 样本存在", False, "先跑 tools/gen_gm_cert_samples.py")

    # ⑤ C12 / C13 必须真的有正反两面的证据。既有 23 个样本的叶证书全无
    #    KeyUsage/EKU 扩展，这两条规则一度在整个基准上从未开火——
    #    那时把它们的剖面前提整条删掉，所有门禁照样全绿。
    pos = run(os.path.join(SAMPLES, "b24_cert_ku_mismatch.pcap")) \
        if os.path.exists(os.path.join(SAMPLES, "b24_cert_ku_mismatch.pcap")) else None
    neg = run(os.path.join(SAMPLES, "b25_cert_ku_correct.pcap")) \
        if os.path.exists(os.path.join(SAMPLES, "b25_cert_ku_correct.pcap")) else None
    if pos and neg:
        mp = {f["rule"] for f in pos["findings"]}
        mn = {f["rule"] for f in neg["findings"]}
        check("b24：KeyUsage 与协商用途不符 → C12 命中；EKU 无 serverAuth → C13 命中",
              {"C12", "C13"} <= mp, f"检出={sorted(mp)}")
        check("b25：同样带 KeyUsage/EKU 但置位正确 → C12/C13 均不命中",
              not ({"C12", "C13"} & mn), f"检出={sorted(mn)}")
    else:
        check("C12/C13 的正反样本存在", False, "先跑 tools/gen_tls_ku_samples.py")


def _server_port(frames: list) -> int:
    """从第一条有载荷的帧推出服务端端口。

    不能沿用 server_frames() 里写死的 443——真实 Tongsuo 采集跑在
    14501–14508 上，写死端口会让整组断言静默地一条都不执行（空集恒真）。
    """
    for fr in frames:
        data = fr[4]
        if len(data) >= 34 and tcp_payload(data):
            ip = data[14:]
            ihl = (ip[0] & 0x0F) * 4
            return struct.unpack("!H", ip[ihl + 2:ihl + 4])[0]
    raise RuntimeError("pcap 里找不到带载荷的帧")


def _dir_frames(frames: list, port: int, *, to_server: bool) -> list:
    out = []
    for i, fr in enumerate(frames):
        data = fr[4]
        if len(data) < 34 or not tcp_payload(data):
            continue
        ip = data[14:]
        ihl = (ip[0] & 0x0F) * 4
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        if (dport == port) if to_server else (sport == port):
            out.append(i)
    return out


def _edit_handshake(path: str, out_path: str, hs_type: int, *,
                    to_server: bool, edit) -> bool:
    """在指定方向上找到第一条 hs_type 握手消息，用 edit(body) 换掉它的 body。

    握手长度（3 字节）与记录长度（2 字节）随之重算，因此 body 可以变长——
    G11 的阴性变异要往 CKE 里插 2 字节前缀，正是这种情形。
    """
    hdr, frames = load_frames(path)
    port = _server_port(frames)
    for idx in _dir_frames(frames, port, to_server=to_server):
        payload = bytearray(tcp_payload(frames[idx][4]))
        pos, changed = 0, False
        while pos + 5 <= len(payload):
            ctype = payload[pos]
            rlen = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
            rec_body = payload[pos + 5:pos + 5 + rlen]
            if ctype == 22 and len(rec_body) >= 4 and rec_body[0] == hs_type:
                blen = int.from_bytes(rec_body[1:4], "big")
                body = bytes(rec_body[4:4 + blen])
                new_body = edit(body)
                if new_body is None:
                    return False
                new_rec = (bytes([hs_type])
                           + len(new_body).to_bytes(3, "big") + new_body
                           + bytes(rec_body[4 + blen:]))
                payload[pos:pos + 5 + rlen] = (
                    payload[pos:pos + 3]
                    + bytearray(struct.pack("!H", len(new_rec))) + new_rec)
                changed = True
                break
            pos += 5 + rlen
        if changed:
            frames[idx][4] = rebuild_tcp(frames[idx][4], bytes(payload))
            frames[idx][2] = frames[idx][3] = len(frames[idx][4])
            save_frames(hdr, frames, out_path)
            return True
    return False


def t16_tlcp_kx_rules() -> None:
    """G11 / G12 / V11 / V12 / U20 —— 握手层国密规则的有效性与敏感性。

    G11 是全基准里唯一"无注入、无合成"的规范违规阳性，所以这一组的要求比
    别处更严。四件事必须分别证明，缺一件这组断言就会变成自我确认：

      ① G11 在 4 份真实 Tongsuo ECDHE 采集上命中，且证据偏移落在 CKE 上；
      ② 阴性规则**可达**——往 gm10 的 CKE 里插回那 2 字节前缀，G11 必须消失
         且 V11 必须点亮。不做这一步，V11 是死代码也看不出来
         （实测：它在全基准 45 个样本上确实一次都没点亮过）；
      ③ G12 有阳性——把 SKE 的命名曲线从 0x0029 改成 0x0017，G12 必须出现
         且 V12 必须熄灭。只有 V12 常亮而 G12 从未开火，等于判据方向未验证；
      ④ ECC 分支的"不确认"是**非空**前提下的不确认——必须先断言
         `cke_layout=u16_prefixed` 这条事实确实存在，否则"V11 没在 ECC 上开火"
         可能只是因为事实压根没发出来，断言是空集恒真。
    """
    print("\nT16 TLCP 握手层规则（G11/G12/V11/V12/U20）")
    b = analyze_dir(SAMPLES)
    by = {r["session"]: r for r in b["results"]}
    real = sorted(s for s in by if re.match(r"^gm\d+_t8", s))
    ecdhe = [s for s in real if "ecdhe" in s]
    ecc = [s for s in real if "ecdhe" not in s]

    check(f"真实 Tongsuo 采集已入册并被流水线分析（{len(real)} 份）",
          len(real) == 8 and len(ecdhe) == 4 and len(ecc) == 4,
          f"ECDHE={ecdhe} ECC={ecc}")

    hit = [s for s in ecdhe if "G11" in {f["rule"] for f in by[s]["findings"]}]
    check("G11 在 4 份真实 ECDHE 采集上全部命中（无注入、无合成）",
          len(hit) == 4, f"命中={hit}")

    # 证据必须指向 CKE 本身的那 69 个字节，而不是随便一处偏移。
    # 只断言"有证据"是不够的：剖面判定与套件码点各自也带证据，
    # 光看条数，CKE 那条漏掉了也察觉不到。
    ev_ok, ev_detail = [], {}
    for s in ecdhe:
        f = next((f for f in by[s]["findings"] if f["rule"] == "G11"), None)
        cke = [e for e in (f or {}).get("evidence", [])
               if e.get("length") == 69
               and str(e.get("bytes", "")).startswith("030029")
               and e.get("file_offset", -1) > 0
               and e.get("direction") == "client→server"]
        ev_ok.append(len(cke) == 1)
        ev_detail[s] = [(e["file_offset"], e["length"], e["bytes"][:12])
                        for e in cke]
    check("G11 的字节证据精确落在 69 字节裸 CKE 上（客户端方向、0300 29 开头）",
          all(ev_ok), str(ev_detail))

    # ④ 非空前提：ECC 分支确实发出了 u16_prefixed 事实
    ecc_facts = {s: [t for rel, t in by[s]["facts"]
                     if rel == "cke_layout"] for s in ecc}
    check("ECC 分支确实发出 cke_layout=u16_prefixed（故『V11 未确认』非空集恒真）",
          all(any(t[-1] == "u16_prefixed" for t in v) for v in ecc_facts.values()),
          str({k: v for k, v in list(ecc_facts.items())[:2]}))
    # 断言收窄到 G11/G12 两条**密钥交换分支相关**的阴性规则，而不是
    # "ECC 分支上不得有任何 confirmed"。后者把本条要守的事说得过宽了：
    # G03（双证书齐备）在 ECC 分支上点亮是**正确行为**——ECC 恰恰是
    # GB/T 38636 表 3 要求双证书的三个分支之一。G03 入册时这条就撞红了，
    # 红得没有道理，是断言本身写得比它声称要守的事更宽。
    # 与 gm02 那处（原写 confirmed == {G11,G12}）是同一类问题。
    ecc_kx_conf = {s: sorted({c["rule"] for c in by[s].get("confirmed", [])}
                             & {"G11", "G12"}) for s in ecc}
    check("ECC 分支上 V11/V12 均不确认（守卫载荷：SM2Cipher 不是 ClientECDHEParams）",
          all(not v for v in ecc_kx_conf.values()), str(ecc_kx_conf))

    # ---- G03 双证书：判据方向与适用域 -------------------------------
    #
    # G03 的阳性只能靠裁剪得到——Tongsuo 与 gotlcp 的服务端都强制配置双证书，
    # 少一张起不来，"只发一张证书"是标准允许被违反、而现有实现不会违反的情形。
    # 正因为没有天然阳性，这组断言必须把两个方向都钉死，否则规则写错了也看不出来。
    g03 = next((s for s in by if s.startswith("gm33_")), None)
    check("G03 的阳性样本 gm33（裁掉加密证书）已入册", g03 is not None)
    if g03:
        r33 = by[g03]
        roles33 = [t for rel, t in r33["facts"] if rel == "tlcp_cert_role"]
        check("gm33 确实只剩一张终端证书（裁剪生效，非规则误判）",
              len(roles33) == 1, f"tlcp_cert_role={roles33}")
        check("gm33 上 G03 命中",
              "G03" in {f["rule"] for f in r33["findings"]},
              f"检出={sorted({f['rule'] for f in r33['findings']})}")
        check("gm33 上 G03 的阴性规则不开火（finding 与 confirmed 互斥）",
              "G03" not in {c["rule"] for c in r33.get("confirmed", [])},
              f"confirmed={sorted({c['rule'] for c in r33.get('confirmed', [])})}")
        # 源样本必须反向：同一份采集，只差那一张证书。
        src = next((s for s in by if s.startswith("gm01_")), None)
        if src:
            check("源样本 gm01 上 G03 不命中、阴性规则点亮（判据方向两侧都验过）",
                  "G03" not in {f["rule"] for f in by[src]["findings"]}
                  and "G03" in {c["rule"] for c in by[src].get("confirmed", [])},
                  f"gm01 findings={sorted({f['rule'] for f in by[src]['findings']})} "
                  f"confirmed={sorted({c['rule'] for c in by[src].get('confirmed', [])})}")
        # 适用域：IBC/IBSDH 分支的 Certificate 装的是标识与公共参数而非证书，
        # 套双证书要求是范畴错误。策略表里不得混入这两个分支。
        dual = {t[0] for rel, t in r33["facts"] if rel == "tlcp_dual_cert_branch"}
        if not dual:                       # 策略事实由规则文本给出，未必进 facts
            dual = set(re.findall(r'tlcp_dual_cert_branch\("([A-Z]+)"\)',
                                  open(os.path.join(ROOT, "rules", "gm.dl"),
                                       encoding="utf-8").read()))
        check("G03 适用域为 RSA/ECC/ECDHE 三分支，且不含 IBC/IBSDH（范畴错误）",
              dual == {"RSA", "ECC", "ECDHE"}, f"策略表={sorted(dual)}")

    sb = analyze_mod.score(b)
    check(f"expected_confirmed 全部点亮（{sb['confirmed_ok']} 项）",
          sb["confirmed_missing"] == 0, f"缺失 {sb['confirmed_missing']} 项")
    check(f"expected_confirmed_absent 全部守住（{sb['confirmed_absent_ok']} 项）",
          sb["confirmed_absent_violated"] == 0,
          f"被违反 {sb['confirmed_absent_violated']} 项")

    base = os.path.join(SAMPLES, "gm10_t850p2_ecdhe_gcm.pcap")
    td = tempfile.mkdtemp(prefix="t16_")      # 同 T15：固定文件名在并行复跑下会互相覆盖

    # ② V11 可达性：把标准要求的 2 字节向量前缀插回去
    fixed = os.path.join(td, "t16_cke_prefixed.pcap")
    ok = _edit_handshake(
        base, fixed, 16, to_server=True,
        edit=lambda body: (struct.pack("!H", len(body)) + body
                           if len(body) == 69 and body[0] == 3 else None))
    if not ok:
        check("能定位并改写 gm10 的 ClientKeyExchange", False, "未找到 69 字节裸 CKE")
    else:
        r = run(fixed)
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("插回 2 字节前缀后 G11 消失（结论来自字节，不是文件名）",
              "G11" not in rules, f"检出={sorted(rules)}")
        check("插回 2 字节前缀后 V11 点亮（阴性规则可达，不是死代码）",
              "G11" in conf, f"confirmed={sorted(conf)}")

    # ③ G12 阳性：命名曲线 curveSM2(0x0029) → secp256r1(0x0017)
    curved = os.path.join(td, "t16_ske_curve.pcap")

    def _bend(body: bytes):
        if len(body) < 3 or body[0] != 3 or body[1:3] != b"\x00\x29":
            return None
        return body[:1] + b"\x00\x17" + body[3:]

    ok = _edit_handshake(base, curved, 12, to_server=False, edit=_bend)
    if not ok:
        check("能定位并改写 gm10 的 ServerKeyExchange 命名曲线", False,
              "未找到 03 00 29 开头的 SKE")
    else:
        r = run(curved)
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("改掉命名曲线后 G12 命中（判据方向已验证，不只有阴性）",
              "G12" in rules, f"检出={sorted(rules)}")
        check("改掉命名曲线后 V12 熄灭", "G12" not in conf,
              f"confirmed={sorted(conf)}")

    # ④ G19 线上点编码：SKE 侧首字节 04→06（定长），CKE 侧换压缩点（变长）
    #
    # 这两项测的是"判据方向"，与 gm27/gm28 两份入册样本互补：入册样本证明
    # 规则在基准上会开火，这里证明**同一份合规样本改一处点编码就会翻转**——
    # 后者排除的是"规则其实靠别的什么东西命中"。基底刻意选 gm02（合规基线），
    # 因为只有它的 CKE 是 u16_prefixed 形态，改完仍走判据 A、不会掉进 U20。
    gm02_path = os.path.join(SAMPLES, "gm02_gotlcp_ecdhe_gcm.pcap")

    hyb = os.path.join(td, "t16_ske_hybrid.pcap")

    def _hybrid(body: bytes):
        if len(body) < 4 or body[0] != 3 or body[3] != 65 or body[4] != 0x04:
            return None
        return body[:4] + b"\x06" + body[5:]

    if _edit_handshake(gm02_path, hyb, 12, to_server=False, edit=_hybrid):
        r = run(hyb)
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("SKE 点首字节 04→06 后 G19 命中（混合点编码）",
              "G19" in rules, f"检出={sorted(rules)}")
        check("同一改动下 G19 的阴性规则熄灭（finding 与 confirmed 互斥）",
              "G19" not in conf, f"confirmed={sorted(conf)}")
        check("改点编码不影响 G11/G12（注入的影响面没有外溢）",
              "G11" not in rules and "G12" not in rules
              and {"G11", "G12"} <= conf, f"检出={sorted(rules)}")
    else:
        check("能定位并改写 gm02 的 ServerKeyExchange 点编码", False,
              "未找到 65 字节未压缩点的 SKE")

    comp = os.path.join(td, "t16_cke_compressed.pcap")

    def _compress(body: bytes):
        n = len(body)
        if n < 7 or struct.unpack("!H", body[0:2])[0] != n - 2 or body[2] != 3:
            return None
        if body[5] != n - 6 or body[6] != 0x04 or body[5] != 65:
            return None
        pt = body[6:6 + 65]
        cpt = bytes([0x02 + (pt[64] & 1)]) + pt[1:33]
        new = body[2:5] + bytes([len(cpt)]) + cpt
        return struct.pack("!H", len(new)) + new

    if _edit_handshake(gm02_path, comp, 16, to_server=True, edit=_compress):
        r = run(comp)
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("CKE 换成压缩点后 G19 命中（压缩点编码）",
              "G19" in rules, f"检出={sorted(rules)}")
        # 这条是本组最关键的一项：压缩点使 CKE 由 71 字节缩到 39 字节，
        # 若长度字段没同步改对，layout 会掉进 unparsable、U20 接管，
        # G19 就永远等不到判定机会。断言 G11 仍阴性 = 断言结构仍自洽。
        check("压缩点注入未破坏 CKE 的向量结构（G11 仍给阴性，未掉进 U20）",
              "G11" in conf and "G11" not in rules, f"confirmed={sorted(conf)}")
    else:
        check("能定位并改写 gm02 的 ClientKeyExchange 点编码", False,
              "未找到 71 字节合规 CKE")

    # U20：破坏 curve_type，使两条判据都不匹配
    broke = os.path.join(td, "t16_cke_broken.pcap")
    ok = _edit_handshake(
        base, broke, 16, to_server=True,
        edit=lambda body: (bytes([7]) + body[1:]
                           if len(body) == 69 and body[0] == 3 else None))
    if ok:
        r = run(broke)
        reasons = " ".join(u["reason"] for u in
                          r["undetermined"] + r.get("constant_limits", []))
        rules = {f["rule"] for f in r["findings"]}
        check("CKE 结构被破坏后 U20 声明不可判定，且 G11 不再下阳性结论",
              "结构无法识别" in reasons and "G11" not in rules,
              f"检出={sorted(rules)}")
    else:
        check("能定位并破坏 gm10 的 CKE 结构", False, "")

    # 阴性规则覆盖率：每条产出 confirmed 的规则都必须有样本点亮它。
    # V11 曾长期无样本——Tongsuo 三版 ECDHE 都缺前缀、且其服务端拒收合规编码，
    # 该实现产不出合规样本。2026-09-24 由 gotlcp（ClientECDHEParamsAsVector=true）
    # 提供真实合规字节后缺口清零，故 KNOWN_GAP 现为空集，唯一例外是 2026-09-28
    # 新增的 G22（confirmed 分支）：它需要调用方显式注册验签预言机后端
    # （`cryptoimpl/oracle/`，经 SSH 调用 Tongsuo/GmSSL/openHiTLS），本脚本
    # 默认不注册任何后端（"分析侧零外部依赖"），故常驻基准里 G22 天然点不亮。
    # T21 用真实后端（Kali VM）对同一批规则做过一次性验证，见该函数注释；
    # 这里不把"T21 验过"当成"basline 覆盖过"，两者标准不同不能互相顶替。
    KNOWN_GAP: set[str] = {"G22"}
    conf_rules = {r_.head.terms[1] for r_ in BUNDLE["local"]
                  if r_.head.rel == "confirmed" and len(r_.head.terms) >= 2
                  and isinstance(r_.head.terms[1], str)}
    lit = {c["rule"] for r_ in b["results"] for c in r_.get("confirmed", [])}
    dark = conf_rules - lit
    check(f"阴性规则覆盖：{len(conf_rules)} 条全部有样本点亮（登记缺口已清零）",
          dark == KNOWN_GAP,
          f"未点亮={sorted(dark)}（登记缺口={sorted(KNOWN_GAP)}）")

    # gm02 是 V11 的唯一载荷样本，其定义性属性必须逐字节钉住：
    # 71 字节、`00 45` 前缀。否则哪天它被换掉/重采坏了，V11 会重新变成死代码。
    gm02 = next((s for s in by if s.startswith("gm02_gotlcp")), None)
    check("V11 的阴性基线样本 gm02（gotlcp）已入册", gm02 is not None)
    if gm02:
        facts = [t for rel, t in by[gm02]["facts"] if rel == "cke_layout"]
        raw = open(os.path.join(SAMPLES, gm02 + ".pcap"), "rb").read()
        check("gm02 的 CKE 是 71 字节合规编码（含 `00 45` 向量前缀，逐字节核对）",
              b"\x16\x01\x01\x00K\x10\x00\x00G\x00E\x03\x00)" in raw,
              f"cke_layout={facts}")
        # 断言写成**包含**而非相等：gm02 是合规基线，它身上每多一条阴性
        # 结论都是好事（G19 入册后这里就从 {G11,G12} 变成了 {G11,G12,G19}，
        # 它的点确实是未压缩的）。写成相等会让"新增一条阴性规则"这种
        # 纯粹的改进动作把门禁撞红，久而久之就会有人去改断言而不是想一想。
        # 真正要守的两件事一件没松：G11/G12 必须点亮，且**不得有任何 finding**。
        conf = {c["rule"] for c in by[gm02].get("confirmed", [])}
        check("gm02 上 G11/G12 均给出阴性结论，且无任何 finding",
              {"G11", "G12"} <= conf and not by[gm02]["findings"],
              f"confirmed={sorted(conf)} "
              f"findings={sorted({f['rule'] for f in by[gm02]['findings']})}")

    # gm29 与 gm02 是**同一实现、同一 PKI、只差一个开关**的对照实验，
    # 它把 G11 的论证从"一个实现的缺陷"升级为"两个独立实现的共同默认行为"。
    # 这组断言守的是那个升级本身：一旦 gm29 被换掉或重采坏了，
    # 论文里"两个主流实现默认都不发前缀"这句话就失去实测支撑，而且
    # 不会有任何其它门禁报警——G11 的检出率照样 100%（Tongsuo 那四份还在）。
    gm29 = next((s for s in by if s.startswith("gm29_gotlcp")), None)
    check("G11 的第二实现阳性样本 gm29（gotlcp 默认开关）已入册", gm29 is not None)
    if gm29 and gm02:
        raw29 = open(os.path.join(SAMPLES, gm29 + ".pcap"), "rb").read()
        # 69 字节裸结构：握手头 10 00 00 45 紧接 03 00 29 41（无 00 45 前缀）
        _bare = b"\x10\x00\x00\x45\x03\x00\x29\x41"
        _at = raw29.find(_bare)
        check("gm29 的 CKE 是 69 字节裸结构（逐字节核对，与 Tongsuo 同形）",
              _at >= 0,
              f"`10 00 00 45 | 03 00 29 41` 于文件偏移 {_at}" if _at >= 0
              else "未找到 `10 00 00 45 | 03 00 29 41` 形态")
        check("gm29 上 G11 命中（同一实现改一个开关即翻转，非实现间差异）",
              "G11" in {f["rule"] for f in by[gm29]["findings"]},
              f"检出={sorted({f['rule'] for f in by[gm29]['findings']})}")
        # 这条是本组的要害：证明 G11 的两份 gotlcp 样本**只差那个开关**。
        # 若证书/端点也不同，"对照实验"就不成立，差异可以被归因到别处。
        c02 = {t[2] for rel, t in by[gm02]["facts"] if rel == "cert"}
        c29 = {t[2] for rel, t in by[gm29]["facts"] if rel == "cert"}
        check("gm02 与 gm29 使用完全相同的证书（对照实验的控制变量成立）",
              c02 == c29 and c02, f"gm02={sorted(c02)} gm29={sorted(c29)}")
        # 共用端点是刻意的（避免 X01 被派生关系点燃），但随机数必须互异，
        # 否则 X03/X05 会被基准自身的构造方式点燃——这里两头都钉住。
        r02 = {t[1] for rel, t in by[gm02]["facts"] if rel in ("client_random", "server_random")}
        r29 = {t[1] for rel, t in by[gm29]["facts"] if rel in ("client_random", "server_random")}
        check("gm02 与 gm29 的 Hello 随机数互异（不会自造 X03/X05）",
              not (r02 & r29), f"重复值={sorted(r02 & r29)}")


    # ---- 阳性规则覆盖率：同一道理，作用在**全部**规则上 ----------------
    #
    # 一条从未在任何样本上开火的规则，等于没有被验证过：把它的前提整句删掉
    # 也不会有任何门禁变红（这正是 C12/C13 曾经的处境）。这里不强求立刻补齐
    # 所有样本，但要求"未覆盖集合"是**显式登记**的，只能缩小、不能悄悄扩大。
    #
    # 每条的缺口原因：
    #   C10/C11        证书链/吊销类，需要多级链样本（R 组，未开工）
    #   D09/D11        TLS 版本降级的特定组合，缺注入样本
    #   D10/D13/D14    客户端侧弱参数（弱群 / 压缩），缺 ClientHello 注入样本
    #   G12            已由本组变异测试覆盖（改 SKE 曲线即命中），缺常驻样本
    #   G13/G14        RFC 8998 剖面，规则已写好、卡在样本（A-P3）
    #   P01            协议混淆前置检查，需要跨协议样本
    # 每条的缺口原因：
    #   C10/C11        证书链/吊销类，需要多级链样本（R 组，未开工）
    #   D10/D13/D14    客户端侧弱参数（弱群 / 压缩），缺 ClientHello 注入样本
    #   D11            版本降级的特定组合，缺注入样本
    #   G12            **已由本组变异测试覆盖**（改 SKE 曲线 0x0029→0x0017 即命中，
    #                  见上文断言），只是没有常驻样本。留在这里是为了不假装已覆盖。
    # 2026-09-26：D10/D13/D14 由 b26/b27/b28 补齐（客户端策略类注入），
    # 缺口由 7 条缩到 4 条。**这个集合只允许缩小**——它是"未覆盖"的登记册，
    # 不是豁免名单；新增未覆盖会让断言直接红。
    # 同日再缩一条：**G12 由 gm35 补齐**（该样本为点亮 U23 而造，把 SKE 的
    # 命名曲线改成曲线表外的 secp256r1，G12 顺带有了常驻阳性样本，
    # 不再只靠 T16 的运行时变异）。余下 3 条：C10/C11 需多级链与吊销信息
    # （属 R 组，尚无采集能力）；D11 需特定版本降级组合。
    # 2026-09-28 新增说明：G22（finding 分支）与上面 KNOWN_GAP 的 G22 是
    # 同一处缺口的两面——原因相同（默认不注册预言机后端），不重复展开。
    KNOWN_DARK = {"G22"}   # 2026-09-29：D11 由 b33/b34、C10 由 b35（兼修 cert_role）、C11 由 b36 补齐；G22 需外部验签后端
    all_rules = {k for k in BUNDLE["meta"] if not k.startswith("_")}
    # weakness 类规则同样算"开火"——覆盖率问的是"这条规则有没有被样本验证过"，
    # 与它产出的是违规还是风险属性无关。漏掉这一并集会让 G15/G16 被误记成
    # 未覆盖，进而诱导有人去放宽 KNOWN_DARK，那就把登记册变成豁免名单了。
    fired = ({f["rule"] for r_ in b["results"] for f in r_["findings"]}
             | {f["rule"] for r_ in b["results"] for f in r_.get("weaknesses", [])}
             | {f["rule"] for f in b.get("global", {}).get("findings", [])})
    dark2 = all_rules - fired
    check(f"阳性规则覆盖：{len(all_rules)} 条中 {len(fired)} 条有样本命中，"
          f"未覆盖集合与已登记缺口一致（{len(KNOWN_DARK)} 条）",
          dark2 == KNOWN_DARK,
          f"新增未覆盖={sorted(dark2 - KNOWN_DARK)}，"
          f"已补齐={sorted(KNOWN_DARK - dark2)}")

    # ---- 被否定的谓词必须"产得出来" ---------------------------------------
    #
    # 这是 2026-09-24 第一批 RFC 8998 样本入册时踩出来的一类失效，
    # 比"规则没有阳性样本"更隐蔽：`key_share_group` 被本体声明、被 G14c 当作
    # **否定前提**消费，却**从来没有任何代码发出它**。闭世界否定作用在一个
    # 永不产生的谓词上 = 无条件成立，于是两份**合规**握手一入册就双双误报 G14。
    #
    # 这类缺陷在"没有该剖面样本"的阶段完全隐身：规则不开火，覆盖率门禁只会把它
    # 记成"待补样本"，没人会想到它其实是**反向**坏的。所以这里直接断言：
    # 每个出现在否定字面量里的谓词，在全基准上至少要有一条事实。
    neg = set()
    for r_ in BUNDLE["local"] + BUNDLE["global"]:
        for lit in r_.body:
            if lit and lit[0] == "neg":
                neg.add(lit[1].rel)
    produced = {rel for r_ in b["results"] for rel, _t, _e in r_.get("_facts_ev", [])}
    for r_ in b["results"]:                     # 规则推导出来的也算"产得出来"
        produced |= {rel for rel, _t in r_["facts"]}
    derived_heads = {r_.head.rel for r_ in BUNDLE["local"] + BUNDLE["global"]}
    # 抽取层"有没有代码发它"由源码静态判定，而不是维护一张手工名单——
    # 手工名单迟早会和代码脱节，而脱节的方向恰好是"漏登记 = 门禁变松"。
    with open(os.path.join(ROOT, "cryptoimpl", "facts.py"), encoding="utf-8") as _f:
        _src = _f.read()
    emitters = set(re.findall(r'emit\(\s*"([A-Za-z_0-9]+)"', _src))

    # ① 致命：既没有任何代码发它，也不是任何规则的头 —— 否定必然恒真
    never = sorted(neg - produced - derived_heads - emitters)
    check(f"每个被否定的谓词都有产出路径（共 {len(neg)} 个否定前提）",
          not never,
          f"**无人产出、否定恒真**：{never}")

    # ② 可接受但需登记：代码会发，只是基准里没有样本触发到
    #    这类谓词上的否定在**当前基准**里同样恒真，只是原因是"缺样本"而非"缺实现"。
    UNTRIGGERED = {"cert_unparsable",      # T3 在运行时造，基准里没有坏证书样本
                   "ext_list_incomplete",  # 扩展块长度不自洽，由 T7 fuzz 触发
                   "cert_sig_oracle"}      # 需要注册预言机后端，默认基准不触发；
                                           # T21 用真实后端验证过，见该函数注释
    idle = (neg & emitters) - produced
    check(f"『有实现但基准无样本触发』的否定前提与登记一致（{len(UNTRIGGERED)} 个）",
          idle == UNTRIGGERED,
          f"新增={sorted(idle - UNTRIGGERED)}，已补样本={sorted(UNTRIGGERED - idle)}")




def _onto_variant(mutate) -> str:
    """把本体解析出来、按 mutate 改一处、dump 到临时目录，返回该目录。

    用"解析→改→dump"而不是文本替换：文本替换会被缩进与块标量的写法绊住，
    而这里要验的是**门禁**，不是 YAML 编辑技巧。丢注释无所谓，一次性夹具。
    调用方负责清理。
    """
    import shutil
    import yaml as _yaml
    td = tempfile.mkdtemp(prefix="onto_mut_")
    with open(os.path.join(onto_mod.ONTO_DIR, "cryptoproto-onto.yaml"),
              encoding="utf-8") as f:
        raw = _yaml.load(f, Loader=onto_mod._StrictLoader)
    mutate(raw)
    with open(os.path.join(td, "cryptoproto-onto.yaml"), "w",
              encoding="utf-8") as f:
        _yaml.safe_dump(raw, f, allow_unicode=True, sort_keys=False)
    shutil.copyfile(os.path.join(onto_mod.ONTO_DIR, "spec_clauses.yaml"),
                    os.path.join(td, "spec_clauses.yaml"))
    return td


def _expect_load_failure(label: str, mutate) -> None:
    """改坏本体的某处标注，断言加载期门禁真的会红。"""
    import shutil
    td = _onto_variant(mutate)
    try:
        onto_mod.load(td)
        check(f"{label} 被拦截", False, "本体照常加载，门禁对它不敏感")
    except onto_mod.OntologyError as e:
        check(f"{label} 被拦截", True, str(e).replace("\n", " ")[:56])
    except Exception as e:                                  # noqa: BLE001
        check(f"{label} 被拦截", False, f"报的不是 OntologyError：{type(e).__name__}")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def t17_absence_semantics() -> None:
    """缺失语义标注（encodes_absence）与隐藏否定盘点。

    存在的理由：Soufflé 的分层分析只看得见**语法**否定。`ext_absent`
    这类谓词语法正向、语义否定，stratum 深度算出来是 0，实际稳健性却是
    最低的一档——否定被挪进了抽取层。所以"SR 可机械计算"若不加限定就是
    过度主张。本体强制每个谓词声明 encodes_absence，把"哪些正向原子其实
    在消费一个否定"变成可静态扫出的量；这组断言验证该机制真的在工作。

    ⚠ 门禁强制的是**声明齐备**，不是声明正确。标注对不对没有预言机。
    """
    from cryptoimpl import absence as absence_mod
    print("\nT17 缺失语义标注与隐藏否定")
    onto = onto_mod.load()

    # ---- 标注完整性 ----
    n_true = sum(1 for p in onto.predicates.values()
                 if p.encodes_absence == "true")
    n_cond = sum(1 for p in onto.predicates.values()
                 if p.encodes_absence == "conditional")
    check(f"全部 {len(onto.predicates)} 个谓词均已声明 encodes_absence"
          f"（true {n_true} / conditional {n_cond}）",
          all(p.encodes_absence in onto_mod.ABSENCE_VALUES
              for p in onto.predicates.values()) and n_true + n_cond > 0)

    noteless = [p.name for p in onto.predicates.values()
                if p.encodes_absence in ("true", "conditional")
                and not p.absence_note]
    check("每个编码缺失的谓词都写明了缺失内容与判定者", not noteless,
          f"缺 note：{noteless}" if noteless else "")

    # ---- 变异测试：门禁必须对每一类改坏都敏感（实现纪律 19）----
    def drop_field(raw):
        del raw["predicates"]["session"]["encodes_absence"]

    def bad_value(raw):
        raw["predicates"]["session"]["encodes_absence"] = "probably"

    def cond_without_when(raw):
        raw["predicates"]["cke_layout"].pop("absence_when", None)

    def value_domain_drift(raw):
        # 值域里没有 bare_no_prefix —— 标注与本体值域脱节的典型形态，
        # A-P2 真实发生过一次（抽取层发的取值不在声明值域内）。
        raw["predicates"]["cke_layout"]["absence_when"] = {
            "arg": "layout", "values": ["bare_no_prefix"]}

    def bogus_arg(raw):
        raw["predicates"]["cke_layout"]["absence_when"] = {
            "arg": "no_such_arg", "values": ["bare"]}

    def note_stripped(raw):
        raw["predicates"]["ext_absent"]["absence_note"] = ""

    def hint_without_reason(raw):
        # 名字暗示缺失、判 false、又不说理由
        raw["predicates"]["cert_unparsable"]["absence_note"] = ""

    def stale_when(raw):
        raw["predicates"]["session"]["absence_when"] = {
            "arg": "sid", "values": ["x"]}

    for label, fn in (
            ("谓词漏声明 encodes_absence", drop_field),
            ("encodes_absence 取值非法", bad_value),
            ("conditional 缺 absence_when", cond_without_when),
            ("absence_when 取值脱离参数值域", value_domain_drift),
            ("absence_when 指向不存在的参数", bogus_arg),
            ("编码缺失却未写 absence_note", note_stripped),
            ("名字暗示缺失、判 false 又不说理由", hint_without_reason),
            ("非 conditional 残留 absence_when", stale_when)):
        _expect_load_failure(label, fn)

    # ---- 隐藏否定盘点 ----
    B = load_rules()
    rules = list(B["local"]) + list(B["global"])
    rep = absence_mod.hidden_negation_report(rules, onto)
    check(f"隐藏否定盘点产出：{rep['n_rules']} 条规则，"
          f"语法否定 {rep['n_with_syntactic']} 条，"
          f"隐藏否定 {rep['n_with_hidden']} 条",
          rep["n_with_hidden"] > 0)

    hidden_txt = {h["rid"]: " ".join(h["hidden_atoms"]) for h in rep["hidden"]}

    # G11 是本项目的旗舰结论（Tongsuo #838）。它的规则体里没有一个 not，
    # 分层分析会判它无否定；而它正向消费 cke_layout(...,"bare")——
    # "线上缺少 u16 长度前缀"这个否定是抽取层的解析分支做出的。
    check("G11 被识别为含隐藏否定（可见深度 0，实际依赖抽取层否定）",
          "G11" in hidden_txt and "bare" in hidden_txt["G11"],
          hidden_txt.get("G11", "未被识别")[:56])

    # ⚠ 非对称断言。G11 的 confirmed 子句消费的是 "u16_prefixed"——同一个
    #   谓词、同一条规则 ID，但消费的是积极取值，**不得**被计入隐藏否定。
    #   把 absence_when 的取值换成 u16_prefixed，这条断言必须翻红；
    #   只断言"G11 出现在名单里"是对取值互换对称的，抓不住分辨力丢失。
    confirmed_clauses = [r for r in rules
                         if r.rid == "G11" and r.head.rel == "confirmed"]
    check("G11 的 confirmed 子句存在（阴性对照）", len(confirmed_clauses) == 1)
    if confirmed_clauses:
        scan = absence_mod.scan_rule(confirmed_clauses[0], onto)
        check("消费 u16_prefixed 的 confirmed 子句未被误计为隐藏否定",
              not scan.has_hidden,
              f"误计：{scan.semantic}" if scan.has_hidden else "")

    # 盘点结果必须对标注敏感：把 ext_absent 改成不编码缺失，
    # 依赖它的 D09/D11 必须从名单里消失。否则这张表是装饰品。
    import shutil
    # 夹具要绕开**名称启发式**（ext_absent 含 absent，判 false 必须给理由），
    # 因为这里验的是盘点器对标注的敏感性，不是门禁本身——两者要分开验，
    # 否则变异被门禁挡下，会被误读成"盘点器不敏感"。
    td = _onto_variant(lambda raw: raw["predicates"]["ext_absent"].update(
        {"encodes_absence": False, "absence_note": "变异测试夹具，非真实标注"}))
    try:
        onto2 = onto_mod.load(td)
        rep2 = absence_mod.hidden_negation_report(rules, onto2)
        gone = {h["rid"] for h in rep["hidden"]} - {h["rid"] for h in rep2["hidden"]}
        check("盘点结果对标注敏感（ext_absent 改标后相关规则退出名单）",
              bool(gone), f"退出：{sorted(gone)}")
    except onto_mod.OntologyError as e:
        check("盘点结果对标注敏感", False, f"变体加载失败：{str(e)[:44]}")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    # 供论文引用：把盘点结果落盘
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", "hidden_negation.json"), "w",
              encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)


def _sh_suite_swap(body: bytes, new_code: int):
    """把 ServerHello body 里的 cipher_suite 换成 new_code。

    ServerHello = version(2) ‖ random(32) ‖ sid_len(1) ‖ sid ‖ suite(2) ‖ comp(1)
    """
    if len(body) < 35:
        return None
    off = 34 + 1 + body[34]
    if off + 2 > len(body):
        return None
    return body[:off] + struct.pack("!H", new_code) + body[off + 2:]


def t18_weakness_semantics() -> None:
    """G15 / G16 与 compliant-but-weak 这一类结论本身。

    这一组要守的不是"规则能不能命中"，而是**两类结论有没有真的分开**。
    合并的后果是静默的：检出率会悄悄把合法配置算成检出，报告会把
    "符合 GB/T 38636 表 2 的套件选择"渲染成违规。没有任何一条既有断言
    会因此变红——这正是它需要自己的一组门禁的理由。
    """
    print("\n[T18] 合规但弱（compliant-but-weak）语义隔离")
    b = analyze_dir(SAMPLES)
    sb = analyze_mod.score(b)
    by = {r["session"]: r for r in b["results"]}

    # ---- ① 规则确实在样本上点亮，且与登记的预期逐条一致 ----------------
    check(f"expected_weakness 全部点亮（{sb['weak_ok']} 项）",
          sb["weak_missing"] == 0,
          f"缺失={[ (p['session'], p['weakness_missing']) for p in sb['per_sample'] if p['weakness_missing']]}")
    check("无计划外的 weakness 结论（新增即需登记，不得悄悄扩大）",
          sb["weak_extra"] == 0,
          f"计划外={[ (p['session'], p['weakness_extra']) for p in sb['per_sample'] if p['weakness_extra']]}")

    # ---- ② 两条通路不得合流 --------------------------------------------
    #
    # 这是本组的要害。G15/G16 一旦漏进 findings，检出率的分母就被污染了，
    # 而检出率照样是 100%，没有任何现象可以让人察觉。
    #
    # 规则集合从 meta 的 class 推出，**不写死 G15/G16**：本组守的是一条
    # 一般性质（weakness 类与 violation 类分流），写死两个 ID 会让将来新增
    # 的第三条 weakness 规则不受任何约束。
    weak_rules = {k for k, m in BUNDLE["meta"].items()
                  if not k.startswith("_") and m.get("class") == "weak"}
    check(f"weakness 类规则集合可从元数据推出（{sorted(weak_rules)}）",
          bool(weak_rules))
    leaked = sorted({f["rule"] for r in b["results"] for f in r["findings"]
                     if f["rule"] in weak_rules})
    check("weakness 类结论不出现在 findings 中（分母隔离）",
          not leaked, f"泄漏={leaked}")
    gt_leak = sorted({s for s, g in b["ground_truth"].items()
                      if weak_rules & set(g.get("expected_rules", []))})
    check("ground truth 未把合规但弱写进 expected_rules（检出率分母干净）",
          not gt_leak, f"误登记={gt_leak}")

    # 检出率分母的**独立重算**。
    #
    # ⚠ 这条原先写的是 `fn == 0 and extra == 0 and tp > 0`，标签却叫
    # "检出率未被新规则改变"——`tp > 0` 恒真，等于那句标签根本没被断言。
    # 独立复核当场用变异证伪了它：把 score() 里两条轴合并
    # （`expected |= expected_weakness`、`got |= got_weak`），tp 由 65 跳到 89，
    # 而包括本组在内的 129 项**全绿**。典型的"断言写得比它声称要守的事更松"。
    #
    # 现在改为**从 ground_truth.json 原始内容重算**一遍分母再比对：
    # 重算不经过 score()，因此 score() 内部任何把 weakness 掺进来的改动
    # 都会立刻让两个数字对不上。
    exp_total = sum(len(g.get("expected_rules", []))
                    for g in b["ground_truth"].values())
    weak_in_exp = sum(len(weak_rules & set(g.get("expected_rules", [])))
                      for g in b["ground_truth"].values())
    check(f"检出率分母独立重算一致（tp={sb['tp']} = 标注缺陷总数 {exp_total}，"
          f"其中 weakness 类 {weak_in_exp} 条）",
          sb["tp"] == exp_total and sb["fn"] == 0 and weak_in_exp == 0,
          f"tp={sb['tp']} fn={sb['fn']} extra={sb['extra']} "
          f"独立重算={exp_total} 混入的 weakness={weak_in_exp}")
    # 逐样本再查一遍：命中集与期望集里都不得出现 weakness 类规则。
    # 上一条守的是总数，这一条守的是构成——总数对而构成错是可能的
    # （少算一条违规、多算一条 weakness，和仍然相等）。
    mixed = sorted({p["session"] for p in sb["per_sample"]
                    if weak_rules & (set(p["hit"]) | set(p["expected"])
                                     | set(p["extra"]))})
    check("逐样本的命中集/期望集中均无 weakness 类规则（总数之外再验构成）",
          not mixed, f"混入样本={mixed}")

    # 每一条命中都必须在 ground truth 中登记。
    #
    # ⚠ 这条是补出来的，而且补的是**我自己上一次修门禁时开的洞**：
    # 原断言 `fn==0 and extra==0 and tp>0` 里的 `tp>0` 恒真，我把整条改写成
    # "独立重算分母"，却**顺手把 extra==0 这一句一起丢了**。
    # 结果是：把某个样本的 expected_rules 删空，该命中转为 extra，
    # tp 与独立重算值同步下降、依然相等，154 项全绿——变异测试当场抓到。
    # 教训：修一条写松的断言时，要先列清它原本守住了哪几件事，
    # 别在"改好一件"的同时丢掉另一件。
    #
    # weakness 那一侧的 `weak_extra == 0` 一直在，violation 这一侧反而没有，
    # 是不对称的疏漏。extra 的语义是"标注外命中"，规范允许存在（次生缺陷），
    # 但必须**显式登记**才算数——所以这里钉死 0，出现了就去补 ground truth。
    extra_rows = [(p["session"], p["extra"]) for p in sb["per_sample"] if p["extra"]]
    check(f"每一条命中都已在 ground truth 中登记（标注外命中 {sb['extra']} 条）",
          sb["extra"] == 0, f"未登记={extra_rows}")

    # ---- ③ 剖面门控对新增规则同样生效 -----------------------------------
    #
    # gm14 协商的**就是** ECC_SM4_CBC_SM3，两条规则的套件条件都成立，
    # 唯一挡住它们的是 profile_family(P,"tlcp")——该样本的剖面判为 tls。
    # 若哪天有人"顺手"把剖面前提删掉（它看起来是多余的），这条会立刻红。
    for sid_, why in (("gm14_profile_confusion", "剖面判为 tls 的 ECC_SM4_CBC 会话"),
                      ("gm12_rfc8998_sm4gcm", "RFC 8998（family=tls）")):
        s = next((k for k in by if k.startswith(sid_.split("_")[0] + "_")), None)
        if s:
            w = {f["rule"] for f in by[s].get("weaknesses", [])}
            check(f"{sid_}：G15/G16 被剖面门控挡住（{why}）",
                  not ({"G15", "G16"} & w), f"weakness={sorted(w)}")
        else:
            check(f"{sid_} 已入册", False, "")

    # ---- ④ 字节级敏感性：结论跟着套件码点走，不跟样本名走 ----------------
    #
    # 只改 ServerHello 里那 2 个字节的套件码点，断言两条规则按码点属性翻转。
    # 这是"判据是 pfs / enc_mode 这两个表项"的唯一硬证据——否则规则完全
    # 可能是在按别的什么东西判，而在现有样本上恰好全对。
    src = next((k for k in by if k.startswith("gm01_")), None)
    check("G15 的敏感性基线样本 gm01（ECC_SM4_GCM_SM3 = 0xE053）已入册",
          src is not None)
    if src:
        base_w = {f["rule"] for f in by[src].get("weaknesses", [])}
        # 写成"与 weakness 类规则集合的交集相等"而不是"整体相等"：
        # 将来新增第三条 weakness 规则若在 gm01 上合法点亮，这里不该撞红。
        check("gm01 基线：G15 点亮、G16 不点（ECC + GCM）",
              base_w & {"G15", "G16"} == {"G15"}, f"weakness={sorted(base_w)}")
        tmp = tempfile.mkdtemp(prefix="weak_")
        # 0xE051 = ECDHE_SM4_GCM_SM3：pfs=1、GCM → 两条都不该点
        p1 = os.path.join(tmp, "to_ecdhe.pcap")
        if _edit_handshake(os.path.join(SAMPLES, src + ".pcap"), p1, 2,
                           to_server=False,
                           edit=lambda body: _sh_suite_swap(body, 0xE051)):
            w1 = {f["rule"] for f in run(p1).get("weaknesses", [])}
            check("套件码点改为 0xE051（ECDHE_SM4_GCM）后 G15 随之熄灭",
                  "G15" not in w1 and "G16" not in w1, f"weakness={sorted(w1)}")
        else:
            check("能定位并改写 gm01 的 ServerHello 套件码点（→0xE051）", False, "")
        # 0xE013 = ECC_SM4_CBC_SM3：pfs=0、CBC → 两条都该点
        p2 = os.path.join(tmp, "to_ecc_cbc.pcap")
        if _edit_handshake(os.path.join(SAMPLES, src + ".pcap"), p2, 2,
                           to_server=False,
                           edit=lambda body: _sh_suite_swap(body, 0xE013)):
            w2 = {f["rule"] for f in run(p2).get("weaknesses", [])}
            check("套件码点改为 0xE013（ECC_SM4_CBC）后 G15 保持、G16 随之点亮",
                  {"G15", "G16"} <= w2, f"weakness={sorted(w2)}")
        else:
            check("能定位并改写 gm01 的 ServerHello 套件码点（→0xE013）", False, "")

    # ---- ⑤ 类别一致性门禁必须真的在挡事（变异测试，实现纪律 19）----------
    #
    # 门禁 ②b 断言 meta 的 class 与规则头一一对应。它自己也要被证明不是摆设：
    # 把 G15 的 class 标记摘掉，加载**必须**失败。
    import shutil as _sh
    tmp2 = tempfile.mkdtemp(prefix="meta_")
    rdir = os.path.join(tmp2, "rules")
    _sh.copytree(os.path.join(ROOT, "rules"), rdir)
    mp = os.path.join(rdir, "rule_meta.json")
    m = json.load(open(mp, encoding="utf-8"))
    m["G15"].pop("class", None)
    json.dump(m, open(mp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    keep = analyze_mod.RULES_DIR
    try:
        analyze_mod.RULES_DIR = rdir
        try:
            load_rules()
            ok, why = False, "摘掉 class=weak 后仍然加载成功"
        except Exception as e:
            ok, why = ("class" in str(e) or "类别" in str(e)), str(e)[:90]
    finally:
        analyze_mod.RULES_DIR = keep
    check("摘掉 G15 的 class=weak 标记后加载期门禁拦截（类别一致性非摆设）",
          ok, why)

    # ---- ⑥ 注释里出现的规则编号必须真的存在 ------------------------------
    #
    # 本条的由来：`gm.dl` 的文件头注释长期写着"另设 G15/G16 作为策略建议"，
    # 而 G15/G16 在规则集中**根本不存在**。注释写下了承诺、实现没跟上，
    # 读代码的人会以为已经覆盖，且没有任何断言会红——与"门禁看起来在工作、
    # 其实没在工作"是同一类失效，只是载体从断言换成了注释。
    #
    # RETIRED 是**撤销登记册**，不是豁免名单：被撤销的规则在注释里当然还会
    # 被提及（解释为什么撤销正是注释该干的事），但必须登记在案。
    RETIRED = {"G10": "SPKI algorithm 位在 GM/T 0015 两个附录间二义，判据撤销",
               # 2026-09-29：判据变异分析查出为孤儿视图（G05 已改用 enc_cert_required_ku），删除
               "V04": "孤儿视图 cert_enc_usage，已删除", "V05": "同 V04", "V06": "同 V04"}
    meta_ids = {k for k in BUNDLE["meta"] if not k.startswith("_")}
    ann_ids = {a["rule"] for a in BUNDLE["annotations"]} | \
              {a["clause_id"] for a in BUNDLE["annotations"]}
    known = meta_ids | ann_ids | set(RETIRED)
    pat = re.compile(r"(?<![A-Za-z0-9_])([PDCXGUV])(\d{2})([a-z]?)(?![A-Za-z0-9_])")

    def _comment_part(line: str) -> str:
        """取出一行里的注释部分——**整行注释与行尾注释都要取**。

        ⚠ 踩过两次：
        ① 原先只看 `strip().startswith("%")`，行尾注释完全在扫描之外；
        ② 改用 `"%" in line and '"' not in line`（沿用 to_souffle_syntax 的
           约定）后仍然漏 —— 因为**几乎每条规则头里都有字符串字面量**
           （`weakness(S, "G16", C, N) :- % 参见 G98` 就带引号），于是整行
           被跳过。含引号的行恰恰是规则行，正是最可能挂着过期注释的地方。
        现在先把字符串字面量整段抹掉，再按 `%` 切。抹掉而不是跳过，
        既不会把结论文本里的 `%` 误当注释，也不会漏掉这一整类行。
        """
        s = line.strip()
        if s.startswith("%"):
            return s
        masked = re.sub(r'"[^"]*"', '""', line)
        return masked.partition("%")[2] if "%" in masked else ""

    unknown = {}
    scanned = 0
    for name in ("rules.dl", "gm.dl", "pki.dl", "global.dl"):
        fp = os.path.join(ROOT, "rules", name)
        for i, line in enumerate(open(fp, encoding="utf-8"), 1):
            cmt = _comment_part(line)
            if not cmt:
                continue
            scanned += 1
            for mt in pat.finditer(cmt):
                tokv = mt.group(0)
                if tokv in known or tokv.rstrip("abcdefgh") in known:
                    continue
                unknown.setdefault(tokv, []).append(f"{name}:{i}")
    check(f"注释中引用的规则编号全部存在或已登记撤销"
          f"（扫 {scanned} 行注释含行尾注释，已知 {len(known)} 个记号，"
          f"撤销册 {len(RETIRED)} 条）",
          not unknown,
          f"不存在的编号={ {k: v[:2] for k, v in unknown.items()} }")


    # ---- ⑦ 本体声明的图投影必须被实现兑现 --------------------------------
    #
    # 由来与 ⑥ 同族，只是载体从注释换成了本体：`weakness` 在
    # `cryptoproto-onto.yaml` 里的 `graph: {subject: 0}` 与 finding **逐字相同**，
    # 而 `kg.py` 一度只投影 findings —— 本体许下承诺、实现没兑现，
    # 且当时没有任何门禁看得见。
    # 断言写成"进图 + 单独节点类"两件事：只断言"进图"的话，把 weakness
    # 混成 Finding 类也能过，而那会让图上任何一句"数缺陷"的查询多算。
    from cryptoimpl import kg as _KG
    _g = _KG.build(b["results"], b.get("global", {}).get("findings", []),
                   BUNDLE["onto"], BUNDLE["meta"])
    _by_cls = _g.stats()["by_class"]
    n_weak_tot = sum(len(r.get("weaknesses", [])) for r in b["results"])
    check(f"weakness 已投影进知识图谱（{_by_cls.get('Weakness', 0)} 个节点 / "
          f"{n_weak_tot} 条结论）",
          _by_cls.get("Weakness", 0) > 0)
    # 反向：不得混进 Finding 类
    _fnodes = [n for n in _g.nodes.values() if n["cls"] == "Finding"]
    _leak_nodes = sorted({n["props"].get("rule") for n in _fnodes
                          if n["props"].get("rule") in weak_rules})
    check("weakness 未被混进 Finding 节点类（图上『数缺陷』的查询不会多算）",
          not _leak_nodes, f"混入={_leak_nodes}")


def t19_point_curve_validity() -> None:
    """G20 / G21 —— ECPoint 的数学有效性，以及它与编码判据的正交性。

    本组要守的核心命题只有一句：**编码形式合规不蕴含点合法**。
    在 G20/G21 之前，这句话的反面被工具默认成立了——G17/G19 给出
    "编码合规"的阴性结论时，从未验证过 (x, y) 满足曲线方程。
    因此这里最值钱的断言不是"G20 能命中"，而是
    "**同一份样本上 G19 仍然给出合规结论**"：它证明旧判据确实会放绿灯。
    """
    print("\n[T19] ECPoint 曲线方程判定与编码判据的正交性")
    from cryptoimpl import eccurve as EC

    # ---- ① 数学层自检 ---------------------------------------------------
    # 这段判定是所有点合法性结论的**唯一来源**，它错了上层全错，
    # 且错的方向是"放绿灯"。故它自己的自检必须是门禁的一部分。
    check(f"eccurve 自检通过（{len(EC.CURVES)} 条曲线：基点在线、翻位离线、"
          f"越界拒收、压缩点可判、未知曲线不判）",
          not EC.self_test(), "；".join(EC.self_test()))

    # ---- ② 曲线参数独立复核，不信表里写的 --------------------------------
    #
    # h=1 这个声明是"on-curve 蕴含素数阶子群"的全部依据，也是我们拒绝
    # 声称"还做了子群检验"的依据。不能只是抄一个数字进表里。
    #
    # ⚠ 这段论证被独立复核挑出一个**真实的推理错误**，原文写的是
    # "① n·G = O 说明 n 整除群阶 #E" —— 方向反了：n·G = O 只给出
    # ord(G) | n。要得到 n | #E 必须先知道 ord(G) = n，而原来用来排除
    # 小阶的只有 `(n-1)·G ≠ O`，它**只排除了 ord(G)=1**。
    # 复核实测：照搬原门禁逻辑，把 n 换成 2n 或 3n 也能通过。
    #
    # 补齐后的正确论证：
    #   ① n 是素数（Miller-Rabin，独立验证，不依赖曲线表的声明）；
    #   ② n·G = O 且 (n-1)·G ≠ O，加上 n 素 ⇒ ord(G) = n（ord(G) 整除 n，
    #      而 n 的因子只有 1 和 n，已排除 1）；
    #   ③ ord(G) | #E ⇒ n | #E，记 #E = h·n；
    #   ④ Hasse：p + 1 - 2√p ≤ #E ≤ p + 1 + 2√p。
    #      若 2n 已超出上界，则 h ≥ 2 不可能，故 h = 1。
    # 原来只用了上界，下界也一并用上（它能独立拦住"n 其实是真实阶的一半"
    # 这种情形）。
    import math as _m

    def _is_prime(v: int, rounds: int = 40) -> bool:
        """Miller-Rabin。独立于曲线表，专为上面第①步而写。"""
        if v < 2:
            return False
        for q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if v % q == 0:
                return v == q
        d, r = v - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)[:rounds]:
            x = pow(a, d, v)
            if x in (1, v - 1):
                continue
            for _ in range(r - 1):
                x = x * x % v
                if x == v - 1:
                    break
            else:
                return False
        return True

    for _key, _C in EC.CURVES.items():
        p_, a_, n_ = _C["p"], _C["a"], _C["n"]

        def _add(P, Q):
            if P is None:
                return Q
            if Q is None:
                return P
            (x1, y1), (x2, y2) = P, Q
            if x1 == x2 and (y1 + y2) % p_ == 0:
                return None
            lam = (((3 * x1 * x1 + a_) * pow(2 * y1, -1, p_)) if P == Q
                   else ((y2 - y1) * pow(x2 - x1, -1, p_))) % p_
            x3 = (lam * lam - x1 - x2) % p_
            return (x3, (lam * (x1 - x3) - y1) % p_)

        def _mul(k, P):
            R = None
            while k:
                if k & 1:
                    R = _add(R, P)
                P = _add(P, P)
                k >>= 1
            return R

        G = (_C["gx"], _C["gy"])
        hasse_lo = p_ + 1 - 2 * _m.isqrt(p_) - 1
        hasse_hi = p_ + 1 + 2 * _m.isqrt(p_) + 1
        n_prime = _is_prime(n_)
        ord_is_n = _mul(n_, G) is None and _mul(n_ - 1, G) is not None
        # h=1 的完整判据：n 素 + ord(G)=n + 2n 越过 Hasse 上界 + n 本身在区间内
        h_one = (n_prime and ord_is_n and 2 * n_ > hasse_hi
                 and hasse_lo <= n_ <= hasse_hi)
        check(f"{_key}：n 素（Miller-Rabin 独立验证）、ord(G)=n、且 2n 越过 Hasse "
              f"上界并且 n 落在 Hasse 区间内 ⇒ 余因子 h=1（表里声明 h={_C['h']}）",
              h_one and _C["h"] == 1,
              f"n素={n_prime} ord(G)=n:{ord_is_n} "
              f"2n>上界:{2 * n_ > hasse_hi} n在区间内:{hasse_lo <= n_ <= hasse_hi}")
        # 反向自检：这段论证必须能把"n 换成 2n"识破。
        # 原版门禁（只有 n·G=O 与上界）在 2n 上照样通过——复核实测过。
        check(f"{_key}：把 n 换成 2n 时 h=1 的论证**不成立**（论证本身有鉴别力）",
              not (_is_prime(2 * n_) and _mul(2 * n_, G) is None
                   and _mul(2 * n_ - 1, G) is not None
                   and 2 * (2 * n_) > hasse_hi and hasse_lo <= 2 * n_ <= hasse_hi))

    # ---- ③ 诚实性：h≠1 的曲线不得声称子群成立 ----------------------------
    #
    # 现在表里只有 h=1 的曲线，所以这条断言现在是空转的。留着是因为
    # 将来加一条 h≠1 的曲线时，它是唯一会拦住"顺手声称子群也验了"的东西。
    bad_sub = [k for k, C in EC.CURVES.items()
               if C["h"] != 1 and EC.validate_point(
                   k, b"\x04" + C["gx"].to_bytes(C["bytes"], "big")
                   + C["gy"].to_bytes(C["bytes"], "big"))["subgroup_implied"]]
    check("余因子 h≠1 的曲线不会声称点落在素数阶子群内（当前表内无此曲线，断言空转但必须在）",
          not bad_sub, f"违反={bad_sub}")

    b = analyze_dir(SAMPLES)
    by = {r["session"]: r for r in b["results"]}

    # ---- ④ 本组最值钱的一条：编码判据确实会放绿灯 ------------------------
    gm34 = next((s for s in by if s.startswith("gm34_")), None)
    check("G20 的阳性样本 gm34（编码合规、点不在曲线上）已入册", gm34 is not None)
    if gm34:
        r = by[gm34]
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("gm34：G20 命中（点不满足曲线方程）",
              "G20" in rules, f"检出={sorted(rules)}")
        check("gm34：**G19 仍给出『编码合规』的阴性结论** —— "
              "这是旧判据放绿灯的可执行证据，也是两条规则正交的直接证明",
              "G19" in conf and "G19" not in rules, f"confirmed={sorted(conf)}")
        check("gm34：点编码事实仍为 uncompressed（注入确实没碰编码形式）",
              ("server_key_exchange", "uncompressed") in
              {(t[1], t[2]) for rel, t in r["facts"] if rel == "tlcp_point_encoding"},
              f"点编码={[t for rel, t in r['facts'] if rel == 'tlcp_point_encoding']}")
        check("gm34：G20 的阴性规则不开火（finding 与 confirmed 互斥）",
              "G20" not in conf, f"confirmed={sorted(conf)}")

        # 把那一个比特翻回去：G20 必须随之熄灭、阴性结论随之点亮。
        # 这是"结论来自字节而非样本名"的唯一硬证据。
        tmp = tempfile.mkdtemp(prefix="oncurve_")
        fixed = os.path.join(tmp, "restored.pcap")

        def _unflip(body: bytes):
            if len(body) < 37 or body[0] != 3:
                return None
            out = bytearray(body)
            out[36] ^= 0x01            # X 分量最后一字节最低位，与生成器同一位
            return bytes(out)

        if _edit_handshake(os.path.join(SAMPLES, gm34 + ".pcap"), fixed, 12,
                           to_server=False, edit=_unflip):
            rr = run(fixed)
            rules2 = {f["rule"] for f in rr["findings"]}
            conf2 = {c["rule"] for c in rr.get("confirmed", [])}
            check("把那一个比特翻回去后 G20 熄灭（结论跟着字节走）",
                  "G20" not in rules2, f"检出={sorted(rules2)}")
            check("翻回去后 G20 的阴性结论点亮（阴性规则可达，不是死代码）",
                  "G20" in conf2, f"confirmed={sorted(conf2)}")
        else:
            check("能定位并改写 gm34 的 SKE ECPoint", False, "")

    # ---- ⑤ 证书侧：G21 命中而 G17 必须沉默 -------------------------------
    gs11 = next((s for s in by if s.startswith("gs11_")), None)
    check("G21 的阳性样本 gs11（证书公钥点不在曲线上）已入册", gs11 is not None)
    if gs11:
        r = by[gs11]
        rules = {f["rule"] for f in r["findings"]}
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("gs11：G21 命中（证书公钥点不满足曲线方程）",
              "G21" in rules, f"检出={sorted(rules)}")
        check("gs11：**G17 沉默** —— 编码判据没被触发，"
              "证明 G21 报的不是 G17 已经能报的东西",
              "G17" not in rules, f"检出={sorted(rules)}")
        check("gs11：没有任何 cert_key_anomaly 事实（编码形式分毫未变）",
              not [t for rel, t in r["facts"] if rel == "cert_key_anomaly"],
              f"anomaly={[t for rel, t in r['facts'] if rel == 'cert_key_anomaly']}")
        check("gs11：G21 的阴性规则不开火（同一会话不得既判非法又判合规）",
              "G21" not in conf, f"confirmed={sorted(conf)}")

    # ---- ⑥ undecidable 绝不能变成违规 ------------------------------------
    #
    # 判据链上最容易松掉的一环：曲线参数不在表内时，"算不了"必须走 U23，
    # 而不是被当成"不在曲线上"。这里同时从两头钉：规则文本只接 off_curve，
    # 且事实层对未知曲线确实给 undecidable。
    g20_bodies = [lit[1].terms[-1] for r_ in BUNDLE["local"]
                  if r_.head.rel == "finding" and len(r_.head.terms) >= 2
                  and r_.head.terms[1] == "G20"
                  for lit in r_.body
                  if lit[0] == "pos" and lit[1].rel == "ec_point_validity"]
    check("G20 的规则体只消费 off_curve（undecidable 不会被判成违规）",
          g20_bodies == ["off_curve"], f"实际消费={g20_bodies}")
    _C = EC.CURVES["sm2p256v1"]
    _g = (b"\x04" + _C["gx"].to_bytes(32, "big") + _C["gy"].to_bytes(32, "big"))
    check("曲线表外的曲线一律判 undecidable（不按『大概也是 256 位素域曲线』去套）",
          EC.validate_point("secp384r1", _g)["status"] == EC.UNDECIDABLE)
    check("坐标越界（x ≥ p）判 off_curve，而不是被取模悄悄接受",
          EC.validate_point("curveSM2",
                            b"\x04" + (_C["p"] + 1).to_bytes(32, "big")
                            + _C["gy"].to_bytes(32, "big"))["status"] == EC.OFF_CURVE)

    # ---- ⑦ U24：不判"对端是否校验"这件事必须被说出来 ----------------------
    #
    # 它是结构性不可观测，写成 lacks_point_validation 就是伪正向谓词、
    # 闭世界下恒真、100% 误报（D2 原型的原错）。所以正确做法是
    # **显式声明判不了**，而不是不提。
    u24 = {r["session"] for r in b["results"]
           for u in r["undetermined"] + r.get("constant_limits", [])
           if u["scope"] == "peer-point-validation"}
    # 2026-11-02 扩曲线：x25519/x448 的 u 坐标走 montgomery_u_validity，U34b 给同一句声明
    withpt = {r["session"] for r in b["results"]
              if [t for rel, t in r["facts"] if rel in ("ec_point_validity", "montgomery_u_validity")]}
    check(f"凡观测到 ECPoint 的会话都声明了『不判对端是否校验』（U24/U34，{len(u24)} 个会话）",
          u24 == withpt and bool(u24),
          f"有点无声明={sorted(withpt - u24)}，无点却声明={sorted(u24 - withpt)}")
    check("不存在 lacks_*/missing_* 形态的点校验谓词（伪正向谓词）",
          not [p_ for p_ in BUNDLE["onto"].predicates
               if re.search(r"(lacks|missing|no)_.*point|point.*(unvalidated|unchecked)",
                            p_)],
          "")

    # ---- ⑧ 同一会话不得既说"判不了"又说"都验算过了" ----------------------
    #
    # 这条是 P1 的直接守卫。独立复核发现 `ec_point_bad_session` 只收
    # off_curve、漏了 undecidable，于是一个槽位根本没被代入验算的会话
    # 照样拿到 "ECPoint **均**落在其声称的命名曲线上（已逐点代入曲线方程验算）"
    # 这句阴性结论，旁边还挂着 U23 说"判不了"——两句话在同一份报告里互相打脸，
    # 而报告层会把 confirmed 渲染成"判据已求值"，等于对没做的计算出具书面保证。
    # 证书侧同理（gs04/gs05 当时就是活的反例）。
    contradict = []
    for r in b["results"]:
        conf = {c["rule"] for c in r.get("confirmed", [])}
        reasons = " ".join(u["reason"] for u in r["undetermined"]
                           + r.get("constant_limits", []))
        if "G20" in conf and "曲线表内" in reasons:
            contradict.append(f"{r['session']}(线上)")
        vals = {t[1] for rel, t in r["facts"] if rel == "cert_point_validity"}
        if "G21" in conf and "undecidable" in vals:
            contradict.append(f"{r['session']}(证书)")
    check("不存在『既声明判不了、又给出「均已验算」阴性结论』的会话",
          not contradict, f"自相矛盾={contradict}")

    # ---- ⑨ U 组边界声明的覆盖率（P2 的结构性修复）------------------------
    #
    # 覆盖率门禁此前只看 findings ∪ weaknesses ∪ global_findings，
    # **U 组整体不在统计之内**。后果：U23 写完之后一次都没开火，
    # 把它的规则体整条改成不可满足，155 项门禁一条都不会红——
    # 一句"我们会在某种情形下说判不了"的承诺，从未被验证过真的说得出口。
    # 这与"注释写了承诺、实现没跟上"是同一类，只是载体换成了边界声明。
    #
    # 与阳性覆盖同一处置：未点亮集合必须**显式登记**，只许缩小。
    U_DARK = {
        "U02": "未观测到 ServerHello —— 需要半截握手样本",
        "U03": "证书解析失败 —— 由 T3 在运行时构造，无常驻样本",
        "U04": "快照截断 —— 由 T4 在运行时构造",
        "U06": "扩展块长度不自洽 —— 由 T7 fuzz 触发",
        "U07": "pcap 含多条 TCP 流 —— 基准每份样本单流",
        "U11": "流量结构异常 —— 由 T7 fuzz 触发",
        "U12": "剖面不可判定 —— 需要信号相互矛盾的样本（gm14 走的是 profile_conflict 路径）",
        "U16": "未观测到 CKE —— 需要握手不完整的样本",
        "U18": "两个解析器对同一段 DER 理解不一致 —— 尚无此类证书",
        "U20": "CKE 结构无法识别 —— 由 T16 在运行时构造",
        "U21": "CKE 分支未知 —— 需要非标准套件样本",
        "U25": "未配置信任锚 —— 基准自带 pki_trust/，由 T27 在运行时撤掉信任锚构造",
        "U29": "验签后端结论相反 —— 正常后端不会分歧，由 T27 注入一个故障后端构造",
        "U32": "验签预言机给不出结论 —— 默认不注册预言机，由 T28 注入一个恒返回 unavailable 的后端构造",
        "D15": "会话票据结构不属已知格式 —— 基准里 47 张票据全属 GnuTLS / OpenSSL 两种已知布局；"
               "该分支由 tools/test_tlsticket.py 的截断用例覆盖（2026-10-02）",
        # U22 由 gm36（2026-09-29）常驻点亮，已移出未点亮登记
        # U33b 由 b40（2026-11-04，x25519 公钥 32 字节、群号改 x448 → 应为 56 字节）常驻点亮，已移出。
        # 原登记理由"需改三层长度字段"不成立：换群号即可让长度与曲线不符，仍是定长注入。
    }
    ann_u = [a for a in BUNDLE["annotations"] if a["kind"] == "boundary"]
    lit_u = {a["clause_id"]: a["title"] for a in ann_u
             if a["title"] != "理由由事实提供（非字面量）"}
    var_u = sorted({a["clause_id"] for a in ann_u
                    if a["title"] == "理由由事实提供（非字面量）"})
    seen_reasons = {u["reason"] for r in b["results"]
                    for u in (r["undetermined"] + r.get("constant_limits", [])
                              + r.get("not_applicable", []))}
    u_dark = {cid for cid, t in lit_u.items() if t not in seen_reasons}
    check(f"U 组边界声明覆盖：{len(lit_u)} 条可静态匹配，"
          f"{len(lit_u) - len(u_dark)} 条有常驻样本点亮，"
          f"未点亮集合与登记一致（{len(U_DARK)} 条；另 {len(var_u)} 条理由非字面量"
          f"{var_u} 无法静态匹配）",
          u_dark == set(U_DARK),
          f"新增未点亮={sorted(u_dark - set(U_DARK))}，"
          f"已补样本={sorted(set(U_DARK) - u_dark)}")

    # U23 必须有常驻样本 —— 它是本轮新增的边界声明，绝不能一入册就是死规则。
    gm35 = next((s for s in by if s.startswith("gm35_")), None)
    check("U23 的载荷样本 gm35（曲线表外的命名曲线）已入册", gm35 is not None)
    if gm35:
        r = by[gm35]
        reasons = " ".join(u["reason"] for u in r["undetermined"])
        conf = {c["rule"] for c in r.get("confirmed", [])}
        check("gm35：U23 开火（说得出『这条曲线的参数我们没有，判不了』）",
              "曲线表内" in reasons)
        check("gm35：G12 命中（『这条曲线不该用』与『判不了』是两件事，都该说）",
              "G12" in {f["rule"] for f in r["findings"]},
              f"检出={sorted({f['rule'] for f in r['findings']})}")
        check("gm35：G20 的阴性结论**不**点亮（一个槽位判不了就不得声称均已验算）",
              "G20" not in conf, f"confirmed={sorted(conf)}")


def t20_auto_mapping_sync() -> None:
    """T20 汽车工具映射矩阵——**2026-11-04 起冻结，不再计入门禁**。

    用户裁定（2026-11-04）：汽车映射表版本冻结，不再随规则更新维持同步；汽车项目与本项目
    后续修改互不影响指纹与门禁。automotive/ 本来就不在 CRITERIA_FILES / CODE_GLOBS 里，
    唯一的耦合是本项的"指纹漂移/漏项"断言会让门禁失败、进而撤销自检凭证、让 run_demo 拒绝出报告。
    故本项改为只打印提示（冻结版本摘要 + 当前失同步条数），不调用 check()，不影响通过/失败计数。
    冻结前的断言实现见归档的 verify.py（2026-11-04 之前版本）。
    """
    import hashlib
    print("\n[T20] 汽车工具映射矩阵（已冻结，仅提示，不计入门禁）")
    mp = os.path.join(ROOT, "automotive", "mapping.yaml")
    if not os.path.exists(mp):
        print("  automotive/mapping.yaml 不存在（汽车项目已脱钩，忽略）")
        return
    print(f"  冻结版本 sha256 {hashlib.sha256(open(mp, 'rb').read()).hexdigest()[:16]}"
          f"（2026-11-04 冻结时为 de1ed76b4c29e487）")
    try:
        sys.path.insert(0, os.path.join(ROOT, "automotive"))
        import atc_sync
        probs = atc_sync.check_mapping(atc_sync.load_mapping())
        print(f"  与当前规则集的失同步 {len(probs)} 项（冻结后预期存在，不处理）")
    except Exception as e:  # noqa: BLE001  提示性质，任何异常都不影响门禁
        print(f"  失同步统计不可用：{type(e).__name__}: {e}")


def t21_sig_oracle() -> None:
    """U15/G22 —— 证书签名验签预言机的接入。

    与 T7（ATC 侧 M5）同一套纪律：需要真实网络（`CRYPTOIMPL_ORACLE_*_HOST`
    指向装好 Tongsuo/GmSSL/openHiTLS 的 Kali VM），无网络环境自动降级为
    跳过而非失败——`registry.available_oracles()` 在没有任何后端注册时
    直接返回空列表，不发起任何网络调用。

    第一段不需要网络，任何环境都能跑：确认默认（不注册预言机）行为与
    接入前完全一致——`cert_sig_oracle` 一条事实都不产生，U15 照常声明
    不可判定，G22 不产出任何结论。这是"分析侧零外部依赖"这条纪律的
    直接证据，不是顺带一提。

    第二段需要真实预言机：
      * gv01（`tools/gen_g22_oracle_sample.py` 生成，证书来自 A-P2 的
        真实 Tongsuo PKI，非 gs 系列的 stock OpenSSL 证书——后者经实测
        三后端全部判 invalid，见该脚本顶部说明，不能拿来当 VALID 样本）
        → 三后端一致 valid → G22 confirmed，不产 finding，U15 让位。
      * gs08/gs08b（已知签名因字节注入而失效）→ 三后端一致 invalid →
        G22 finding，且结论文本必须包含 ID 假设的免责声明（Caveat），
        不能只写"签名验证失败"。
      * gm19（真实 TLCP 双证书握手，链为 [签名证书, 加密证书]，**不含
        CA 证书**——这是 GB/T 38636-2020 §6.4.5.3 的常态，不是残缺样本）
        → facts.py 按 subject==issuer 在链里找不到签发者 → 不发起预言机
        调用 → 没有 `cert_sig_oracle` 事实 → 不产出 G22 结论、U15 正常
        触发。这一条验证的不是预言机后端自己的 INDETERMINATE 处理
        （那已经在 `docs/oracle-integration-design.md` 的裸文件测试表里
        验过），而是这次接入新增的"按 DN 匹配找签发者"这道安全网本身：
        证明它不会把 chain[1]（兄弟证书）错当签发者去瞎验一气。
    """
    print("\n[T21] U15/G22 证书签名验签预言机")
    from cryptoimpl.oracle import registry as oracle_registry

    gv01 = os.path.join(SAMPLES, "gv01_cert_sig_oracle_valid.pcap")
    if not os.path.exists(gv01):
        check("T21：gv01 回归样本存在", False,
              "先跑 python3 tools/gen_g22_oracle_sample.py")
        return

    # ---- 第一段：默认（无预言机）行为不变 --------------------------------
    r0 = run(gv01)
    check("默认不注册预言机时，gv01 上不产生 cert_sig_oracle 事实",
          not any(rel == "cert_sig_oracle" for rel, _t, _e in r0.get("_facts_ev", [])),
          f"cert_sig_oracle 事实数="
          f"{sum(1 for rel, _t, _e in r0.get('_facts_ev', []) if rel == 'cert_sig_oracle')}")
    check("默认不注册预言机时，gv01 上 U15（cert-crypto）正常触发",
          any(u["scope"] == "cert-crypto" for u in r0["undetermined"]),
          f"undetermined={[u['scope'] for u in r0['undetermined']]}")
    check("默认不注册预言机时，G22 不产出任何结论",
          not any(f["rule"] == "G22" for f in r0["findings"])
          and not any(c["rule"] == "G22" for c in r0["confirmed"]),
          f"findings={[f['rule'] for f in r0['findings']]}，"
          f"confirmed={[c['rule'] for c in r0['confirmed']]}")

    registered = oracle_registry.register_all_from_env()
    if not oracle_registry.available_oracles():
        check("T21：未配置 CRYPTOIMPL_ORACLE_*_HOST，真实预言机断言本轮跳过，"
              "不计入失败", True)
        return
    check(f"T21：注册到 {len(registered)} 个预言机后端", bool(registered),
          f"{registered}")

    # ---- 第二段：真实网络 --------------------------------------------------
    def oracle_idx_backends(r: dict) -> dict:
        """idx -> 该 idx 上实际发起过验签调用的后端集合。

        直接读 `cert_sig_oracle` 的原始事实（而不是 finding/confirmed 的
        汇总结论），这样才能证明"链上每张非 CA 证书各自验签"这条改动本身
        生效了——只看最终结论有可能被"至少一张证书触发即可"的聚合逻辑
        掩盖，看不出 idx=1（加密证书）是不是真的被漏掉。
        """
        out: dict = {}
        for rel, t, _e in r.get("_facts_ev", []):
            if rel != "cert_sig_oracle":
                continue
            idx, backend = t[1], t[2]
            out.setdefault(idx, set()).add(backend)
        return out

    r_valid = run(gv01)
    idxb = oracle_idx_backends(r_valid)
    check("gv01（真实 Tongsuo PKI，三后端一致 valid）-> G22 confirmed",
          any(c["rule"] == "G22" for c in r_valid["confirmed"]),
          f"confirmed={[c['rule'] for c in r_valid['confirmed']]}")
    check("gv01 -> 不产出 G22 finding",
          not any(f["rule"] == "G22" for f in r_valid["findings"]),
          f"findings={[f['rule'] for f in r_valid['findings']]}")
    check("gv01 -> U15（cert-crypto）让位（预言机已经判过）",
          not any(u["scope"] == "cert-crypto" for u in r_valid["undetermined"]),
          f"undetermined={[u['scope'] for u in r_valid['undetermined']]}")
    check("gv01 -> chain[0]（签名证书）确实发起了预言机验签（idx=0 有事实）",
          0 in idxb, f"实际出现的 idx 集合={sorted(idxb)}")
    check("gv01 -> chain[1]（加密证书）也确实发起了预言机验签（idx=1 有"
          "事实——这正是本轮要补的缺口，不能只验签名证书）",
          1 in idxb, f"实际出现的 idx 集合={sorted(idxb)}")
    check("gv01 -> idx=0/idx=1 都被同一组已注册后端验过（不是只有一个后端"
          "覆盖了其中一张证书）",
          idxb.get(0) == idxb.get(1) == set(registered),
          f"idx=0 后端={idxb.get(0)}，idx=1 后端={idxb.get(1)}，"
          f"已注册后端={set(registered)}")

    for name in ("gs08_cert_point_anomaly", "gs08b_cert_point_compressed"):
        r = run(os.path.join(SAMPLES, f"{name}.pcap"))
        g22 = [f for f in r["findings"] if f["rule"] == "G22"]
        idxb2 = oracle_idx_backends(r)
        check(f"{name}（已知签名失效）-> G22 finding",
              bool(g22), f"findings={[f['rule'] for f in r['findings']]}")
        check(f"{name} -> G22 结论文本包含 ID 假设免责声明（不能只写签名验证失败）",
              bool(g22) and any("假设签名者标识" in f["detail"] and "不能作为签名被伪造的证据" in f["detail"]
                                for f in g22),
              f"detail={[f['detail'][:30] for f in g22]}")
        check(f"{name} -> 不产出 G22 confirmed",
              not any(c["rule"] == "G22" for c in r["confirmed"]),
              f"confirmed={[c['rule'] for c in r['confirmed']]}")
        check(f"{name} -> chain[0]（签名证书，字节被注入的那张）被验签",
              0 in idxb2, f"实际出现的 idx 集合={sorted(idxb2)}")
        check(f"{name} -> chain[1]（加密证书，未被注入但同样是 stock "
              "OpenSSL 签发）也被独立验签，不因 idx=0 已经 invalid 就"
              "跳过——两者是各自独立的判定对象",
              1 in idxb2, f"实际出现的 idx 集合={sorted(idxb2)}")
        # gs08/gs08b 的加密证书完全未被注入，但仍是 stock OpenSSL 签发——
        # 复用 gen_g22_oracle_sample.py 里已验证过的既有局限（stock OpenSSL
        # 签的 SM2 证书在三后端下全部判 invalid），因此 idx=1 预期也是
        # invalid，而不是"没查到 = 静默通过"。`finding` 的第三个参数是
        # 证书指纹 F（每张证书各不相同），因此这里必须看到**两个不同的
        # subject**——一个是聚合结论就会漏掉的证据：如果只查到一个 subject，
        # 说明 idx=1（加密证书）的 invalid 判定被吞掉了，没有单独出现在
        # findings 里。
        subjects = {f["subject"] for f in g22}
        check(f"{name} -> G22 finding 分别覆盖签名证书与加密证书两个不同"
              "主体（两个不同指纹），不是只报了签名证书这一张就漏了"
              "加密证书",
              len(subjects) == 2,
              f"finding 主体（证书指纹）集合={subjects}")

    r_gm19 = run(os.path.join(SAMPLES, "gm19_t840_ecc_cbc.pcap"))
    check("gm19（TLCP 双证书链，不含 CA，无签发者可验）-> 不发起预言机调用，"
          "不产出任何 G22 结论",
          not any(f["rule"] == "G22" for f in r_gm19["findings"])
          and not any(c["rule"] == "G22" for c in r_gm19["confirmed"]),
          f"findings={[f['rule'] for f in r_gm19['findings']]}，"
          f"confirmed={[c['rule'] for c in r_gm19['confirmed']]}")
    check("gm19 -> U15（cert-crypto）正常触发（没有走到预言机这条例外分支）",
          any(u["scope"] == "cert-crypto" for u in r_gm19["undetermined"]),
          f"undetermined={[u['scope'] for u in r_gm19['undetermined']]}")


def t22_padding_oracle_tools() -> None:
    """T22 填充预言机工具集门禁：验证 relay/batch/multi_flow/analyze 可用性。"""
    print("\n[T22] 填充预言机工具集门禁")

    ret = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "padding_oracle",
                                                       "test_padding_oracle_tools.py")],
                         capture_output=True, text=True)

    # 解析输出中的通过数
    match = re.search(r"门禁结果: (\d+)/(\d+) 通过", ret.stdout)
    if match:
        passed, total = int(match.group(1)), int(match.group(2))
        check(f"padding_oracle 工具集门禁 {passed}/{total} 项通过",
              passed == total and ret.returncode == 0,
              ret.stdout if ret.returncode != 0 else None)
    else:
        check("padding_oracle 工具集门禁输出格式可解析", False,
              f"stdout={ret.stdout[:200]}, stderr={ret.stderr[:200]}")


def _run_py_signal_retry(args: list, env=None):
    """跑一个 Python 子进程；**仅当它被信号杀死**（returncode < 0，如沙箱偶发 SIGSEGV）时重试一次。

    2026-09-29 两次撞到：子进程被信号杀死、stdout 为空、stderr 为空，T23 于是报
    "正例 0 个"——与"用例被删光了"长得一模一样，且没有任何线索。正常失败（returncode > 0）
    绝不重试，否则会把真实的失败洗掉。重试发生过就在输出里注明。"""
    r = subprocess.run([sys.executable] + args, capture_output=True, text=True, env=env)
    if r.returncode < 0:
        print(f"  [WARN] 子进程被信号 {-r.returncode} 杀死（环境级偶发），重试一次：{os.path.basename(args[0])}")
        r = subprocess.run([sys.executable] + args, capture_output=True, text=True, env=env)
    return r


def t23_msverify() -> None:
    """T23 master_secret 独立推导验证器门禁：19 正例全过（11 实验室 + 8 现场），26 种变异全被抓住。

    数下限而不只看返回码：若有人删掉变异用例，返回码照样是 0，门禁却已经空了。"""
    print("\n[T23] master_secret 独立推导验证器（msverify）")
    ret = _run_py_signal_retry([os.path.join(ROOT, "tools", "msverify", "test_msverify.py")])
    ok_lines = [l for l in ret.stdout.splitlines() if l.startswith("  ok ")]
    bad_lines = [l for l in ret.stdout.splitlines() if l.startswith("  FAIL ")]
    n_lab = sum(1 for l in ok_lines if "[lab  ]" in l)
    n_field = sum(1 for l in ok_lines if "[field]" in l)
    n_mut = sum(1 for l in ok_lines if l.split()[1][:1] in ("M", "C") and l.split()[1][1:2].isdigit())
    if ret.returncode < 0:
        check(f"msverify 子进程被信号 {-ret.returncode} 杀死（重试后仍如此）", False, None)
    check(f"msverify 实验室路径（服务端私钥）正例 {n_lab} 个全部闭环通过，至少 11 个",
          n_lab >= 11 and not bad_lines,
          "\n".join(bad_lines) or ret.stderr[-400:] or f"returncode={ret.returncode}，无输出")
    check(f"msverify 现场路径（我方客户端秘密，含 ECDHE）正例 {n_field} 个全部闭环通过，至少 8 个",
          n_field >= 8 and not bad_lines, "\n".join(bad_lines) or ret.stderr[-400:] or None)
    check(f"msverify 变异 {n_mut} 种全部被判为未通过，至少 26 种",
          n_mut >= 26 and not bad_lines and ret.returncode == 0,
          "\n".join(bad_lines) or ret.stderr[-400:] or None)


def t33_msverify_tls() -> None:
    """T33 msverify 国际侧（TLS 1.2 / 1.3）：RFC 8448 全轨迹 + OpenSSL TLS1-PRF 核对；7 条真实 OpenSSL 握手正例全过，
    变异全被抓。数下限：删掉用例返回码照样 0。（2026-11-03，feedback-intl-and-gm-parity）"""
    print("\n[T33] msverify TLS 1.2 / 1.3（国际侧）")
    d = os.path.join(ROOT, "tools", "msverify")
    r1 = _run_py_signal_retry([os.path.join(d, "test_tlskdf.py")])
    ok1 = [l for l in r1.stdout.splitlines() if l.startswith("  ok ")]
    bad1 = [l for l in r1.stdout.splitlines() if l.startswith("  FAIL ")]
    check("T33 tlskdf：TLS 1.3 对 RFC 8448 §3 全轨迹逐字节通过",
          any("RFC 8448" in l for l in ok1) and not bad1, "\n".join(bad1) or r1.stderr[-300:] or None)
    check("T33 tlskdf：TLS 1.2 PRF 与 OpenSSL TLS1-PRF 一致、4 个 1.2 套件记录自造回解",
          any("TLS1-PRF" in l for l in ok1) and sum("自造记录" in l for l in ok1) >= 4 and not bad1,
          "\n".join(bad1) or None)
    n_mut1 = sum("源码变异" in l for l in ok1)
    check(f"T33 tlskdf：源码变异 {n_mut1} 个全被抓，至少 7", n_mut1 >= 7 and r1.returncode == 0)
    r2 = _run_py_signal_retry([os.path.join(d, "test_tls_msverify.py")])
    ok2 = [l for l in r2.stdout.splitlines() if l.startswith("  ok ")]
    bad2 = [l for l in r2.stdout.splitlines() if l.startswith("  FAIL ")]
    n_pos = sum(1 for l in ok2 if ": KEYLOG_VERIFIED_BY_FINISHED" in l or ": VERIFIED_INDEPENDENT" in l)
    n_mut2 = sum(1 for l in ok2 if " M" in l and l.split(" M")[1][:1].isdigit())
    check(f"T33 tls_ms_verify：真实 OpenSSL 握手正例 {n_pos} 条全部闭环，至少 7（含 HRR、EtM、EMS、RSA 独立链）",
          n_pos >= 7 and not bad2 and any("HelloRetryRequest" in l for l in ok2) and any("encrypt_then_mac=True" in l for l in ok2),
          "\n".join(bad2) or r2.stderr[-300:] or None)
    check(f"T33 tls_ms_verify：变异 {n_mut2} 项全部把结论拉下 GOOD，至少 18", n_mut2 >= 18 and r2.returncode == 0 and not bad2,
          "\n".join(bad2) or None)


def t24_crypto_pure() -> None:
    """T24 纯 Python SM3/SM4：国标 KAT、OpenSSL 差分、变异、接线；并以 cross 模式重跑 msverify。

    动机：msverify 的"独立复算"若走 hashlib/cryptography，就与被测的 Tongsuo（OpenSSL fork）
    共享代码。T24 守住三件事——纯实现是对的（KAT）、验证链确实用的是它（WIRE）、
    在全部真实样本上它与 OpenSSL 逐次一致（cross 模式下任何分歧即抛异常）。"""
    print("\n[T24] 纯 Python SM3/SM4 后端（去 OpenSSL 共模）")
    d = os.path.join(ROOT, "tools", "msverify")
    ret = subprocess.run([sys.executable, os.path.join(d, "test_cryptopure.py")],
                         capture_output=True, text=True)
    oks = [l for l in ret.stdout.splitlines() if l.startswith("  ok ")]
    fails = [l for l in ret.stdout.splitlines() if l.startswith("  FAIL ")]
    # 注意按各自独有的字样计数：KAT 行本身不含"KAT"二字，若按"KAT"数会数到变异行上去
    # 2026-10-03：加入 GB/T 32918.2/.3/.4/.5 附录示例（4 行）与 11 个 SM2 变异，下限随之上调——
    # 下限不跟着涨，删掉 SM2 测试门禁照样绿，等于没加
    for tag, need in (("附录 A", 6), ("KAT 变红", 20), ("复算链上无直接 OpenSSL", 2)):
        n = sum(1 for l in oks if tag in l)
        check(f"T24 {tag}：{n} 项，至少 {need} 项", n >= need and not fails,
              "\n".join(fails) or ret.stderr[-400:] or None)
    check("T24 纯后端门禁整体通过", ret.returncode == 0 and not fails,
          "\n".join(fails) or ret.stderr[-400:] or None)
    env = dict(os.environ, MSVERIFY_CRYPTO="cross")
    r2 = _run_py_signal_retry([os.path.join(d, "test_msverify.py")], env=env)
    # 失败时报出**具体哪几行 FAIL**与退出码，而不是输出的最后 600 字符——
    # 2026-09-29 一次偶发失败的尾部截取恰好只截到后面全部 ok 的行，原因无从追查
    fails2 = [l for l in r2.stdout.splitlines() if l.startswith("  FAIL ")]
    detail = None
    if r2.returncode or fails2:
        detail = (f"returncode={r2.returncode}; FAIL 行：{fails2 or '无'}; "
                  f"stderr 尾部：{r2.stderr[-300:]}")
    check("T24 cross 模式：msverify 全部正例与变异在纯/OpenSSL 双后端下逐次一致",
          r2.returncode == 0 and "BackendDisagreement" not in (r2.stdout + r2.stderr), detail)


def t25_power_on_selftest() -> None:
    """T25 上电自检与错误状态：自检项各自守得住，错误状态真的阻断输出。

    "自检失败即禁止输出"若只写在文档里，等于没有。这里逐项把它弄坏看它红不红，
    并实际跑一次 run_demo，断言错误状态下退出码为 2 且**报告文件没有被改写**。"""
    print("\n[T25] 上电自检与错误状态")
    from cryptoimpl import selftest as ST
    from cryptoimpl import datalog as D

    # 1. 各 KAT 在正常环境下通过
    for name, fn in (("SM3", ST._kat_sm3), ("曲线方程", ST._kat_curve),
                     ("推理引擎分层否定", ST._kat_engine), ("判据库加载", ST._load_criteria),
                     ("小标量私钥判定", ST._kat_weakscalar)):
        err = fn()
        check(f"T25 上电自检项『{name}』在正常环境下通过", err is None, err)

    # 2. 引擎 KAT 守得住：把 Engine.run 换成空操作，KAT 必须变红
    orig = D.Engine.run
    D.Engine.run = lambda self, rules, max_iter=100: 0
    try:
        check("T25 变异：推理引擎失效（run 为空操作）时引擎 KAT 变红", ST._kat_engine() is not None)
    finally:
        D.Engine.run = orig

    # 2b. 小标量私钥 KAT 守得住：大步只走一个方向（删掉对 −Q 的第二遍）时 n−5 必须漏、KAT 必须变红
    from cryptoimpl import weakscalar as WS
    orig_dlog = WS.small_scalar_dlog
    WS.small_scalar_dlog = lambda Q, key, bits=WS.PIPELINE_BITS: WS._giant(
        Q, WS.EC.CURVES[key], key, max(1, -(-(1 << bits) // (1 << WS.BABY_BITS))))
    try:
        check("T25 变异：小标量私钥只搜正方向时 KAT 变红", ST._kat_weakscalar() is not None)
    finally:
        WS.small_scalar_dlog = orig_dlog

    # 3. 指纹：确定、有区分力、跨行尾一致
    fp1, fp2 = ST.criteria_fingerprint(), ST.criteria_fingerprint()
    check("T25 判据库指纹可复算（两次计算一致）", fp1["digest"] == fp2["digest"])
    check(f"T25 判据库指纹覆盖 {len(fp1['files'])} 个判据文件",
          set(fp1["files"]) == set(ST.CRITERIA_FILES))
    p = os.path.join(ROOT, "rules", "global.dl")
    raw = open(p, "rb").read()
    try:
        open(p, "wb").write(raw + b"\n% mutation\n")
        changed = ST.criteria_fingerprint()["digest"] != fp1["digest"]
        lf = raw.replace(b"\r\n", b"\n")
        open(p, "wb").write(lf.replace(b"\n", b"\r\n"))
        crlf_same = ST.criteria_fingerprint()["digest"] == fp1["digest"]
    finally:
        open(p, "wb").write(raw)
    check("T25 变异：判据文件追加一行注释，指纹即变", changed)
    check("T25 同一判据在 CRLF 与 LF 检出下指纹相同（跨平台重算可成立）", crlf_same)
    check("T25 变异复原后指纹回到原值", ST.criteria_fingerprint()["digest"] == fp1["digest"])

    # 4. 错误状态真的阻断：伪造一张指纹不符的凭证，跑 run_demo，断言退出码 2 且报告未被改写
    cert_bak = open(ST.CERT_PATH, "rb").read() if os.path.exists(ST.CERT_PATH) else None
    rpt = os.path.join(ROOT, "out", "report.html")
    before = os.path.getmtime(rpt) if os.path.exists(rpt) else None
    try:
        os.makedirs(os.path.dirname(ST.CERT_PATH), exist_ok=True)
        with open(ST.CERT_PATH, "w", encoding="utf-8") as f:
            json.dump({"criteria_fingerprint": "0" * 64}, f)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "run_demo.py")],
                           capture_output=True, text=True, timeout=300)
        after = os.path.getmtime(rpt) if os.path.exists(rpt) else None
        check("T25 错误状态：指纹与凭证不符时 run_demo 退出码为 2", r.returncode == 2,
              None if r.returncode == 2 else f"rc={r.returncode} {r.stdout[-300:]}")
        ok = before == after and "检出" not in r.stdout
        check("T25 错误状态：不输出任何检测结论、不改写报告", ok,
              None if ok else r.stdout[-300:])
        # 撤销记录同样必须阻断
        ST.revoke_certificate("T25 测试")
        r2 = subprocess.run([sys.executable, os.path.join(ROOT, "run_demo.py")],
                            capture_output=True, text=True, timeout=300)
        check("T25 错误状态：凭证被撤销时 run_demo 同样退出码为 2",
              r2.returncode == 2 and "已撤销" in r2.stdout,
              None if r2.returncode == 2 else r2.stdout[-300:])
    finally:
        # 挂载目录不允许删文件：原先没有凭证就写一条撤销记录代替"删除"
        if cert_bak is None:
            ST.revoke_certificate("T25 复原：测试前本无凭证")
        else:
            open(ST.CERT_PATH, "wb").write(cert_bak)

    # 5. 越过开关只能越过"未校准"，越不过 KAT
    orig = ST._kat_sm3
    ST._kat_sm3 = lambda: "注入的 KAT 失败"
    try:
        try:
            ST.power_on_self_test(allow_uncalibrated=True)
            blocked = False
        except ST.SelfTestFailure:
            blocked = True
    finally:
        ST._kat_sm3 = orig
    check("T25 --allow-uncalibrated 越不过 KAT 失败（硬失败不可越过）", blocked)

    # 6. 全量规则自检（2026-10-03）：正常环境通过；三种破坏各自变红，且都是硬失败
    err, st = ST.full_rule_selftest()
    check(f"T25 全量规则自检通过（{st.get('rules')} 条规则 × {st.get('sessions')} 会话，"
          f"{st.get('rules_with_resident_positive')} 条有常驻阳性样本）", err is None, err)
    import cryptoimpl.analyze as _AN
    orig_score = _AN.score

    def _drop_one(bundle):                         # 模拟"某条规则静默失效"：结论里少一条 G23
        for r in bundle["results"]:
            r["findings"] = [f for f in r["findings"] if f["rule"] != "G23"]
        return orig_score(bundle)
    for desc, patch in (("规则 G23 静默失效", lambda: setattr(_AN, "score", _drop_one)),):
        patch()
        try:
            e1, _ = ST.full_rule_selftest()
            try:
                ST.power_on_self_test(allow_uncalibrated=True)
                hard = False
            except ST.SelfTestFailure:
                hard = True
        finally:
            _AN.score = orig_score
        check(f"T25 全量规则自检：{desc} → 变红，且 --allow-uncalibrated 越不过", bool(e1) and hard, e1)
    saved = dict(ST.NO_RESIDENT_POSITIVE)
    ST.NO_RESIDENT_POSITIVE.clear()
    try:
        e2, _ = ST.full_rule_selftest()
    finally:
        ST.NO_RESIDENT_POSITIVE.update(saved)
    check("T25 全量规则自检：删掉 G22 的'无常驻阳性'登记 → 报'规则无阳性样本且未登记'",
          bool(e2) and "G22" in e2, e2)
    # 2026-11-03 教训：这段篡改真文件 + finally 复原的写法，在进程被 SIGSEGV 杀死时 finally 不会执行——
    # 沙箱里一次崩溃就把篡改过的 ground_truth.json 留在了盘上，之后所有门禁（含 lab 重冻）都在拿
    # 被篡改的期望跑，lab 的 T25 报 "extra=1 G23" 才被发现。改成：先写备份文件到磁盘（进程死了也在），
    # 开头若发现备份存在就先复原；篡改用临时副本 + monkeypatch SAMPLES_DIR，根本不碰真文件。
    gt = os.path.join(SAMPLES, "ground_truth.json")
    bak = gt + ".t25bak"
    if os.path.exists(bak):                      # 上一次在篡改窗口内被杀：先复原
        open(gt, "wb").write(open(bak, "rb").read())
        os.remove(bak)
        print("  [WARN] 发现上次 T25 残留的 ground_truth 备份，已复原")
    raw = open(gt, "rb").read()
    import tempfile, shutil as _sh
    tmpd = tempfile.mkdtemp(prefix="t25gt_")
    try:
        for f_ in os.listdir(SAMPLES):
            src = os.path.join(SAMPLES, f_)
            if f_.endswith(".pcap"):
                os.symlink(src, os.path.join(tmpd, f_)) if hasattr(os, "symlink") else _sh.copy(src, tmpd)
        # 信任锚与吊销源也要跟着走：analyze_dir 按 sample_dir/pki_trust 配置 PKI，少了它 C14 类结论会整体变化，
        # 那样 extra/fn 里混进的就不只是我们故意篡改的 G23 了
        if os.path.isdir(os.path.join(SAMPLES, "pki_trust")):
            os.symlink(os.path.join(SAMPLES, "pki_trust"), os.path.join(tmpd, "pki_trust"))
        d = json.loads(raw)
        d["gm37_ske_sig_tampered"]["expected_rules"] = []      # 篡改期望：把 G23 阳性改成"不该亮"
        open(os.path.join(tmpd, "ground_truth.json"), "w", encoding="utf-8").write(json.dumps(d, ensure_ascii=False))
        orig_dir = ST.SAMPLES_DIR
        ST.SAMPLES_DIR = tmpd
        try:
            e3, _ = ST.full_rule_selftest()
            cert_ok = ST.read_certificate() or {}
            moved = cert_ok.get("benchmark_fingerprint") and ST.benchmark_fingerprint()["digest"] != cert_ok["benchmark_fingerprint"]
        finally:
            ST.SAMPLES_DIR = orig_dir
    finally:
        _sh.rmtree(tmpd, ignore_errors=True)
    assert open(gt, "rb").read() == raw, "T25 不得改动真实 ground_truth.json"
    check("T25 篡改 ground truth：全量规则自检报多报，且基准指纹随之偏离凭证",
          bool(e3) and "extra" in e3 and (moved or not cert_ok.get("benchmark_fingerprint")), e3)


def t26_mutation_score() -> None:
    """T26 判据变异得分：锁住已测得的得分下限，并在规则改动后提示得分已过期。

    全量变异约 15 分钟，门禁里不重跑，只核对冻结结果：
      * 覆盖完整的变异全集（857 个，0 崩溃）；
      * 规则未改动时，K1/K2 不得低于冻结下限（只许升不许降）；
      * 规则改动后结果即过期——此时**不判失败**（否则每改一条规则都要先等 15 分钟），
        但明确打印"已过期"，且自检凭证照常签发；投稿/发布前必须重跑。"""
    print("\n[T26] 判据变异得分（冻结结果）")
    p = os.path.join(ROOT, "out", "mutation_score.json")
    if not os.path.exists(p):
        check("T26 变异得分结果存在（python3 tools/mutation_score.py）", False, p)
        return
    s = json.load(open(p, encoding="utf-8"))["summary"]
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import mutation_score as MS
    fresh = s.get("rules_digest") == MS.rules_digest()
    check(f"T26 变异全集完整：{s['mutants']} 个，崩溃 {s['crash']}",
          s["mutants"] == len(MS.all_mutants()) or not fresh, None)
    # 2026-11-04：分片基线各自独立求值，合并时核对一致（mutation_score.merge 写入）；旧结果无此字段不判
    bl = s.get("baseline", {})
    check(f"T26 各分片基线一致（复核 {bl.get('rechecked', '-')}，两次不同 {bl.get('recheck_mismatch', '-')}，"
          f"不稳定 {s.get('unstable', 0)}）", bl.get("shards_agree", True) is not False)
    # 2026-09-29 实测 438/857 与 531/857；只许上调。用分数而不是四舍五入后的小数——
    # 首版写 0.620，而实测 531/857=0.6196，门禁把自己的基线判成了失败
    FLOOR_K1, FLOOR_K2 = 572 / 891, 628 / 891     # K1 含合成输入门禁（mutation_gates.py）
    if fresh:
        # 用计数重算，不用 summary 里四舍五入到 4 位的得分——0.6196 < 531/857，
        # 第二版门禁又一次把自己的基线判成了失败
        n = s["evaluated"]
        k1 = (s["killed_load"] + s["killed_score"] + s.get("killed_gate", 0)) / n
        k2 = s["killed"] / n
        check(f"T26 K1 门禁变异得分 {k1:.1%} ≥ 下限 {FLOOR_K1:.1%}", k1 >= FLOOR_K1)
        check(f"T26 K2 含回归比对 {k2:.1%} ≥ 下限 {FLOOR_K2:.1%}", k2 >= FLOOR_K2)
    else:
        print("  [WARN] 规则或基准已改动，变异得分结果过期；投稿/发布前须重跑 tools/mutation_score.py")


def main() -> int:
    print("CryptoImpl-Bench 自检门禁")
    print("=" * 78)
    for fn in (t1_cert_cross_check, t2_version_spoof, t3_cert_corrupt,
               t4_snaplen, t5_reorder, t6_record_split, t7_fuzz, t8_reproducible,
               t9_ontology_gate, t10_cross_session, t11_souffle_export,
               t12_profile_isolation, t13_params_tier,
               t14_sm2_cert_cross_check, t15_cert_sensitivity,
               t16_tlcp_kx_rules, t17_absence_semantics,
               t18_weakness_semantics, t19_point_curve_validity,
               t20_auto_mapping_sync, t21_sig_oracle, t22_padding_oracle_tools,
               t23_msverify, t24_crypto_pure, t25_power_on_selftest,
               t26_mutation_score, t27_pki, t28_fd_assumptions,
               t29_new_rule_guards, t30_probe_audit, t31_dual_engine_agreement,
               t32_evidence_enforced, t33_msverify_tls):
        try:
            fn()
        except Exception as e:
            check(f"{fn.__name__} 执行异常", False, f"{type(e).__name__}: {e}")
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", "verify.json"), "w", encoding="utf-8") as f:
        json.dump({"passed": len(PASS), "failed": len(FAIL),
                   "pass_items": PASS, "fail_items": FAIL}, f,
                  ensure_ascii=False, indent=2)
    # 自检凭证：只在 0 失败时签发，并绑定当前判据库指纹；有失败则撤销旧凭证。
    # run_demo 的上电自检据此判断"当前这版判据是否通过了全量校准"。
    from cryptoimpl import selftest as _ST
    cert = _ST.write_certificate(len(PASS), len(FAIL))
    print("\n" + "=" * 78)
    print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
    if FAIL:
        print("失败项：" + "、".join(FAIL))
        print("自检凭证：已撤销（run_demo 将拒绝出具报告，除非显式 --allow-uncalibrated）")
    else:
        print(f"自检凭证：已签发，判据库指纹 {cert['criteria_fingerprint'][:16]}…")
    return 1 if FAIL else 0


def t27_pki() -> None:
    """T27 证书路径验证 / 签名验签 / 吊销查询：KAT 与互通、真实联网、变异、边界声明。"""
    print("\n[T27] 证书路径验证 / 签名验签 / 吊销查询")
    r = _run_py_signal_retry([os.path.join(HERE, "test_pki.py")])
    oks = [l for l in r.stdout.splitlines() if l.startswith("  ok ")]
    fails = [l for l in r.stdout.splitlines() if l.startswith("  FAIL ")]
    for tag, need in (("[SIG]", 6), ("[NET]", 5), ("[MUT]", 5), ("[BND]", 2)):
        sec = r.stdout.split(tag, 1)[1].split("\n[", 1)[0] if tag in r.stdout else ""
        n = sum(1 for l in sec.splitlines() if l.startswith("  ok "))
        check(f"T27 {tag} {n} 项通过，至少 {need} 项", n >= need and not fails,
              None if (n >= need and not fails) else ("\n".join(fails) or f"rc={r.returncode} {r.stderr[-300:]}"))


def t28_fd_assumptions() -> None:
    """T28 规则互斥性证明（tools/formal/z3_rules.py）所依赖的函数依赖前提，在全基准事实库上成立。

    证明本身不进门禁（依赖 z3）；进门禁的是它的前提——删掉 facts.py 里任一处 break，
    证明会静默失效，这里会变红。另带一条自变异：人为注入一条违反前提的事实，必须被查出。"""
    print("\n[T28] 互斥性证明的函数依赖前提")
    sys.path.insert(0, os.path.join(HERE, "formal"))
    from fd_assumptions import FDS, violations
    b = analyze_dir(SAMPLES)
    facts = [(rel, list(tup)) for r in b["results"] for rel, tup in r.get("facts", [])]
    for rel, k, key, val, rid, how in FDS:
        n = sum(1 for r_, t in facts if r_ == rel)
        bad = [v for v in violations(facts, [(rel, k, key, val, rid, how)])]
        check(f"T28 {rel}（{rid} 的前提）在 {n} 条事实上成立", n > 0 and not bad,
              None if (n > 0 and not bad) else (f"违反 {bad[:2]}" if bad else "基准中无该谓词事实，前提无从核验"))
    from fd_assumptions import INCLS, incl_violations
    # cert_sig_oracle 只在注册了预言机时才有：注入一个恒 unavailable 的后端，在 gv01 上构造
    # ——同时考两件事：包含依赖在真实发起的验签事实上成立；Z3 找出的 G22 空隙由 U32 补上
    from cryptoimpl.oracle import registry as _OR, base as _OB

    class _Unavail(_OB.SignatureVerifyOracle):
        name = "t28-unavailable"

        def available(self):
            return True

        def verify_cert_signature(self, leaf_der, issuer_der):
            return _OB.OracleResult(_OB.Verdict.UNAVAILABLE, self.name, "T28 注入")

    _OR.register(_Unavail())
    try:
        rv = run(os.path.join(SAMPLES, "gv01_cert_sig_oracle_valid.pcap"))
    finally:
        _OR.unregister(_Unavail.name)
    facts += [(rel, list(tup)) for rel, tup in rv.get("facts", [])]
    g22 = [f for f in rv["findings"] if f["rule"] == "G22"] + [c for c in rv.get("confirmed", []) if c["rule"] == "G22"]
    check("T28 验签预言机恒 unavailable：G22 不出结论、由 U32 声明不可判定（Z3 完备性反例的回归）",
          not g22 and any("给不出结论" in u.get("reason", "") for u in rv["undetermined"]))
    for inc in INCLS:
        n = sum(1 for r_, t in facts if r_ == inc[0])
        bad = incl_violations(facts, [inc])
        check(f"T28 包含依赖 {inc[0]}⊆{inc[3]}（完备性证明前提）在 {n} 条事实上成立", n > 0 and not bad,
              None if (n > 0 and not bad) else (f"违反 {bad[:2]}" if bad else "基准中无该谓词事实，前提无从核验"))
    probe = next(((rel, t) for rel, t in facts if rel == "cke_layout"), None)
    if probe:
        rel, t = probe
        mut = facts + [(rel, [t[0], t[1], "bare" if t[2] != "bare" else "u16_prefixed"])]
        check("T28 自变异：注入违反前提的 cke_layout 事实，被查出", bool(violations(mut)))


def t29_new_rule_guards() -> None:
    """T29 握手签名 / SM2 密文判据（G23–G27、U30、U31）的剖面守卫与 ber_long_length 政策。

    2026-10-03 重冻时变异得分低于下限，存活变异体指出三处门禁缺口：
      ① 删掉这些规则里的 TLCP 剖面守卫没有任何门禁察觉——因为抽取层本就只在 TLCP 下发这些事实，
         守卫在样本上永远不起作用。但守卫是判据的一部分（剖面隔离，见 T12）：抽取层若有一天在 TLS
         会话上也发了 hs_sig，判据不该跟着把 GB/T 38636 的条款套到 TLS 上。这里直接往 TLS 会话的
         事实库里注入这些事实，断言规则不开火。
      ② 删掉政策事实 sig_struct_ok("ber_long_length") 没人察觉——基准里没有长格式长度的签名。
         这里注入一条 ber_long_length 的 TLCP 事实，断言 G25 判合规而不是违规或沉默。"""
    print("\n[T29] 握手签名与 SM2 密文判据的剖面守卫")
    from cryptoimpl.facts import extract
    from cryptoimpl.datalog import Engine

    def fire(path, extra):
        x = extract(path, REG)
        eng = Engine()
        for rel, tup, ev in x.facts:
            eng.add_fact(rel, tup, ev)
        for rel, tup in extra:
            eng.add_fact(rel, (x.sid,) + tup, None)
        eng.run(BUNDLE["local"])
        rid = lambda t: t[1]
        return ({rid(t) for t in eng.query("finding")}, {rid(t) for t in eng.query("confirmed")},
                {t[1] for t in eng.query("undetermined")})

    tls = os.path.join(SAMPLES, "b02_baseline_tls12.pcap")
    bad = [("hs_sig", ("server_key_exchange", "invalid")), ("hs_sig", ("certificate_verify", "invalid")),
           ("hs_sig", ("server_key_exchange", "undecidable")),
           ("hs_sig_struct", ("server_key_exchange", "bad")), ("cke_sm2cipher", ("bad", "off_curve")),
           ("cke_sm2cipher", ("bad", "unreadable"))]
    good = [("hs_sig", ("server_key_exchange", "valid")), ("hs_sig", ("certificate_verify", "valid")),
            ("hs_sig_struct", ("server_key_exchange", "der")), ("cke_sm2cipher", ("der", "on_curve"))]
    ours = {"G23", "G24", "G25", "G26", "G27"}
    f1, c1, u1 = fire(tls, bad)
    f2, c2, _ = fire(tls, good)
    check("T29 TLS 会话注入 invalid/bad/off_curve：G23–G27 一条都不开火（剖面守卫）",
          not (f1 & ours), sorted(f1 & ours) or None)
    check("T29 TLS 会话注入 undecidable/unreadable：U30/U31 不声明（剖面守卫）",
          not ({"hs-sig", "cke-c1"} & u1), sorted({"hs-sig", "cke-c1"} & u1) or None)
    check("T29 TLS 会话注入 valid/der/on_curve：G23–G27 不给 confirmed（剖面守卫）",
          not (c2 & ours), sorted(c2 & ours) or None)
    tlcp = os.path.join(SAMPLES, "gm02_gotlcp_ecdhe_gcm.pcap")
    x = extract(tlcp, REG)
    keep = [(r, t, e) for r, t, e in x.facts if r != "hs_sig_struct"]
    eng = Engine()
    for rel, tup, ev in keep:
        eng.add_fact(rel, tup, ev)
    eng.add_fact("hs_sig_struct", (x.sid, "server_key_exchange", "ber_long_length"), None)
    eng.run(BUNDLE["local"])
    fx = {t[1] for t in eng.query("finding")}
    cx = {t[1] for t in eng.query("confirmed")}
    check("T29 签名长度用非最短长格式（ber_long_length）：G25 判合规，不判违规（§7.3 未规定 DER）",
          "G25" in cx and "G25" not in fx, f"finding={sorted(fx & ours)} confirmed={sorted(cx & ours)}")


    # 2026-11-04：G30/G31 小标量私钥判据核心的五曲线单元测试（含独立复验不符必须降级）。
    # 单独进程跑；仅被信号杀死时重跑（环境级段错误），正常失败不重跑。
    import subprocess as _sp
    for _ in range(3):
        r = _sp.run([sys.executable, os.path.join(ROOT, "tools", "test_weakscalar_pipeline.py")],
                    capture_output=True, text=True, timeout=900)
        if r.returncode >= 0:
            break
    check("T29 小标量私钥判据（G30/G31）五曲线单元测试全过", r.returncode == 0,
          (r.stdout + r.stderr)[-300:])


def t30_probe_audit() -> None:
    """T30 第三方抓包审计核对器（tools/audit/audit_check.py，论文 §8.8）的离线门禁。

    核对器与检查工具零共享代码，这里只断言它的判定行为：真实 ECC 握手对"正常 C₁"声明判一致；
    C₁ 被改到曲线外的样本被报为"未声明"；多出一条连接、清单摘要被改都必须报出。
    完整的在线演示（真实抓包、夹带探测）见 docker/tlcp-lab/harness/audit_demo.sh。"""
    print("\n[T30] 第三方抓包审计核对器")
    import importlib.util, copy
    spec = importlib.util.spec_from_file_location("audit_check", os.path.join(HERE, "audit", "audit_check.py"))
    AC = importlib.util.module_from_spec(spec); spec.loader.exec_module(AC)
    src = open(os.path.join(HERE, "audit", "audit_check.py"), encoding="utf-8").read()
    check("T30 核对器不 import 检查工具的任何模块（零共享代码）",
          "cryptoimpl" not in "".join(l for l in src.splitlines() if l.lstrip().startswith(("import", "from"))))
    fl = AC.tcp_flows(os.path.join(SAMPLES, "gm31_gotlcp_ecc_gcm.pcap")); f = fl[0]
    m = {"format": "cryptoimpl-probe-manifest/1", "mode": "active",
         "targets": [{"name": "t", "ip": f["server"][0], "port": f["server"][1]}],
         "connections": [{"seq": 1, "target": "t", "suite": "ECC_SM4_GCM_SM3", "purpose": "participatory",
                          "expect": {"cke_c1": "on_curve"}}]}
    check("T30 如实：真实 ECC 握手对'正常 C₁'声明判一致", AC.audit(m, fl, f["client"][0]) == [])
    fo = AC.tcp_flows(os.path.join(SAMPLES, "gm40_ecc_cke_c1_off_curve.pcap"))
    r = AC.audit(m, fo, fo[0]["client"][0])
    check("T30 夹带：C₁ 在曲线外而清单声明正常 → 报'未声明'", any("[未声明]" in x and "offcurve" in x for x in r), r)
    m0 = copy.deepcopy(m); m0["connections"] = []
    check("T30 漏报：清单少一条 → 报'未声明'连接", any("[未声明]" in x for x in AC.audit(m0, fl, f["client"][0])))
    m2 = copy.deepcopy(m); m2["connections"][0]["suite"] = "ECDHE_SM4_GCM_SM3"
    check("T30 虚报：声明的连接在抓包里找不到 → 报'声明了但抓包中没有'",
          any("声明了但抓包中没有" in x for x in AC.audit(m2, fl, f["client"][0])))
    d = AC.canonical_digest(m); m3 = copy.deepcopy(m); m3["targets"].append({"name": "x", "ip": "1.2.3.4", "port": 1})
    check("T30 改单：清单任一字段改动，规范化摘要随之改变", AC.canonical_digest(m3) != d
          and AC.canonical_digest(json.loads(json.dumps(m, indent=4))) == d)


def _supervised() -> int:
    """在子进程里跑 main()；**仅当子进程被信号杀死**（SIGSEGV 等）时重跑，最多 4 次。

    本沙箱有一个已知的环境级堆损坏（2026-09-28 记录：崩溃点随机落在纯 Python 代码里，
    faulthandler 显示加载了 _cffi_backend；PYTHONMALLOC=debug 下显著减少）。
    2026-09-29 引入 PKI 路径后单进程负载变大，全量门禁的崩溃率升到约一半；
    同一份代码在另一台机器（Kali，Python 3.14 / cryptography 46）上 0/6。
    正常失败（returncode > 0）绝不重跑。重跑次数写进 verify.json 与自检凭证，不隐藏。"""
    import subprocess as _sp
    env = dict(os.environ, CIB_VERIFY_CHILD="1")
    for attempt in range(1, 5):
        r = _sp.run([sys.executable, os.path.abspath(__file__)] + sys.argv[1:], env=env)
        if r.returncode >= 0:
            if attempt > 1:
                vj = os.path.join(ROOT, "out", "verify.json")
                if os.path.exists(vj):
                    d = json.load(open(vj, encoding="utf-8"))
                    d["signal_retries"] = attempt - 1
                    json.dump(d, open(vj, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
                from cryptoimpl import selftest as _ST
                c = _ST.read_certificate()
                if c and not c.get("revoked"):
                    c["signal_retries"] = attempt - 1
                    _ST._write(c)
                print(f"（门禁子进程曾被信号杀死 {attempt - 1} 次后重跑，已记入 verify.json 与自检凭证）")
            return r.returncode
        print(f"\n[WARN] 门禁子进程被信号 {-r.returncode} 杀死（环境级偶发），第 {attempt} 次，重跑…\n",
              flush=True)
    print("门禁子进程连续 4 次被信号杀死，放弃")
    return 3


if __name__ == "__main__":
    sys.exit(main() if os.environ.get("CIB_VERIFY_CHILD") else _supervised())
