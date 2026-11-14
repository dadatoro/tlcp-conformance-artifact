#!/usr/bin/env python3
"""gen_samples.py — 生成"带缺陷标注的真实 TLS 握手"样本集。

方法学说明（写给评审/甲方看的）
--------------------------------
基准样本的可信度取决于它是否来自 **真实密码库**。纯合成的字节流很容易带上
非预期的可区分特征，使检测效果虚高。因此本工具：

  1. 用 `cryptography` 库按需签发 **真实 X.509 证书**（可控签名算法、模长、
     有效期、SAN、CA 链），而不是伪造 DER；
  2. 用系统 `openssl s_server` / `s_client` 跑 **真实握手**，参数只控制
     "允许什么"，握手字节由 OpenSSL 自己产生；
  3. 中间串一个记录代理，把双向字节按真实时序落成 pcap（含合成 TCP 三次握手，
     可直接用 Wireshark 打开复核）。

每个样本同时产出 ground truth 标注（预期命中的规则 ID），用于计算检出率/误报率。
"""

from __future__ import annotations

import datetime as dt
import json
import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from cryptoimpl.pcapio import PcapWriter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(SAMPLES, "pki")


# ---------------------------------------------------------------- 证书签发
def _name(cn: str, o: str = "CryptoImpl-Bench Demo") -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def make_ca(name: str, key_bits: int = 3072, hash_alg=hashes.SHA256()):
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=30))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                     False, False), critical=True)
        .sign(key, hash_alg)
    )
    return key, cert


def make_leaf(ca_key, ca_cert, cn: str, *, key_bits=2048, hash_alg=hashes.SHA256(),
              days_valid=180, not_before_offset=-1, sans=None, self_signed=False,
              ca_flag=False, ecdsa=False):
    if ecdsa:
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    now = dt.datetime.now(dt.timezone.utc)
    nb = now + dt.timedelta(days=not_before_offset)
    na = nb + dt.timedelta(days=days_valid)
    issuer_name = _name(cn) if self_signed else ca_cert.subject
    signer = key if self_signed else ca_key
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=ca_flag, path_length=None),
                       critical=True)
    )
    if sans:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False)
    cert = b.sign(signer, hash_alg)
    return key, cert


def make_leaf_sha1_via_openssl(ca_cert_file: str, ca_key_file: str,
                               out_key: str, out_cert: str,
                               cn: str = "demo.example.com",
                               sans=("demo.example.com",)) -> None:
    """用 openssl CLI 签发 SHA-1 证书。

    现代 `cryptography`（>=45）已彻底移除 SHA-1 签名能力——这本身就印证了
    "SHA-1 证书是缺陷"的前提。但基准里必须有这类真实样本，所以改用 OpenSSL
    CLI 生成（OpenSSL 3.0 仍允许以 SHA-1 签名，只是默认安全级别下拒绝验证）。
    """
    csr = out_cert + ".csr"
    ext = out_cert + ".ext"
    with open(ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\n")
        f.write("subjectAltName=" + ",".join(f"DNS:{s}" for s in sans) + "\n")
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", out_key, "-out", csr,
                    "-subj", f"/C=CN/O=CryptoImpl-Bench Demo/CN={cn}"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-sha1", "-in", csr,
                    "-CA", ca_cert_file, "-CAkey", ca_key_file,
                    "-CAcreateserial", "-days", "180",
                    "-extfile", ext, "-out", out_cert],
                   check=True, capture_output=True)
    # 追加 CA 证书，构成完整链
    with open(out_cert, "a") as f, open(ca_cert_file) as ca:
        f.write(ca.read())


def write_pem(path_key, path_cert, key, certs):
    with open(path_key, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(path_cert, "wb") as f:
        for c in certs:
            f.write(c.public_bytes(serialization.Encoding.PEM))


# ---------------------------------------------------------------- 记录代理
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class RecordingProxy(threading.Thread):
    """监听 listen_port，转发到 target_port，逐块记录方向/时间戳/字节。"""

    def __init__(self, listen_port: int, target_port: int):
        super().__init__(daemon=True)
        self.listen_port, self.target_port = listen_port, target_port
        self.log: list[tuple[bool, float, bytes]] = []
        self.lock = threading.Lock()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen_port))
        self.srv.listen(1)

    def _pump(self, src, dst, from_client):
        try:
            while True:
                data = src.recv(65535)
                if not data:
                    break
                with self.lock:
                    self.log.append((from_client, time.time(), data))
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def run(self):
        try:
            self.srv.settimeout(20)
            cli, _ = self.srv.accept()
        except OSError:
            return
        up = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
        t1 = threading.Thread(target=self._pump, args=(cli, up, True), daemon=True)
        t2 = threading.Thread(target=self._pump, args=(up, cli, False), daemon=True)
        t1.start(); t2.start()
        t1.join(20); t2.join(20)
        for s in (cli, up):
            try:
                s.close()
            except OSError:
                pass


def capture(pcap_path: str, server_opts: list, client_opts: list,
            cert_file: str | None, key_file: str | None,
            servername: str = "demo.example.com",
            server_ip: str = "10.0.0.22") -> dict:
    sport, pport = _free_port(), _free_port()
    scmd = ["openssl", "s_server", "-accept", str(sport), "-naccept", "1", "-quiet"]
    if cert_file:
        scmd += ["-cert", cert_file, "-key", key_file]
    else:
        scmd += ["-nocert"]
    scmd += server_opts
    srv = subprocess.Popen(scmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
    time.sleep(0.45)
    proxy = RecordingProxy(pport, sport)
    proxy.start()
    ccmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{pport}",
            "-servername", servername, "-quiet", "-verify_return_error"]
    ccmd = [c for c in ccmd if c != "-verify_return_error"]  # 不做校验，只采字节
    ccmd += client_opts
    try:
        cli = subprocess.run(ccmd, input=b"Q\n", capture_output=True, timeout=25)
        cli_err = cli.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        cli_err = "TIMEOUT"
    time.sleep(0.4)
    try:
        srv.terminate()
        srv.wait(timeout=5)
    except Exception:
        srv.kill()
    proxy.join(3)

    with proxy.lock:
        log = list(proxy.log)
    if not log:
        raise RuntimeError(f"未采集到字节；s_client stderr:\n{cli_err}")

    w = PcapWriter(pcap_path, server_ip=server_ip)
    # 用真实采集时刻作为帧时间戳：证书有效期一类的判定必须以 **采集时刻**
    # 为基准（而不是"分析时刻"），否则同一份流量在不同日子分析会得出不同结论。
    w.ts = log[0][1] - 0.01
    w.handshake_open()
    for from_client, ts, data in log:
        w.data(from_client, data, ts)
    w.close()
    return {"bytes": sum(len(d) for _, _, d in log), "stderr_tail": cli_err[-400:]}


# ------------------------------------------------- 跨会话复用的字节级注入
def rebuild_with_random_reuse(src: str, dst: str,
                              client_random: bytes, server_random: bytes) -> None:
    """把 src 会话的 ClientHello/ServerHello.random 换成指定值，重建为 dst。

    为什么必须注入：随机数跨会话重复是 RNG 失效的后果，用正常的 OpenSSL
    **造不出来**——它每次都会给出新的随机值。这类样本只能人工构造，
    因此在 ground truth 里明确标注为「字节级注入」，不与真实握手样本混为一谈。

    做法是把原会话拆成 (方向, 时间戳, 字节) 序列，替换随机值后用 PcapWriter
    整体重建，而不是就地改字节——这样 IP/TCP 校验和全部重新计算，
    产出的 pcap 仍可直接用 Wireshark 打开复核。
    """
    import struct as _s
    from cryptoimpl import tlsparse as _T
    from cryptoimpl.pcapio import read_pcap

    with open(src, "rb") as f:
        blob = f.read()
    chunks, pos = [], 24                     # (from_client, ts, payload)
    while pos + 16 <= len(blob):
        sec, usec, caplen, _o = _s.unpack("<IIII", blob[pos:pos + 16])
        frame = blob[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        if len(frame) < 34:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = _s.unpack("!H", ip[2:4])[0]
        doff = (ip[ihl + 12] >> 4) * 4
        payload = ip[ihl + doff:total]
        if not payload:
            continue
        sport = _s.unpack("!H", ip[ihl:ihl + 2])[0]
        chunks.append([sport != 443, sec + usec / 1e6, bytearray(payload)])

    # 用解析器取到 random 在各方向流中的精确偏移
    cdir, sdir, _ = read_pcap(src)
    cside, sside = _T.parse_records(cdir.data), _T.parse_records(sdir.data)
    _T.reassemble_handshake(cside); _T.reassemble_handshake(sside)
    targets = []
    for m in cside.messages:
        if m.msg_type == _T.HS_CLIENT_HELLO:
            targets.append((True, _T.parse_client_hello(m, cside)["random_off"],
                            client_random))
            break
    for m in sside.messages:
        if m.msg_type == _T.HS_SERVER_HELLO:
            targets.append((False, _T.parse_server_hello(m, sside)["random_off"],
                            server_random))
            break

    for from_client, off, value in targets:
        cursor = 0
        for ch in chunks:
            if ch[0] != from_client:
                continue
            n = len(ch[2])
            if cursor <= off < cursor + n:
                rel = off - cursor
                if rel + len(value) <= n:
                    ch[2][rel:rel + len(value)] = value
                break
            cursor += n

    w = PcapWriter(dst, server_ip=_server_ip_of(src))
    w.ts = chunks[0][1] - 0.01
    w.handshake_open()
    for from_client, ts, payload in chunks:
        w.data(from_client, bytes(payload), ts)
    w.close()


def rebuild_with_patches(src: str, dst: str, patches: list) -> None:
    """按 [(from_client, stream_offset, new_bytes)] 打补丁并整体重建 pcap。

    与 `rebuild_with_random_reuse` 同一套做法，只是补丁位置由调用方给出：
    拆成 (方向, 时间戳, 字节) 序列 → 按方向流内偏移替换 → PcapWriter 重建。
    **不就地改字节**，这样 IP/TCP 校验和全部重算，产出的 pcap 仍能直接用
    Wireshark 打开复核——否则甲方一打开就是一片红色的 checksum error，
    再正确的结论也会先被质疑数据。

    用于构造剖面类样本：这类偏差（协商了别的剖面的套件、伪造版本字节
    冒充 TLCP）正常实现造不出来，只能人工注入，故在 ground truth 里
    统一标注 `injection`，不与真实握手样本混为一谈。
    """
    import struct as _s

    with open(src, "rb") as f:
        blob = f.read()
    chunks, pos = [], 24
    while pos + 16 <= len(blob):
        sec, usec, caplen, _o = _s.unpack("<IIII", blob[pos:pos + 16])
        frame = blob[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        if len(frame) < 34:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = _s.unpack("!H", ip[2:4])[0]
        doff = (ip[ihl + 12] >> 4) * 4
        payload = ip[ihl + doff:total]
        if not payload:
            continue
        sport = _s.unpack("!H", ip[ihl:ihl + 2])[0]
        chunks.append([sport != 443, sec + usec / 1e6, bytearray(payload)])

    for from_client, off, value in patches:
        cursor, done = 0, False
        for ch in chunks:
            if ch[0] != from_client:
                continue
            n = len(ch[2])
            if cursor <= off < cursor + n:
                rel = off - cursor
                if rel + len(value) > n:
                    raise ValueError(f"补丁跨越了分段边界：off={off} len={len(value)}")
                ch[2][rel:rel + len(value)] = value
                done = True
                break
            cursor += n
        if not done:
            raise ValueError(f"补丁偏移 {off} 未落在任何分段内（方向 from_client={from_client}）")

    w = PcapWriter(dst, server_ip=_server_ip_of(src))
    w.ts = chunks[0][1] - 0.01
    w.handshake_open()
    for from_client, ts, payload in chunks:
        w.data(from_client, bytes(payload), ts)
    w.close()


def _server_ip_of(path: str) -> str:
    import struct as _s
    with open(path, "rb") as f:
        blob = f.read()
    pos = 24
    while pos + 16 <= len(blob):
        sec, usec, caplen, _o = _s.unpack("<IIII", blob[pos:pos + 16])
        frame = blob[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        if len(frame) < 34:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        if _s.unpack("!H", ip[ihl:ihl + 2])[0] == 443:
            return ".".join(str(b) for b in ip[12:16])
    return "10.0.0.22"


def read_randoms(path: str) -> tuple:
    from cryptoimpl import tlsparse as _T
    from cryptoimpl.pcapio import read_pcap
    cdir, sdir, _ = read_pcap(path)
    cside, sside = _T.parse_records(cdir.data), _T.parse_records(sdir.data)
    _T.reassemble_handshake(cside); _T.reassemble_handshake(sside)
    cr = sr = b""
    for m in cside.messages:
        if m.msg_type == _T.HS_CLIENT_HELLO:
            cr = _T.parse_client_hello(m, cside)["random"]; break
    for m in sside.messages:
        if m.msg_type == _T.HS_SERVER_HELLO:
            sr = _T.parse_server_hello(m, sside)["random"]; break
    return cr, sr


# ---------------------------------------------------------------- 样本定义
def build():
    os.makedirs(PKI, exist_ok=True)
    os.makedirs(SAMPLES, exist_ok=True)

    ca_key, ca_cert = make_ca("CryptoImpl-Bench Demo Root CA")
    ca_pem = os.path.join(PKI, "ca.pem")
    write_pem(os.path.join(PKI, "ca.key"), ca_pem, ca_key, [ca_cert])

    SAN = ["demo.example.com", "www.demo.example.com"]

    def leaf(tag, **kw):
        k, c = make_leaf(ca_key, ca_cert, kw.pop("cn", "demo.example.com"), **kw)
        chain = [c] if kw.get("self_signed") else [c, ca_cert]
        kf, cf = os.path.join(PKI, f"{tag}.key"), os.path.join(PKI, f"{tag}.pem")
        write_pem(kf, cf, k, chain)
        return cf, kf

    # 每个"正常"样本各自签发独立证书。若所有样本共用一张证书，
    # X01（同一证书部署在多个端点）就会被基准自身的构造方式触发，
    # 掩盖真正想演示的那一例 —— 基准的构造不该制造出自己的检出项。
    good = {t: leaf(f"good_{t}", sans=SAN) for t in
            ["b01", "b02", "b03", "b04", "b05", "b06", "b07", "b08",
             "b09", "b16", "b17"]}

    c_sha1 = os.path.join(PKI, "sha1.pem"); k_sha1 = os.path.join(PKI, "sha1.key")
    make_leaf_sha1_via_openssl(ca_pem, os.path.join(PKI, "ca.key"),
                               k_sha1, c_sha1, sans=SAN)
    c_1024, k_1024 = leaf("rsa1024", sans=SAN, key_bits=1024)
    c_exp, k_exp = leaf("expired", sans=SAN, days_valid=90, not_before_offset=-400)
    c_nosan, k_nosan = leaf("nosan", sans=None, self_signed=True)
    c_long, k_long = leaf("longlife", sans=SAN, days_valid=3650)
    c_wild, k_wild = leaf("wildcard", cn="*.com", sans=["*.com"])
    # 跨会话用：同一张证书部署到两个端点
    c_fleet, k_fleet = leaf("fleet", cn="*.example.com", sans=["*.example.com"])
    # 跨会话用：同一身份（端点 + 主机名）由两张不同证书承载
    c_alt1, k_alt1 = leaf("alt1", cn="alt.example.com", sans=["alt.example.com"])
    c_alt2, k_alt2 = leaf("alt2", cn="alt.example.com", sans=["alt.example.com"])
    # 跨会话用：随机值复用的两个会话，各自用独立证书以免干扰 X01
    c_rnd1, k_rnd1 = leaf("rnd1", sans=SAN)
    c_rnd2, k_rnd2 = leaf("rnd2", sans=SAN)

    AEAD = "ECDHE-RSA-AES256-GCM-SHA384"
    AEAD0 = AEAD + ":@SECLEVEL=0"

    def C(cid, desc, sopts, copts, cert, expect, ip, sni="demo.example.com"):
        cf, kf = cert if cert else (None, None)
        return {"id": cid, "desc": desc, "sopts": sopts, "copts": copts,
                "cert": cf, "key": kf, "expect": expect, "ip": ip, "sni": sni}

    cases = [
        C("b01_baseline_tls13", "TLS 1.3 + ECDHE + 合规证书（阴性样本）",
          ["-tls1_3"], ["-tls1_3"], good["b01"], [], "10.0.0.21"),
        C("b02_baseline_tls12", "TLS 1.2 + ECDHE + AES-GCM + 合规证书（阴性样本）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          good["b02"], [], "10.0.0.22"),
        C("b03_tls10_legacy", "服务端仍开放 TLS 1.0（RFC 8996 已废止）",
          ["-tls1", "-cipher", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"],
          ["-tls1", "-cipher", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"],
          good["b03"], ["D01", "D04"], "10.0.0.23"),
        C("b04_tls11_legacy", "服务端仍开放 TLS 1.1（RFC 8996 已废止）",
          ["-tls1_1", "-cipher", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"],
          ["-tls1_1", "-cipher", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"],
          good["b04"], ["D01", "D04"], "10.0.0.24"),
        C("b05_null_cipher", "协商出 NULL 加密套件——应用数据明文传输",
          ["-tls1_2", "-cipher", "NULL-SHA256:@SECLEVEL=0"],
          ["-tls1_2", "-cipher", "NULL-SHA256:@SECLEVEL=0"],
          good["b05"], ["D02", "D04", "D06", "D12"], "10.0.0.25"),
        C("b06_anon_dh", "协商出匿名 DH（无服务端身份认证，可中间人）",
          ["-tls1_2", "-cipher", "ADH-AES128-SHA:@SECLEVEL=0"],
          ["-tls1_2", "-cipher", "ADH-AES128-SHA:@SECLEVEL=0"],
          None, ["D03", "D04", "D08", "D12"], "10.0.0.26"),
        C("b07_cbc_sha1", "TLS 1.2 用 CBC+SHA-1 非 AEAD 套件",
          ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"],
          ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"],
          good["b07"], ["D04"], "10.0.0.27"),
        C("b08_static_rsa_kx", "静态 RSA 密钥交换，无前向保密",
          ["-tls1_2", "-cipher", "AES128-SHA256:@SECLEVEL=0"],
          ["-tls1_2", "-cipher", "AES128-SHA256:@SECLEVEL=0"],
          good["b08"], ["D04", "D06"], "10.0.0.28"),
        C("b09_downgrade_sentinel", "服务端支持 TLS 1.3 却协商到 1.2，写入降级哨兵",
          ["-cipher", AEAD], ["-tls1_2"], good["b09"], ["D05"], "10.0.0.29"),
        C("b10_cert_sha1", "服务端证书使用 SHA-1 签名（CA/B BR 已禁止）",
          ["-tls1_2", "-cipher", AEAD0], ["-tls1_2", "-cipher", AEAD0],
          (c_sha1, k_sha1), ["C01"], "10.0.0.30"),
        C("b11_cert_rsa1024", "服务端证书 RSA 模长 1024 位，低于 2048 位下限",
          ["-tls1_2", "-cipher", AEAD0], ["-tls1_2", "-cipher", AEAD0],
          (c_1024, k_1024), ["C02"], "10.0.0.31"),
        C("b12_cert_expired", "服务端证书已过期",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD0],
          (c_exp, k_exp), ["C03", "C14"], "10.0.0.32"),
        C("b13_cert_selfsigned_nosan", "自签发证书且无 SAN 扩展（仅 CN）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD0],
          (c_nosan, k_nosan), ["C04", "C05", "C09", "C15"], "10.0.0.33"),
        C("b14_cert_longlife", "证书有效期 10 年，远超当期签发上限",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD0],
          (c_long, k_long), ["C06"], "10.0.0.34"),
        C("b15_cert_overbroad_wildcard", "过宽通配符证书 *.com",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD0],
          (c_wild, k_wild), ["C07", "C08"], "10.0.0.35"),
        C("b16_version_rollback", "客户端提供 TLS 1.3，服务端无 1.3 能力导致版本回落",
          ["-no_tls1_3", "-cipher", AEAD], [], good["b16"], ["D07"], "10.0.0.36"),
        C("b17_client_offers_null", "客户端套件列表过宽：同时提供 NULL 与匿名套件",
          ["-tls1_2", "-cipher", AEAD],
          ["-tls1_2", "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"],
          good["b17"], ["D12"], "10.0.0.37"),

        # ---- 跨会话样本：单会话规则在原理上看不到这些问题 ----
        C("b18_rng_reuse_a", "随机源失效场景 A（与 B 构成一对，见 X03/X05）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_rnd1, k_rnd1), [], "10.0.0.41"),
        C("b19_rng_reuse_b", "随机源失效场景 B：random 与 A 逐字节相同（字节级注入）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_rnd2, k_rnd2), [], "10.0.0.42"),
        C("b20_shared_cert_host1", "同一证书部署在主机 1（与 b21 构成一对，见 X01）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_fleet, k_fleet), [], "10.0.0.51", sni="a.example.com"),
        C("b21_shared_cert_host2", "同一证书部署在主机 2",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_fleet, k_fleet), [], "10.0.0.52", sni="b.example.com"),
        C("b22_identity_cert_a", "同一身份的证书 A（与 b23 同端点同主机名，见 X04）",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_alt1, k_alt1), [], "10.0.0.61", sni="alt.example.com"),
        C("b23_identity_cert_b", "同一身份却换了另一张证书 B",
          ["-tls1_2", "-cipher", AEAD], ["-tls1_2", "-cipher", AEAD],
          (c_alt2, k_alt2), [], "10.0.0.61", sni="alt.example.com"),
    ]

    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    if only:
        cases = [c for c in cases if any(o in c["id"] for o in only)]

    truth, ok, fail = {}, 0, 0

    def one(c):
        path = os.path.join(SAMPLES, c["id"] + ".pcap")
        try:
            info = capture(path, c["sopts"], c["copts"], c["cert"], c["key"],
                           servername=c["sni"], server_ip=c["ip"])
            return c["id"], {"description": c["desc"], "expected_rules": c["expect"],
                             "server_ip": c["ip"], "sni": c["sni"],
                             "capture_bytes": info["bytes"], "status": "ok"}
        except Exception as e:
            return c["id"], {"description": c["desc"], "expected_rules": c["expect"],
                             "status": f"failed: {e}"}

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=6) as pool:
        for cid, rec in pool.map(one, cases):
            truth[cid] = rec
            if rec["status"] == "ok":
                ok += 1
                print(f"  [OK] {cid:30s} {rec['capture_bytes']:6d}B  {rec['description']}")
            else:
                fail += 1
                print(f"  [!!] {cid:30s} {rec['status']}")

    # 注入：把 b19 的两个 random 换成 b18 的，制造随机源失效
    a = os.path.join(SAMPLES, "b18_rng_reuse_a.pcap")
    bpath = os.path.join(SAMPLES, "b19_rng_reuse_b.pcap")
    if os.path.exists(a) and os.path.exists(bpath):
        cr, sr = read_randoms(a)
        if cr and sr:
            rebuild_with_random_reuse(bpath, bpath, cr, sr)
            truth["b19_rng_reuse_b"]["injection"] = (
                "字节级注入：ClientHello.random 与 ServerHello.random 被替换为 "
                "b18_rng_reuse_a 的同名字段。正常 OpenSSL 造不出重复随机值，"
                "此类样本只能人工构造，故单独标注。")
            print("  [注入] b19 的 ClientHello/ServerHello.random 已替换为 b18 的同名字段")

    # 把生成环境记进标注文件。"样本源自哪里"必须是可机器核验的记录，
    # 而不是报告渲染时现查 —— 渲染可能发生在另一台机器、另一个时间，
    # 那时查到的 openssl 版本与真正采集样本的那一个毫无关系。
    import platform
    ossl = subprocess.run(["openssl", "version"], capture_output=True,
                          text=True).stdout.strip()
    try:
        import cryptography as _c
        cver = _c.__version__
    except Exception:
        cver = "?"
    truth["_provenance"] = {
        "method": "openssl s_server / s_client 真实握手，经本地记录代理落盘为 pcap；"
                  "证书由本脚本按需真实签发",
        "openssl": ossl,
        "python": platform.python_version(),
        "cryptography": cver,
        "platform": platform.platform(),
        "generated_at": dt.datetime.now(dt.timezone.utc)
                          .astimezone().isoformat(timespec="seconds"),
        "note": "非公开语料，非现网抓包。样本与被测代码同源，"
                "因此检出率只说明规则按设计意图工作，不能当作泛化性能指标。",
    }

    truth["_global"] = {
        "description": "跨会话（全局知识图谱）预期命中",
        "expected_rules": ["X01", "X02", "X03", "X04", "X05"],
    }

    gt_path = os.path.join(SAMPLES, "ground_truth.json")
    if only and os.path.exists(gt_path):          # 增量重跑：合并而非覆盖
        with open(gt_path, encoding="utf-8") as f:
            merged = json.load(f)
        merged.update(truth)
        truth = merged
    with open(gt_path, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(truth.items())), f, ensure_ascii=False, indent=2)
    print(f"\n完成：成功 {ok} / 失败 {fail}，标注写入 samples/ground_truth.json")


if __name__ == "__main__":
    build()
