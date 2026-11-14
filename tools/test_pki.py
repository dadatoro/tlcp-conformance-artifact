#!/usr/bin/env python3
"""test_pki.py —— 证书路径验证 / 签名验签 / 吊销查询的门禁（verify.py T27 调用）。

  [SIG]  纯 SM2 与 Tongsuo 真实证书、gmssl-python 签名互通；stock OpenSSL 证书按空 ID 验过并标记；篡改被拒；
         RSA 两后端一致；_sm3 副本与 msverify/sm3pure 输出一致
  [NET]  本机起 HTTP 服务端，真正走网络：CRL 与 OCSP 的 good / revoked / 采集后吊销 / 源不可达 / 伪造 CRL
  [MUT]  把关键判据改坏，对应基准样本必须变红（pathLen 计数、CRL 验签、吊销时刻比较、信任锚要求、OCSP 序列号比对）
  [BND]  U25（撤掉信任锚）、U29（注入一个故障后端）在运行时构造，确实开火
"""
from __future__ import annotations

import datetime as dt
import http.server
import os
import socketserver
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools", "msverify"))

from cryptoimpl.pki import sigverify as SV, pathval as PV, revocation as RV, trust as TR, _sm3  # noqa: E402

FAILS: list = []
SAMPLES = os.path.join(ROOT, "samples")


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def pem2der(p):
    return subprocess.run(["openssl", "x509", "-in", p, "-outform", "DER"], capture_output=True).stdout


def test_sig():
    print("[SIG]")
    P = os.path.join(SAMPLES, "_raw_msverify", "go_cli_ts_srv_ECC_CBC", "pki")
    v = SV.verify_cert(pem2der(f"{P}/ssign.crt"), pem2der(f"{P}/sca.crt"))
    check(v["verdict"] == "valid" and v["sm2_signer_id"] == "gmt0009_default",
          f"Tongsuo 签发的 SM2 证书：推荐 ID 验过（{v['by_backend']}）")
    G = os.path.join(SAMPLES, "pki_gm")
    v = SV.verify_cert(pem2der(f"{G}/gs01_sign.crt"), pem2der(f"{G}/gs01_ca.crt"))
    check(v["verdict"] == "valid" and v["nonstandard_signer_id"],
          "stock OpenSSL 3.0.2 签发的 SM2 证书：空 ID 验过，并标 nonstandard_signer_id")
    t = bytearray(pem2der(f"{G}/gs01_sign.crt")); t[-3] ^= 1
    check(SV.verify_cert(bytes(t), pem2der(f"{G}/gs01_ca.crt"))["verdict"] == "invalid", "SM2 签名翻 1 比特被拒")
    import secrets
    import sm2pure as S
    from gmssl import sm2 as g, func
    d = secrets.randbelow(S.N - 2) + 1; q = S.pubkey_of(d)
    c = g.CryptSM2(private_key=f"{d:064x}", public_key=f"{q[0]:064x}{q[1]:064x}", mode=1)
    sig = c.sign_with_sm3(b"t27", func.random_hex(64))
    r, s = int(sig[:64], 16), int(sig[64:], 16)
    check(SV.sm2_verify(q, b"t27", r, s) and not SV.sm2_verify(q, b"t28", r, s),
          "与独立实现 gmssl-python 签名互通，改消息即拒")
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    cs = [c.public_bytes(Encoding.DER) for c in
          x509.load_pem_x509_certificates(open(os.path.join(SAMPLES, "pki", "good_b02.pem"), "rb").read())]
    v = SV.verify_cert(cs[0], cs[1])
    check(v["by_backend"].get("pure") == "valid" and v["by_backend"].get("cryptography") == "valid",
          f"RSA：pure 与 cryptography 两后端一致 valid（{v['by_backend']}）")
    import sm3pure
    check(all(_sm3.sm3(m) == sm3pure.sm3(m) for m in (b"", b"abc", b"x" * 1000)),
          "cryptoimpl/pki/_sm3 与 msverify/sm3pure 输出一致（副本未漂移）")
def test_net():
    """真的走 HTTP：CRL（GET）与 OCSP（POST），不经 url_map。"""
    print("[NET] 本机 HTTP 服务端，真实联网路径")
    from cryptography import x509
    from cryptography.x509 import ocsp
    from cryptography.x509.oid import NameOID, AuthorityInformationAccessOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    E = serialization.Encoding.DER
    now = dt.datetime.now(dt.timezone.utc)
    key = lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nm = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cak = key()
    ca = (x509.CertificateBuilder().subject_name(nm("t27-ca")).issuer_name(nm("t27-ca"))
          .public_key(cak.public_key()).serial_number(1).not_valid_before(now - dt.timedelta(days=9))
          .not_valid_after(now + dt.timedelta(days=99))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(cak, hashes.SHA256()))
    srv = socketserver.TCPServer(("127.0.0.1", 0), None)
    port = srv.server_address[1]
    srv.server_close()

    def leaf(serial, crl_path="ca.crl"):
        k = key()
        return (x509.CertificateBuilder().subject_name(nm(f"l{serial}")).issuer_name(ca.subject)
                .public_key(k.public_key()).serial_number(serial)
                .not_valid_before(now - dt.timedelta(days=3)).not_valid_after(now + dt.timedelta(days=30))
                .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                    [x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/{crl_path}")], None, None, None)]), False)
                .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                    AuthorityInformationAccessOID.OCSP,
                    x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/ocsp"))]), False)
                .sign(cak, hashes.SHA256()))
    good, bad, late, forged_c = leaf(100), leaf(200), leaf(300), leaf(400, "forged.crl")
    rb = lambda s, t: x509.RevokedCertificateBuilder().serial_number(s).revocation_date(t).build()
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - dt.timedelta(days=1))
           .next_update(now + dt.timedelta(days=7)).add_revoked_certificate(rb(200, now - dt.timedelta(days=2)))
           .add_revoked_certificate(rb(300, now + dt.timedelta(days=2))).sign(cak, hashes.SHA256()))
    forged = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - dt.timedelta(days=1))
              .next_update(now + dt.timedelta(days=7)).add_revoked_certificate(rb(400, now - dt.timedelta(days=2)))
              .sign(key(), hashes.SHA256()))
    certs = {100: good, 200: bad, 300: late, 400: forged_c}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            b = (forged if "forged" in self.path else crl).public_bytes(E)
            self.send_response(200); self.end_headers(); self.wfile.write(b)

        def do_POST(self):
            req = ocsp.load_der_ocsp_request(self.rfile.read(int(self.headers["Content-Length"])))
            s = req.serial_number
            st = ocsp.OCSPCertStatus.REVOKED if s in (200, 300) else ocsp.OCSPCertStatus.GOOD
            rt = {200: now - dt.timedelta(days=2), 300: now + dt.timedelta(days=2)}.get(s)
            b = (ocsp.OCSPResponseBuilder().add_response(cert=certs[s], issuer=ca, algorithm=hashes.SHA1(),
                 cert_status=st, this_update=now, next_update=now + dt.timedelta(days=1), revocation_time=rt,
                 revocation_reason=None).responder_id(ocsp.OCSPResponderEncoding.HASH, ca).sign(cak, hashes.SHA256()))
            self.send_response(200); self.end_headers(); self.wfile.write(b.public_bytes(E))
    srv = socketserver.TCPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    saved = dict(RV.CONFIG)
    RV.CONFIG.update(network=True, url_map={}, crl_dir=None, timeout_s=3.0)
    try:
        cad = ca.public_bytes(E)
        r = RV.check(good.public_bytes(E), cad, now)
        check(r["status"] == "good" and {a["via"] for a in r["access_log"]} == {"network"}
              and all(a["ok"] for a in r["access_log"]), f"未吊销：CRL 与 OCSP 都经网络取得、验签通过 → good")
        r = RV.check(bad.public_bytes(E), cad, now)
        check(r["status"] == "revoked_at_capture" and len([e for e in r["evidence"] if e["result"] == "revoked"]) == 2,
              "采集前已吊销：CRL 与 OCSP 两个来源一致 → revoked_at_capture")
        r = RV.check(late.public_bytes(E), cad, now)
        check(r["status"] == "revoked_after_capture", "吊销时间晚于采集时刻 → revoked_after_capture")
        r = RV.check(forged_c.public_bytes(E), cad, now)
        crl_ev = [e for e in r["evidence"] if e["source"].startswith("crl:")]
        check(crl_ev and crl_ev[0]["result"] == "source_invalid" and r["status"] == "good",
              "伪造 CRL（签发者名对、密钥不对）不采信；OCSP 独立说 good → good，伪造的吊销没有生效")
        srv.shutdown(); srv.server_close()
        r = RV.check(good.public_bytes(E), cad, now)
        check(r["status"] == "undetermined" and r["access_log"] and not any(a["ok"] for a in r["access_log"]),
              "吊销源不可达 → undetermined，访问失败留痕")
    finally:
        RV.CONFIG.clear(); RV.CONFIG.update(saved)


def _mutate(mod, old, new):
    import inspect
    src = inspect.getsource(mod)
    if src.count(old) != 1:
        return False
    exec(compile(src.replace(old, new), mod.__file__, "exec"), mod.__dict__)
    SV._CACHE.clear()
    return True


def _rules_on(sid):
    from cryptoimpl.analyze import analyze_pcap, load_rules
    from cryptoimpl.facts import load_params
    r = analyze_pcap(os.path.join(SAMPLES, f"{sid}.pcap"), load_params(), load_rules())
    return ({f["rule"] for f in r["findings"]}, {c["rule"] for c in r.get("confirmed", [])},
            {u["reason"][:4] for u in r["undetermined"]}, r)


def test_mut():
    print("[MUT] 把判据改坏一处，对应样本必须变红")
    import importlib
    cases = [
        (PV, "            if i > 0 and not c.self_issued:\n                non_self_intermediates += 1",
         "            pass", "p05_pki_pathlen_exceeded", lambda f, c: "C14" not in f, "pathLen 计数被删"),
        (RV, 'v["verdict"] != "valid":\n        return {"result": "source_invalid", "why": f"CRL 签名',
         'False:\n        return {"result": "source_invalid", "why": f"CRL 签名',
         "p11_pki_crl_forged", lambda f, c: "C16" in f, "CRL 验签被跳过（伪造 CRL 被采信）"),
        (RV, 'status = "revoked_at_capture" if rt <= capture_time else "revoked_after_capture"',
         'status = "revoked_at_capture"', "p03_pki_revoked_after_capture", lambda f, c: "C16" in f,
         "吊销时刻不与采集时刻比较"),
        (PV, '        status = "undetermined" if found_undetermined and not sig_bad else "no_path"',
         '        status = "valid"', "p08_pki_untrusted_root", lambda f, c: "C15" not in f,
         "到不了信任锚也判 valid"),
        (PV, "    if t < c.c.not_valid_before_utc:", "    if False:", "b30_cert_not_yet_valid",
         lambda f, c: "C14" not in f, "路径校验不查 notBefore"),
    ]
    for mod, old, new, sid, red, desc in cases:
        base_f, base_c, _, _ = _rules_on(sid)
        if red(base_f, base_c):
            check(False, f"{desc}：基线本身已满足变红条件，用例无效")
            continue
        applied = _mutate(mod, old, new)
        # exec 重跑模块源码会把模块级 CONFIG（信任锚、url_map）重置为默认值——
        # 不重新配置的话，吊销源取不到，样本根本得不出吊销结论，变异"没变红"只是量具失灵
        TR.CONFIG["configured"] = False
        TR.configure_for_samples(SAMPLES)
        try:
            f, c, _, _ = _rules_on(sid) if applied else (set(), set(), set(), None)
        finally:
            importlib.reload(mod)
            SV._CACHE.clear()
            TR.CONFIG["configured"] = False
            TR.configure_for_samples(SAMPLES)
        check(applied and red(f, c), f"{desc}：{sid} 变红" + ("" if applied else "（锚点不存在，变异未生效）"))


def test_bnd():
    print("[BND] 边界声明在运行时构造")
    saved = TR.CONFIG["anchors"]
    TR.CONFIG["anchors"] = []
    try:
        f, c, u, r = _rules_on("p01_pki_chain_ok")
        check(any("未配置信任锚" in x["reason"] for x in r["undetermined"]) and "C15" not in f,
              "撤掉信任锚：U25 开火，且不误报 C15（没给锚不是被测系统的问题）")
    finally:
        TR.CONFIG["anchors"] = saved
    SV.BACKENDS["faulty"] = lambda *a: SV.INVALID
    SV._CACHE.clear()
    try:
        f, c, u, r = _rules_on("p01_pki_chain_ok")
        check(any("相反结论" in x["reason"] for x in r["undetermined"]) and "C15" not in f and "C14" in c,
              "注入一个恒判 invalid 的故障后端：U29 开火，路径仍以 valid 采信")
    finally:
        SV.BACKENDS.pop("faulty")
        SV._CACHE.clear()


if __name__ == "__main__":
    TR.CONFIG["configured"] = False
    TR.configure_for_samples(SAMPLES)
    test_sig()
    test_net()
    test_mut()
    test_bnd()
    print(f"\n{'全部通过' if not FAILS else f'{len(FAILS)} 项失败'}")
    sys.exit(1 if FAILS else 0)
