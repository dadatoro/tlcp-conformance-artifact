#!/usr/bin/env python3
"""gen_pki_samples.py —— 证书路径验证与吊销查询的基准样本（PKI 组 C14–C17 / U25–U29）。

    python3 tools/gen_pki_samples.py [--dry-run] [--only=p01,p02]

一套自建三级 PKI（根 → 中间 → 叶，RSA，均标 TEST ONLY），根放进 samples/pki_trust/anchors/。
叶证书的 CRL 分发点写一个**虚构的** CA 地址（http://crl.cib-test.invalid/…），
url_map.json 把它映射到本地 CRL 文件——基准离线可复现；联网抓取路径另由
tools/pki/test_pki_network.py 用本机 HTTP 服务端单独测。

每个样本都是**真实 OpenSSL 握手**（s_server 送出 [叶, 中间]），只在证书与吊销源上造缺陷：

  p01 合规三级链 + CRL 未列入               → confirmed C14、C16（阴性基线）
  p02 叶证书在采集前已被 CRL 吊销           → C16
  p03 叶证书的吊销时间晚于采集时刻          → C17
  p04 中间证书 basicConstraints cA=FALSE    → C14 issuer_not_ca
  p05 中间证书 pathLen=0，其下又挂一级中间   → C14 pathlen_exceeded
  p06 叶证书带一个未识别的关键扩展          → C14 unknown_critical_extension
  p07 中间证书 nameConstraints 只许 *.allowed.test，叶 SAN 在其外 → C14
  p08 整条链的根不在信任锚里                → C15
  p09 OCSP stapling 响应宣告叶证书已吊销    → C16（来源为 stapling，CRL 无此证书）
  p10 CRL 已过 nextUpdate、未列入           → confirmed C16 + U28（结论可能过时）
  p11 CRL 由错误的密钥签名（伪造 CRL 列入叶证书）→ 不采信：U27，不得出 C16
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa            # noqa: E402
from cryptography.x509 import ocsp                                   # noqa: E402
from cryptography.x509.oid import NameOID, ObjectIdentifier          # noqa: E402

from gen_samples import capture                                      # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(SAMPLES, "pki_path")
TRUST = os.path.join(SAMPLES, "pki_trust")
NOW = dt.datetime.now(dt.timezone.utc)
DER = serialization.Encoding.DER
CRL_HOST = "http://crl.cib-test.invalid"
AEAD = "ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0"


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoImpl-Bench TEST ONLY"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def ca_cert(cn, k, issuer=None, ik=None, *, ca=True, pathlen=None, nc=None, days=(-30, 3650)):
    b = (x509.CertificateBuilder().subject_name(name(cn))
         .issuer_name(issuer.subject if issuer else name(cn)).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW + dt.timedelta(days=days[0])).not_valid_after(NOW + dt.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
         .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False))
    if issuer:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), critical=False)
    if nc:
        b = b.add_extension(x509.NameConstraints([x509.DNSName(nc)], None), critical=True)
    return b.sign(ik or k, hashes.SHA256())


def leaf_cert(tag, issuer, ik, *, san="demo.example.com", crit_unknown=False):
    k = key()
    b = (x509.CertificateBuilder().subject_name(name(san)).issuer_name(issuer.subject)
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=179))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), critical=False)
         .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
             [x509.UniformResourceIdentifier(f"{CRL_HOST}/{tag}.crl")], None, None, None)]), critical=False))
    if crit_unknown:
        b = b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.55555.1.1"), b"\x05\x00"),
                            critical=True)
    return k, b.sign(ik, hashes.SHA256())


# nextUpdate 默认拉到十年后：基准要长期可复现。首版写 7 天，于是 7 天后 p01 等样本会凭空多出 U28
#（CRL 已过期）——吊销源的新鲜度是相对**分析时刻**判的，这是它的语义，不能改；只有 p10 刻意过期。
def crl(issuer, ik, revoked=(), *, last=-1, nxt=3650, sign_key=None):
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
         .last_update(NOW + dt.timedelta(days=last)).next_update(NOW + dt.timedelta(days=nxt)))
    for serial, when in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial)
                                      .revocation_date(when).build())
    return b.sign(sign_key or ik, hashes.SHA256())


def write(tag, lk, chain, crl_obj=None, staple=None):
    os.makedirs(PKI, exist_ok=True)
    kf, cf = os.path.join(PKI, f"{tag}.key"), os.path.join(PKI, f"{tag}.pem")
    open(kf, "wb").write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    open(cf, "wb").write(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain))
    extra = {}
    if crl_obj is not None:
        os.makedirs(os.path.join(TRUST, "crl_by_url"), exist_ok=True)
        rel = f"crl_by_url/{tag}.crl"
        open(os.path.join(TRUST, rel), "wb").write(crl_obj.public_bytes(DER))
        extra["url_map"] = {f"{CRL_HOST}/{tag}.crl": rel}
    if staple is not None:
        sf = os.path.join(PKI, f"{tag}.ocsp.der")
        open(sf, "wb").write(staple.public_bytes(DER))
        extra["status_file"] = sf
    return cf, kf, extra
def cases():
    rk = key(); R = ca_cert("CIB PKI Root", rk)
    ik = key(); I = ca_cert("CIB PKI Intermediate", ik, R, rk)
    # 各缺陷用的专用中间证书
    k4 = key(); I4 = ca_cert("CIB PKI Intermediate (cA=FALSE)", k4, R, rk, ca=False)
    k50 = key(); I50 = ca_cert("CIB PKI Intermediate pathLen0", k50, R, rk, pathlen=0)
    k51 = key(); I51 = ca_cert("CIB PKI Sub-Intermediate", k51, I50, k50)
    k7 = key(); I7 = ca_cert("CIB PKI Intermediate (NC allowed.test)", k7, R, rk, nc="allowed.test")
    r2k = key(); R2 = ca_cert("CIB PKI Untrusted Root", r2k)
    i2k = key(); I2 = ca_cert("CIB PKI Untrusted Intermediate", i2k, R2, r2k)
    out = []

    def add(tag, desc, lk_leaf, chain, *, ip, crl_obj=None, staple=None, sni="demo.example.com",
            expect=(), confirmed=(), confirmed_absent=(), absent=(), note=""):
        lk, leaf = lk_leaf
        out.append(dict(tag=tag, desc=desc, lk=lk, chain=[leaf] + chain, crl=crl_obj, staple=staple,
                        ip=ip, sni=sni, expect=list(expect), confirmed=list(confirmed),
                        confirmed_absent=list(confirmed_absent), absent=list(absent), note=note))
        return leaf

    L = leaf_cert("p01_pki_chain_ok", I, ik)
    add("p01_pki_chain_ok", "合规三级链（根→中间→叶），CRL 已取得、未列入该证书", L, [I],
        ip="10.0.3.1", crl_obj=crl(I, ik), confirmed=["C14", "C16"], absent=["C14", "C15", "C16", "C17"])
    L = leaf_cert("p02_pki_revoked_crl", I, ik)
    add("p02_pki_revoked_crl", "叶证书在采集前 2 天被中间 CA 的 CRL 吊销", L, [I], ip="10.0.3.2",
        crl_obj=crl(I, ik, [(L[1].serial_number, NOW - dt.timedelta(days=2))]),
        expect=["C16"], confirmed=["C14"], confirmed_absent=["C16"], absent=["C17"])
    L = leaf_cert("p03_pki_revoked_after_capture", I, ik)
    add("p03_pki_revoked_after_capture", "叶证书被 CRL 吊销，但吊销时间在采集时刻之后（1 天后）",
        L, [I], ip="10.0.3.3", crl_obj=crl(I, ik, [(L[1].serial_number, NOW + dt.timedelta(days=1))]),
        expect=["C17"], confirmed=["C14"], confirmed_absent=["C16"], absent=["C16"])
    add("p04_pki_issuer_not_ca", "中间证书 basicConstraints cA=FALSE，却签发了服务端证书",
        leaf_cert("p04_pki_issuer_not_ca", I4, k4), [I4], ip="10.0.3.4", expect=["C14"], confirmed_absent=["C14"])
    add("p05_pki_pathlen_exceeded", "中间 CA pathLenConstraint=0，其下又挂了一级中间 CA 再签叶证书",
        leaf_cert("p05_pki_pathlen_exceeded", I51, k51), [I51, I50], ip="10.0.3.5", expect=["C14"], confirmed_absent=["C14"])
    add("p06_pki_unknown_critical", "叶证书带一个未识别的关键扩展（OID 1.3.6.1.4.1.55555.1.1，critical）",
        leaf_cert("p06_pki_unknown_critical", I, ik, crit_unknown=True), [I], ip="10.0.3.6", crl_obj=crl(I, ik),
        expect=["C14"], confirmed=["C16"], confirmed_absent=["C14"])
    add("p07_pki_name_constraints", "中间 CA nameConstraints 只许 allowed.test，叶证书 SAN 为 outside.test",
        leaf_cert("p07_pki_name_constraints", I7, k7, san="www.outside.test"), [I7], ip="10.0.3.7", sni="www.outside.test",
        expect=["C14"], confirmed_absent=["C14"])
    add("p08_pki_untrusted_root", "整条链由一个不在信任锚里的根签发（链内给了中间证书，不给根）",
        leaf_cert("p08_pki_untrusted_root", I2, i2k), [I2], ip="10.0.3.8", expect=["C15"], confirmed_absent=["C14"])
    L = leaf_cert("p09_pki_ocsp_staple_revoked", I, ik)
    st = (ocsp.OCSPResponseBuilder()
          .add_response(cert=L[1], issuer=I, algorithm=hashes.SHA1(), cert_status=ocsp.OCSPCertStatus.REVOKED,
                        this_update=NOW, next_update=NOW + dt.timedelta(days=3650),
                        revocation_time=NOW - dt.timedelta(days=3), revocation_reason=None)
          .responder_id(ocsp.OCSPResponderEncoding.HASH, I).sign(ik, hashes.SHA256()))
    add("p09_pki_ocsp_staple_revoked", "服务端在握手中附上的 OCSP 响应（stapling）宣告证书已吊销；CRL 未列入",
        L, [I], ip="10.0.3.9", crl_obj=crl(I, ik), staple=st,
        expect=["C16"], confirmed=["C14"], confirmed_absent=["C16"])
    add("p10_pki_crl_stale", "CRL 已过 nextUpdate（3 天前到期），未列入该证书——结论照给但标可能过时",
        leaf_cert("p10_pki_crl_stale", I, ik), [I], ip="10.0.3.10", crl_obj=crl(I, ik, last=-10, nxt=-3),
        confirmed=["C14", "C16"], absent=["C16", "C17"])
    L = leaf_cert("p11_pki_crl_forged", I, ik)
    add("p11_pki_crl_forged", "一份伪造的 CRL：签发者名称写的是中间 CA，却由另一把密钥签名，并列入了该证书",
        L, [I], ip="10.0.3.11", crl_obj=crl(I, ik, [(L[1].serial_number, NOW - dt.timedelta(days=2))], sign_key=key()),
        confirmed=["C14"], confirmed_absent=["C16"], absent=["C16", "C17"],
        note="验签不通过的 CRL 一律不采信：不得据此判吊销，也不得判未吊销——只能说吊销状态不可判定（U27）。")
    return R, out


def main() -> int:
    dry = "--dry-run" in sys.argv
    only = next((a.split("=", 1)[1].split(",") for a in sys.argv if a.startswith("--only=")), None)
    R, cs = cases()
    os.makedirs(os.path.join(TRUST, "anchors"), exist_ok=True)
    open(os.path.join(TRUST, "anchors", "cib_pki_root.pem"), "wb").write(R.public_bytes(serialization.Encoding.PEM))
    um_path = os.path.join(TRUST, "url_map.json")
    um = json.load(open(um_path, encoding="utf-8")) if os.path.exists(um_path) else {}
    um = {k: v for k, v in um.items() if not k.startswith(CRL_HOST)}
    gtp = os.path.join(SAMPLES, "ground_truth.json")
    gt = json.load(open(gtp, encoding="utf-8"))
    from cryptoimpl.pki import trust as TR
    from cryptoimpl.analyze import analyze_pcap, load_rules
    from cryptoimpl.facts import load_params
    new = {}
    for c in cs:
        cf, kf, extra = write(c["tag"], c["lk"], c["chain"][:1], c["crl"], c["staple"])
        chain_f = os.path.join(PKI, f"{c['tag']}.chain.pem")
        open(chain_f, "wb").write(b"".join(x.public_bytes(serialization.Encoding.PEM) for x in c["chain"][1:]))
        um.update(extra.get("url_map", {}))
        c["_files"] = (cf, kf, chain_f, extra.get("status_file"))
    json.dump(um, open(um_path, "w", encoding="utf-8"), indent=1)
    TR.CONFIG["configured"] = False
    TR.configure_for_samples(SAMPLES)
    rb, reg = load_rules(), load_params()
    for c in cs:
        if only and not any(c["tag"].startswith(o) for o in only):
            continue
        cf, kf, chain_f, sf = c["_files"]
        so = ["-tls1_2", "-cipher", AEAD, "-cert_chain", chain_f] + (["-status_file", sf] if sf else [])
        co = ["-tls1_2", "-cipher", AEAD] + (["-status"] if sf else [])
        path = os.path.join(SAMPLES, c["tag"] + ".pcap")
        info = capture(path, so, co, cf, kf, servername=c["sni"], server_ip=c["ip"])
        r = analyze_pcap(path, reg, rb)
        got = sorted({f["rule"] for f in r["findings"]})
        conf = sorted({x["rule"] for x in r.get("confirmed", [])})
        und = sorted({u["reason"][:24] for u in r["undetermined"]})
        print(f"· {c['tag']:32s} 命中 {got}  阴性 {conf}  不可判定 {und}")
        bad = (got != sorted(c["expect"]) or not set(c["confirmed"]) <= set(conf)
               or set(c["confirmed_absent"]) & set(conf) or set(c["absent"]) & set(got))
        if bad:
            raise SystemExit(f"{c['tag']}：与声明不符（expect={c['expect']} confirmed={c['confirmed']} "
                             f"confirmed_absent={c['confirmed_absent']} absent={c['absent']}），拒绝写标注")
        new[c["tag"]] = dict(description=c["desc"], expected_rules=sorted(c["expect"]),
                             expected_absent=sorted(c["absent"]), expected_confirmed=sorted(c["confirmed"]),
                             expected_confirmed_absent=sorted(c["confirmed_absent"]), profile="tls",
                             server_ip=c["ip"], sni=c["sni"], capture_bytes=info["bytes"], status="ok",
                             note=("证书路径与吊销基准样本（2026-09-29）。真实 OpenSSL 握手，"
                                   "PKI 为自建 TEST ONLY 三级 RSA 链。" + c["note"]))
    if dry:
        print("\n--dry-run：未写入 ground_truth.json")
        return 0
    gt.update(new)
    json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"\n已写入 ground_truth.json（{len(new)} 个）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
