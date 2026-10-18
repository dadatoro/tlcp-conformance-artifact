"""revocation —— 证书吊销状态：CRL、OCSP（联网查询）、OCSP stapling（TLS 被动可见）。

来源优先级与合并：
  1. OCSP stapling —— 握手里服务端自己附上的 OCSP 响应（TLS 1.2 CertificateStatus），被动可得
  2. CRL —— 先查检查方提供的本地目录 / URL 映射，再按证书 CRL 分发点（CDP）联网抓取
  3. OCSP —— 按证书 AIA 里的 OCSP 地址联网查询
  任一**验签通过**的来源说 revoked → revoked；否则任一说 good → good；否则 undetermined。
  验签不通过的响应/CRL 一律不采信（记为 source_invalid），绝不因为"拿到了一份 CRL"就信它。

联网纪律：只访问证书里写明的 CA 端点（CDP / AIA），不访问被测业务系统，不发构造性报文。
超时有上限；每次访问记入 access_log（URL、时刻、HTTP 结果、字节数），随事实进报告。

时间语义：吊销源反映的是**查询时刻**的状态，检查结论针对的是**采集时刻**的会话。
  revoked 且 revocation_time ≤ 采集时刻 → revoked_at_capture（采集时即已吊销）
  revoked 但 revocation_time > 采集时刻 → revoked_after_capture（采集后才吊销，单独说）
  CRL 的 nextUpdate 早于查询时刻 → stale，结论照给但带上这条
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, ExtensionOID

from . import sigverify as SV

# 运行配置：由 analyze_dir / 命令行设置。默认**允许联网**（用户裁定：访问 CA 属正当检查行为），
# 基准回归时由调用方关掉，改用样本目录下的 URL 映射，保证可复现。
CONFIG = {"network": True, "timeout_s": 5.0, "crl_dir": None, "url_map": {}}


def _der(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.DER)


def _spki(c: x509.Certificate) -> bytes:
    return SV.cert_parts(_der(c))["spki"]


def _fetch(url: str, log: list, data: bytes | None = None, ctype: str | None = None) -> bytes | None:
    """URL 映射优先（离线 / 基准），其次联网。每次都记日志。"""
    t0 = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    m = CONFIG["url_map"]
    key = url if data is None else f"{url}#ocsp:{hashlib.sha256(data).hexdigest()[:16]}"
    if key in m or url in m:
        p = m.get(key) or m.get(url)
        if callable(p):
            body = p(data)
        else:
            body = open(p, "rb").read() if os.path.exists(p) else None
        log.append({"url": url, "at": t0, "via": "url_map", "ok": body is not None,
                    "bytes": len(body or b"")})
        return body
    if not CONFIG["network"]:
        log.append({"url": url, "at": t0, "via": "skipped", "ok": False, "reason": "network disabled"})
        return None
    try:
        req = urllib.request.Request(url, data=data, headers={"Content-Type": ctype} if ctype else {})
        with urllib.request.urlopen(req, timeout=CONFIG["timeout_s"]) as r:
            body = r.read()
        log.append({"url": url, "at": t0, "via": "network", "ok": True, "bytes": len(body)})
        return body
    except Exception as e:
        log.append({"url": url, "at": t0, "via": "network", "ok": False,
                    "reason": f"{type(e).__name__}: {str(e)[:80]}"})
        return None


def _load_crl(raw: bytes):
    return x509.load_pem_x509_crl(raw) if b"-----BEGIN" in raw else x509.load_der_x509_crl(raw)


def _crl_urls(c: x509.Certificate) -> list:
    try:
        cdp = c.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    except x509.ExtensionNotFound:
        return []
    return [n.value for dp in cdp for n in (dp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]


def _ocsp_urls(c: x509.Certificate) -> list:
    try:
        aia = c.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in aia
            if d.access_method == AuthorityInformationAccessOID.OCSP
            and isinstance(d.access_location, x509.UniformResourceIdentifier)]


def _check_crl(crl, cert, issuer, when_now) -> dict:
    if crl.issuer != issuer.subject:
        return {"result": "source_invalid", "why": "CRL 签发者与证书签发者不符"}
    v = SV.verify(crl.tbs_certlist_bytes, crl.signature_algorithm_oid.dotted_string,
                  crl.signature, _spki(issuer))
    if v["verdict"] != "valid":
        return {"result": "source_invalid", "why": f"CRL 签名{v['verdict']}", "by_backend": v["by_backend"]}
    stale = crl.next_update_utc is not None and crl.next_update_utc < when_now
    e = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    out = {"stale": stale, "this_update": crl.last_update_utc.isoformat(),
           "next_update": crl.next_update_utc.isoformat() if crl.next_update_utc else None,
           "sig_by_backend": v["by_backend"]}
    if e is None:
        return out | {"result": "good"}
    try:
        reason = e.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
    except x509.ExtensionNotFound:
        reason = "unspecified"
    return out | {"result": "revoked", "revocation_time": e.revocation_date_utc, "reason": reason}


def _check_ocsp_resp(raw: bytes, cert, issuer) -> dict:
    try:
        r = ocsp.load_der_ocsp_response(raw)
    except Exception as ex:
        return {"result": "source_invalid", "why": f"OCSP 响应无法解析：{type(ex).__name__}"}
    if r.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return {"result": "source_invalid", "why": f"OCSP 状态 {r.response_status.name}"}
    if r.serial_number != cert.serial_number:
        return {"result": "source_invalid", "why": "OCSP 响应的证书序列号与被查证书不符"}
    # 响应者：签发者本人，或签发者签出、带 OCSPSigning EKU 的委托响应者（RFC 6960 §4.2.2.2）
    signer = issuer
    for rc in r.certificates:
        try:
            eku = rc.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING in eku and rc.issuer == issuer.subject \
                and SV.verify_cert(_der(rc), _der(issuer))["verdict"] == "valid":
            signer = rc
    v = SV.verify(r.tbs_response_bytes, r.signature_algorithm_oid.dotted_string, r.signature, _spki(signer))
    if v["verdict"] != "valid":
        return {"result": "source_invalid", "why": f"OCSP 响应签名{v['verdict']}", "by_backend": v["by_backend"]}
    st = r.certificate_status
    # RFC 6960 §3.2 第 6 条：nextUpdate 存在时须晚于当前时刻；否则结论照给但记为 stale
    now = dt.datetime.now(dt.timezone.utc)
    stale = r.next_update_utc is not None and r.next_update_utc < now
    out = {"this_update": r.this_update_utc.isoformat(), "sig_by_backend": v["by_backend"],
           "delegated_responder": signer is not issuer, "stale": stale}
    if st == ocsp.OCSPCertStatus.GOOD:
        return out | {"result": "good"}
    if st == ocsp.OCSPCertStatus.REVOKED:
        return out | {"result": "revoked", "revocation_time": r.revocation_time_utc,
                      "reason": r.revocation_reason.name if r.revocation_reason else "unspecified"}
    return out | {"result": "unknown"}


def check(cert_der: bytes, issuer_der: bytes, capture_time: dt.datetime,
          stapled: bytes | None = None) -> dict:
    cert = x509.load_der_x509_certificate(cert_der)
    issuer = x509.load_der_x509_certificate(issuer_der)
    now = dt.datetime.now(dt.timezone.utc)
    log, evid = [], []

    if stapled:
        evid.append({"source": "ocsp_stapling"} | _check_ocsp_resp(stapled, cert, issuer))

    crls = []
    if CONFIG["crl_dir"] and os.path.isdir(CONFIG["crl_dir"]):
        for f in sorted(os.listdir(CONFIG["crl_dir"])):
            try:
                crls.append((f"local:{f}", _load_crl(open(os.path.join(CONFIG["crl_dir"], f), "rb").read())))
            except Exception:
                continue
    for u in _crl_urls(cert):
        body = _fetch(u, log)
        if body:
            try:
                crls.append((u, _load_crl(body)))
            except Exception as ex:
                evid.append({"source": f"crl:{u}", "result": "source_invalid", "why": f"CRL 无法解析：{type(ex).__name__}"})
    for src, crl in crls:
        if crl.issuer == issuer.subject:
            evid.append({"source": f"crl:{src}"} | _check_crl(crl, cert, issuer, now))

    for u in _ocsp_urls(cert):
        req = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1()).build() \
            .public_bytes(serialization.Encoding.DER)
        body = _fetch(u, log, data=req, ctype="application/ocsp-request")
        if body:
            evid.append({"source": f"ocsp:{u}"} | _check_ocsp_resp(body, cert, issuer))

    rev = [e for e in evid if e["result"] == "revoked"]
    good = [e for e in evid if e["result"] == "good"]
    if rev:
        rt = min(e["revocation_time"] for e in rev)
        status = "revoked_at_capture" if rt <= capture_time else "revoked_after_capture"
        reason = rev[0].get("reason", "unspecified")
    elif good:
        status, rt, reason = "good", None, None
    else:
        status, rt, reason = "undetermined", None, None
    had_sources = bool(_crl_urls(cert) or _ocsp_urls(cert) or stapled or crls)
    for e in evid:
        if isinstance(e.get("revocation_time"), dt.datetime):
            e["revocation_time"] = e["revocation_time"].isoformat()
    return {"status": status, "revocation_time": rt.isoformat() if rt else None, "reason": reason,
            "evidence": evid, "access_log": log, "has_revocation_pointer": had_sources,
            "stale": any(e.get("stale") for e in evid if e["result"] in ("good", "revoked"))}  # CRL 与 OCSP 同口径
