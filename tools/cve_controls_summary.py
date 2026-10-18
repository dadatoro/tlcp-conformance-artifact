#!/usr/bin/env python3
"""cve_controls_summary.py —— 论文 §8.7（RQ6 历史 CVE 对照）所用数字的机读来源。

    python3 tools/cve_controls_summary.py      → docker/tlcp-lab/out/cve_controls/summary.json

能在本机复算的现场计算；只能在宿主 Docker 上跑的，原样记录并注明来源，不冒充复算：
  * ticket.*           对 samples/ 全部 pcap 现场跑 tlsticket（D15 的确定性计算），按格式与结论计数
  * first_version_bug  从作废冻结件 freeze_20261002_1708_ticketfmt_bug/ablation.json 读出（历史事实，不再复算）
  * cert57826.c14      对 samples/_raw_cve57826/ 两条链现场跑本文路径校验
  * cert57826.openssl3 现场跑 `openssl verify`
  * cert57826.openhitls_* 宿主 Docker 实测结果的记录（2026-10-02，见 samples/_raw_cve57826/README.md）
"""
import collections
import datetime as dt
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
OUT = os.path.join(ROOT, "docker", "tlcp-lab", "out", "cve_controls")
RAW = os.path.join(ROOT, "samples", "_raw_cve57826")


def ticket_stats():
    from cryptoimpl.facts import extract, load_params
    reg = load_params()
    by = collections.Counter()
    per = {}
    for f in sorted(os.listdir(os.path.join(ROOT, "samples"))):
        if not f.endswith(".pcap"):
            continue
        for rel, tup, _ in extract(os.path.join(ROOT, "samples", f), reg).facts:
            if rel == "session_ticket_key":
                by[f"{tup[2]}:{tup[1]}"] += 1
                per[f[:-5]] = tup[1]
    return {"by_format_verdict": dict(by),
            "sessions_with_ticket": len(per),
            "openssl_not_zero": by.get("openssl_hmac_sha256:not_zero_key", 0),
            "unknown_format": sum(v for k, v in by.items() if k.endswith(":unknown_format")),
            "cve01_gnutls3613": per.get("cve01_gnutls3613_ticket_zerokey"),
            "cve02_gnutls3614": per.get("cve02_gnutls3614_ticket_ok")}


def first_version_bug():
    p = os.path.join(ROOT, "docker", "tlcp-lab", "out", "freeze_20261002_1708_ticketfmt_bug", "ablation.json")
    a = json.load(open(p, encoding="utf-8"))["A3_trivalent"]
    hit = [s["session"] for s in a["sessions"] if "D15" in s["scopes"]]
    return {"sessions_misjudged_undetermined": len(hit), "sessions": hit,
            "source": os.path.relpath(p, ROOT)}


def cert57826():
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptoimpl.pki import pathval as PV
    der = lambda n: x509.load_pem_x509_certificate(open(os.path.join(RAW, n + ".crt"), "rb").read()).public_bytes(Encoding.DER)
    now = dt.datetime.now(dt.timezone.utc)
    anchors = [PV.Cert(der("root"), "anchor")]
    res = {}
    for chain, leaf, inter in (("v1inter", "leaf", "inter"), ("v3inter", "leaf3", "inter3")):
        r = PV.validate(der(leaf), [der(leaf), der(inter)], anchors, now)
        o = subprocess.run(["openssl", "verify", "-CAfile", os.path.join(RAW, "root.crt"),
                            "-untrusted", os.path.join(RAW, inter + ".crt"), os.path.join(RAW, leaf + ".crt")],
                           capture_output=True, text=True, env=dict(os.environ, OPENSSL_CONF="/dev/null"))
        res[chain] = {"c14": r["status"], "c14_problems": [p.split(":")[0] for p in r["problems"]],
                      "openssl3": "accept" if o.returncode == 0 else "reject"}
    # 宿主 Docker 实测记录（沙箱无 docker，不能复算）
    res["v1inter"].update(openhitls_032="accept", openhitls_033="reject",
                          openhitls_033_errcode="0x04000026 HITLS_X509_ERR_VFY_INTERCA_INVALID_VERSION")
    res["v3inter"].update(openhitls_032="accept", openhitls_033="accept")
    res["openhitls_source"] = "宿主 Docker 2026-10-02 实测，命令与原始输出见 samples/_raw_cve57826/README.md"
    res["certs_not_after"] = x509.load_pem_x509_certificate(
        open(os.path.join(RAW, "leaf.crt"), "rb").read()).not_valid_after_utc.date().isoformat()
    return res


def main():
    s = {"generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
         "ticket": ticket_stats(), "first_version_bug": first_version_bug(), "cert57826": cert57826()}
    os.makedirs(OUT, exist_ok=True)
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(s, ensure_ascii=False, indent=1)[:1500])


if __name__ == "__main__":
    main()
