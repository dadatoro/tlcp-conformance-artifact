#!/usr/bin/env python3
"""extract_proofs.py -- dump the checker's REAL proof trees for the evidence graphs.

Runs the unmodified checker (cryptoimpl.analyze.analyze_pcap) on the named
benchmark samples only, with the benchmark trust anchors (samples/pki_trust/)
configured exactly as analyze_dir() does, and writes every finding/confirmed
verdict for the target rules -- including the proof list built by
analyze._mk -> DatalogEngine.proof() -- to proofs.json.

It also recomputes the CVE-2026-57826 chain verdicts with the same call that
tools/cve_controls_summary.py uses (cryptoimpl.pki.pathval.validate).

Nothing in the checker, rules, ontology or samples is modified. Before
analysing, the rule-base fingerprint is compared with the frozen one in
docker/tlcp-lab/out/freeze/paper_numbers.json; a mismatch aborts.

Usage:  python3 extract_proofs.py <cryptoimpl-demo dir> <out proofs.json>
"""
import datetime as dt
import json
import os
import re
import sys

C = os.path.abspath(sys.argv[1])
OUT = sys.argv[2]
sys.path.insert(0, C)

from cryptoimpl import selftest as ST                      # noqa: E402
from cryptoimpl.analyze import analyze_pcap, load_rules    # noqa: E402
from cryptoimpl.facts import load_params                    # noqa: E402
from cryptoimpl.pki import trust as TR                      # noqa: E402

RULES = ["C14", "D15", "G11"]
# extra negative-control sessions (not labelled with the rule) kept for contrast
EXTRA = {"cve02_gnutls3614_ticket_ok": ["D15"]}

FROZEN = os.path.join(C, "docker/tlcp-lab/out/freeze/paper_numbers.json")
HEADS = {"finding", "confirmed", "undetermined", "weakness", "not_applicable"}


def rule_sources():
    """Clause text of every rule block tagged `%@ RID`, with file:line, read from rules/*.dl."""
    out = {}
    rdir = os.path.join(C, "rules")
    for fn in sorted(os.listdir(rdir)):
        if not fn.endswith(".dl"):
            continue
        lines = open(os.path.join(rdir, fn), encoding="utf-8").read().splitlines()
        i = 0
        while i < len(lines):
            m = re.match(r"^%@\s+(\S+)", lines[i])
            if m and m.group(1) in RULES:
                j, body = i + 1, []
                # a block runs until the next comment line; blank lines between
                # untagged sibling clauses (e.g. G11's IBSDH branch) stay in the block
                while j < len(lines) and not lines[j].startswith("%"):
                    if lines[j].strip():
                        body.append(lines[j])
                    j += 1
                text = "\n".join(body)
                preds = sorted(set(re.findall(r"!?\b([a-z_][a-z0-9_]*)\(", text.split(":-", 1)[-1])))
                out.setdefault(m.group(1), []).append(
                    {"file": "rules/" + fn, "line": i + 2, "text": text,
                     "head": text.split("(", 1)[0].strip(),
                     "body_predicates": [p for p in preds if p not in HEADS]})
                i = j
            else:
                i += 1
    return out


def main():
    frozen = json.load(open(FROZEN, encoding="utf-8"))["criteria_fingerprint"]
    live = ST.criteria_fingerprint()["digest"]
    if live != frozen:
        sys.exit(f"fingerprint mismatch: live {live} != frozen {frozen}")

    TR.configure_for_samples(os.path.join(C, "samples"))   # same as analyze_dir()
    registry, rb = load_params(), load_rules()
    gt = json.load(open(os.path.join(C, "samples/ground_truth.json"), encoding="utf-8"))

    srcs = rule_sources()
    out = {"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "criteria_fingerprint_live": live, "criteria_fingerprint_frozen": frozen,
           "fingerprint_match": live == frozen,
           "checker": "cryptoimpl.analyze.analyze_pcap (unmodified)",
           "rule_sources": srcs, "sessions": {}}
    targets = {k: [r for r in v.get("expected_rules", []) if r in RULES]
               for k, v in gt.items() if not k.startswith("_")}
    targets = {k: v for k, v in targets.items() if v}
    targets.update(EXTRA)
    for sid, rules in sorted(targets.items()):
        r = analyze_pcap(os.path.join(C, "samples", sid + ".pcap"), registry, rb)
        keep = lambda xs: [x for x in xs if x.get("rule") in rules]
        bodyp = {p for rid in rules for b in srcs.get(rid, []) for p in b["body_predicates"]}
        out["sessions"][sid] = {
            "rules": rules,
            "expected_rules": gt.get(sid, {}).get("expected_rules", []),
            "description": gt.get(sid, {}).get("description", ""),
            "all_finding_rules": sorted({f["rule"] for f in r["findings"]}),
            "findings": keep(r["findings"]),
            "confirmed": keep(r.get("confirmed", [])),
            "undetermined": [u for u in r.get("undetermined", [])
                             if any(k in json.dumps(u, ensure_ascii=False) for k in rules)],
            # base facts of the rules' body predicates, with the evidence the extractor attached
            "body_facts": [{"rel": rel, "args": list(tup), "evidence": ev}
                           for rel, tup, ev in r.get("_facts_ev", []) if rel in bodyp],
            "error": r.get("error"),
        }
    out["cve57826_pathval"] = cve57826()
    json.dump(out, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1, default=str)
    print("wrote", OUT)


def cve57826():
    """Same call as tools/cve_controls_summary.py::cert57826 (C14 path check only)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptoimpl.pki import pathval as PV
    raw = os.path.join(C, "samples/_raw_cve57826")
    der = lambda n: x509.load_pem_x509_certificate(
        open(os.path.join(raw, n + ".crt"), "rb").read()).public_bytes(Encoding.DER)
    # The CVE-2026-57826 control chains were issued with short validity; evaluating them "now" after they expire adds
    # "expired" problems that are not part of the experiment. CRYPTOIMPL_EVAL_AT (ISO 8601) pins the evaluation time;
    # the paper uses the time of the original evaluation, 2026-10-17T15:17:23+00:00. (added 2026-11-14)
    at = os.environ.get("CRYPTOIMPL_EVAL_AT")
    now = dt.datetime.fromisoformat(at) if at else dt.datetime.now(dt.timezone.utc)
    res = {"evaluated_at": now.isoformat(timespec="seconds"),
           "source": "samples/_raw_cve57826/*.crt via cryptoimpl.pki.pathval.validate"}
    for chain, leaf, inter in (("v1inter", "leaf", "inter"), ("v3inter", "leaf3", "inter3")):
        r = PV.validate(der(leaf), [der(leaf), der(inter)], [PV.Cert(der("root"), "anchor")], now)
        res[chain] = {"status": r["status"], "problems": r["problems"],
                      "path": r.get("path"), "leaf_file": leaf + ".crt", "inter_file": inter + ".crt"}
    return res


if __name__ == "__main__":
    main()
