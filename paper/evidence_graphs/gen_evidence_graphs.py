#!/usr/bin/env python3
"""gen_evidence_graphs.py -- render evidence graphs from the checker's REAL output.

No fact, ID, offset or clause is written in this file. Every label is read from:
  proofs.json                       produced by extract_proofs.py (unmodified checker)
  rules/rule_meta.json              rule -> bound clause IDs
  ontology/spec_clauses.yaml        clause ID -> doc / title / level / checked date
  ontology/cryptoproto-onto.yaml    predicate -> ontology id / kind / encodes_absence
  docker/tlcp-lab/out/cve_controls/summary.json   recorded openHiTLS / OpenSSL rows
  docker/tlcp-lab/out/po_craft/summary.json       deterministic padding cases (judge_craft.py)
  docker/tlcp-lab/out/po_craft/lax_rand_verdict.json  random probe on the lax control (analyze_batch.py)
  tools/padding_oracle/craft/judge_craft.py       imported: BAD / ACCEPTED / judge rule constants

Outputs (into this directory): eg_<name>.dot/.pdf/.svg, evidence_tables.tex, evidence_graphs.html.

Usage: python3 gen_evidence_graphs.py <cryptoimpl-demo dir> [proofs.json]
"""
import html
import importlib.util
import json
import os
import subprocess
import sys

import yaml

C = os.path.abspath(sys.argv[1])
HERE = os.path.dirname(os.path.abspath(__file__))
PROOFS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "proofs.json")

FONT = "Noto Sans CJK SC"          # proof atoms carry the checker's Chinese strings verbatim
MONO = "Noto Sans Mono CJK SC"

# Which session is drawn for each Datalog graph. The choice is the only editorial
# input; everything drawn is read from proofs.json.
#   C14: p04 has the same problem code (issuer_not_ca) as the CVE-2026-57826 v1 chain
#   D15: the CVE-2020-13777 affected release; cve02 (fixed release) drawn as contrast
#   G11: 8.5.0-pre2 is the version in which Tongsuo issue #838 was reported
DRAW = {"c14": ("C14", "p04_pki_issuer_not_ca"),
        "d15": ("D15", "cve01_gnutls3613_ticket_zerokey"),
        "g11": ("G11", "gm10_t850p2_ecdhe_gcm")}
CONTRAST = {"d15": "cve02_gnutls3614_ticket_ok"}

P = json.load(open(PROOFS, encoding="utf-8"))
META = json.load(open(os.path.join(C, "rules/rule_meta.json"), encoding="utf-8"))
CLAUSES = yaml.safe_load(open(os.path.join(C, "ontology/spec_clauses.yaml"), encoding="utf-8"))["clauses"]
ONTO = yaml.safe_load(open(os.path.join(C, "ontology/cryptoproto-onto.yaml"), encoding="utf-8"))["predicates"]
CVE = json.load(open(os.path.join(C, "docker/tlcp-lab/out/cve_controls/summary.json"), encoding="utf-8"))
POC = json.load(open(os.path.join(C, "docker/tlcp-lab/out/po_craft/summary.json"), encoding="utf-8"))
LAXR = json.load(open(os.path.join(C, "docker/tlcp-lab/out/po_craft/lax_rand_verdict.json"), encoding="utf-8"))

_spec = importlib.util.spec_from_file_location(
    "judge_craft", os.path.join(C, "tools/padding_oracle/craft/judge_craft.py"))
JC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(JC)


def esc(s):
    """Escape for graphviz HTML-like labels."""
    return html.escape(str(s), quote=True)


def tex(s):
    s = str(s)
    for a, b in (("\\", r"\textbackslash{}"), ("_", r"\_"), ("%", r"\%"), ("&", r"\&"),
                 ("#", r"\#"), ("$", r"\$"), ("{", r"\{"), ("}", r"\}"), ("§", r"\S{}"),
                 ("→", r"$\rightarrow$"), ("^", r"\^{}")):
        s = s.replace(a, b)
    return s


def wrap(s, n=46):
    s, out = str(s), []
    while len(s) > n:
        out.append(s[:n]); s = s[n:]
    out.append(s)
    return out


def proof_tree(proof):
    """[(depth,line,evidence)] -> nodes with parent index (parent = nearest previous depth-1)."""
    nodes, stack = [], {}
    for i, p in enumerate(proof):
        d = p["depth"]
        parent = stack.get(d - 1)
        kind = ("rule" if p["line"].startswith("⇐") else
                "neg" if p["line"].startswith("·") else
                "note" if p["line"].startswith("（") else "atom")
        nodes.append({"i": i, "depth": d, "line": p["line"], "ev": p["evidence"],
                      "parent": parent, "kind": kind})
        stack[d] = i
        for k in [k for k in stack if k > d]:
            del stack[k]
    return nodes


def onto_tag(atom_line):
    rel = atom_line.split("(", 1)[0]
    o = ONTO.get(rel)
    if not o:
        return rel, None
    return rel, f"{o['id']} · kind={o['kind']} · encodes_absence={o.get('encodes_absence')}"


def clause_rows(rid):
    rows = []
    for cid in META[rid].get("clauses", []):
        c = CLAUSES.get(cid, {})
        rows.append({"id": cid, "doc": c.get("doc", "[TO VERIFY]"), "title": c.get("title", ""),
                     "level": c.get("level", ""), "checked": c.get("checked") or "[TO VERIFY]"})
    return rows


def rule_src(rid, head="finding"):
    return [b for b in P["rule_sources"][rid] if b["head"] == head]
def pick_clause(rid, head, lines):
    """The rule clause whose quoted constants all occur in the proof lines (G11 has an ECDHE and an IBSDH clause)."""
    import re
    cands = []
    for b in rule_src(rid, head):            # split a %@ block into its individual clauses
        cur = None
        for k, l in enumerate(b["text"].splitlines()):
            if not l.startswith((" ", "\t")):
                cur = {"file": b["file"], "line": b["line"] + k, "lines": []}
                cands.append(cur)
            cur["lines"].append(l)
    for c in cands:
        c["text"] = "\n".join(c["lines"])
        # exact line number: locate the clause's line sequence in the .dl file (blank lines were dropped)
        fl = open(os.path.join(C, c["file"]), encoding="utf-8").read().splitlines()
        hits = [i + 1 for i in range(len(fl)) if fl[i:i + len(c["lines"])] == c["lines"]]
        c["line"] = hits[0] if len(hits) == 1 else "[TO VERIFY]"
    joined = " ".join(lines)
    ok = [c for c in cands if all(q in joined for q in re.findall(r'"([^"]+)"', c["text"]))]
    return ok[0] if len(ok) == 1 else None


def lbl(rows, title=None, fill=None):
    """HTML-like label: rows = [(text, style)], style in {'b','m','s',''}."""
    t = ['<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="1">']
    if title:
        t.append(f'<TR><TD ALIGN="LEFT"><B>{esc(title)}</B></TD></TR>')
    for text, st in rows:
        for part in wrap(text, 58 if st == "m" else 52):
            s = esc(part)
            s = {"b": f"<B>{s}</B>", "m": f'<FONT FACE="{MONO}" POINT-SIZE="9">{s}</FONT>',
                 "s": f'<FONT POINT-SIZE="8" COLOR="#444444">{s}</FONT>'}.get(st, s)
            t.append(f'<TR><TD ALIGN="LEFT">{s}</TD></TR>')
    t.append("</TABLE>>")
    return "".join(t)


def ev_rows(ev):
    return [(f"{ev['direction']} · frame {ev['frame']} · file offset {ev['file_offset']} · "
             f"stream offset {ev['stream_offset']} · length {ev['length']}", "s"),
            (f"first {min(ev['length'], 16)} bytes: {ev['bytes']}", "m"),
            (f"extractor label: {ev['label']}", "s")]


def datalog_dot(key):
    rid, sid = DRAW[key]
    sess = P["sessions"][sid]
    fnd = [f for f in sess["findings"] if f["rule"] == rid]
    assert len(fnd) == 1, (rid, sid, len(fnd))
    f = fnd[0]
    nodes = proof_tree(f["proof"])
    clause = pick_clause(rid, "finding", [n["line"] for n in nodes])
    m = META[rid]
    hdr = [("session %s · criteria fingerprint %s… (= frozen: %s)"
            % (sid, P["criteria_fingerprint_live"][:16], P["fingerprint_match"]), "s")]
    out = ['digraph G {', 'rankdir=TB; nodesep=0.25; ranksep=0.32;',
           f'node [shape=box, style="rounded,filled", fillcolor="#ffffff", fontname="{FONT}", fontsize=10];',
           f'edge [fontname="{FONT}", fontsize=8, color="#555555"];',
           f'labelloc=t; fontname="{FONT}"; fontsize=12;',
           "label=" + lbl(hdr, title=rid + " proof tree — real output of analyze_pcap()") + ";"]
    for n in nodes:
        nid = f"n{n['i']}"
        if n["kind"] == "rule":
            rows = [(n["line"], "b")]
            if clause:
                rows += [(f"{clause['file']}:{clause['line']}", "s")] + [(l, "m") for l in clause["text"].splitlines()]
            else:
                rows.append(("[TO VERIFY] rule clause not uniquely identified", "b"))
            out.append(f'{nid} [fillcolor="#e8eefc", label={lbl(rows)}];')
        elif n["kind"] == "atom" and n["depth"] == 0:
            rows = [(n["line"], "m"), ("%s · severity=%s · %s" % (m["title"], m["severity"], m["sr"].split("（")[0]), "s")]
            out.append(f'{nid} [fillcolor="#fde2e2", penwidth=1.6, label={lbl(rows, title="verdict (finding)")}];')
        elif n["kind"] == "atom":
            rel, tag = onto_tag(n["line"])
            rows = [(n["line"], "m")] + ([(f"ontology {tag}", "s")] if tag else [("[TO VERIFY] predicate not in ontology", "b")])
            if not n["ev"]:
                rows.append((f"no byte evidence (ontology evidence={ONTO.get(rel, {}).get('evidence')})", "s"))
            out.append(f'{nid} [label={lbl(rows)}];')
            if n["ev"]:
                out.append(f'{nid}e [shape=note, fillcolor="#fff7d6", label={lbl(ev_rows(n["ev"]))}];')
                out.append(f'{nid} -> {nid}e [label="evidence", style=dashed];')
        else:
            out.append(f'{nid} [shape=plaintext, style="", label={lbl([(n["line"], "s")])}];')
        if n["parent"] is not None:
            elab = "derived by" if n["kind"] == "rule" else "body atom"
            out.append(f'n{n["parent"]} -> {nid} [label="{elab}"];')
    rule_nodes = [n for n in nodes if n["kind"] == "rule"]
    for j, c in enumerate(clause_rows(rid)):
        rows = [(c["id"], "b"), (f"{c['doc']} — {c['title']}", ""), (f"level {c['level']} · checked {c['checked']}", "s")]
        out.append(f'cl{j} [shape=component, fillcolor="#e6f4ea", label={lbl(rows, title="bound clause (rule_meta.json → spec_clauses.yaml)")}];')
        if rule_nodes:
            out.append(f'n{rule_nodes[0]["i"]} -> cl{j} [style=dotted, label="clauses", constraint=false];')
    return out, {"rid": rid, "sid": sid, "clause": clause, "finding": f, "nodes": nodes}
def c14_extra(out, info):
    """CVE-2026-57826 control chains: pathval recomputed now + validator rows recorded in cve_controls/summary.json."""
    pv, cc = P["cve57826_pathval"], CVE["cert57826"]
    note = ("Not a Datalog proof: certificates only (no pcap). Same call as tools/cve_controls_summary.py "
            "-> cryptoimpl.pki.pathval.validate(), the function facts.py uses to emit cert_path_status/problem.")
    out.append('subgraph cluster_cve { style="rounded,dashed"; color="#888888";')
    out.append(f'label={lbl([(note, "s"), ("evaluated " + pv["evaluated_at"], "s")], title="CVE-2026-57826 control chains (samples/_raw_cve57826)")};')
    cl = pick_clause("C14", "finding", ['"C14"', '"invalid"'])
    out.append(f'rule [fillcolor="#e8eefc", label={lbl([(cl["file"] + ":" + str(cl["line"]), "s")] + [(l, "m") for l in cl["text"].splitlines()], title="C14 rule body (for reference)")}];')
    rule_n = None
    for ch in ("v1inter", "v3inter"):
        r, rec = pv[ch], cc[ch]
        same = rec["c14"] == r["status"]
        rows = [("files: " + r["leaf_file"] + " + " + r["inter_file"] + ", anchor root.crt", "s"),
                ("path fingerprints (pathval order): " + " → ".join(r["path"] or []), "m"),
                ("status = " + r["status"], "b"),
                ("problems = " + (", ".join(r["problems"]) or "none"), "m"),
                (f"recomputed status equals recorded cve_controls c14 ({rec['c14']}): {same}", "s")]
        out.append(f'{ch} [fillcolor="#f3f3f3", label={lbl(rows, title=ch)}];')
        vrows = [(f"OpenSSL 3 (openssl verify, recorded): {rec['openssl3']}", ""),
                 (f"openHiTLS 0.3.2 (recorded, host Docker): {rec['openhitls_032']}", ""),
                 (f"openHiTLS 0.3.3 (recorded, host Docker): {rec['openhitls_033']}", "")]
        if rec.get("openhitls_033_errcode"):
            vrows.append(("0.3.3 error: " + rec["openhitls_033_errcode"], "m"))
        out.append(f'{ch}v [shape=note, fillcolor="#fff7d6", label={lbl(vrows, title="other validators")}];')
        out.append(f'{ch} -> {ch}v [style=dotted, arrowhead=none];')
    out.append("}")
    codes = [p.split(":")[0] for p in pv["v1inter"]["problems"]]
    if codes == [info["finding"]["detail"]]:
        out.append(f'v1inter -> rule [style=dashed, color="#888888", '
                   f'label="status invalid + problem {codes[0]}\\n= same code as {info["sid"]}"];')


def d15_contrast(out):
    sid = CONTRAST["d15"]
    s = P["sessions"][sid]
    conf = [c for c in s["confirmed"] if c["rule"] == "D15"]
    bf = [b for b in s["body_facts"] if b["rel"] == "session_ticket_key"]
    cl = rule_src("D15", "confirmed")[0]
    out.append('subgraph cluster_neg { style="rounded,dashed"; color="#888888";')
    out.append(f'label={lbl([("confirmed verdicts carry no proof list in the checker output; shown: the base fact matching the body of the confirmed clause", "s")], title="contrast: " + sid)};')
    out.append(f'k0 [fillcolor="#e2f5e2", label={lbl([("confirmed(" + sid + ", D15, " + conf[0]["reason"] + ")", "m")], title="verdict (confirmed)")}];')
    out.append(f'k1 [fillcolor="#e8eefc", label={lbl([(cl["file"] + ":" + str(cl["line"]), "s")] + [(l, "m") for l in cl["text"].splitlines()])}];')
    out.append('k0 -> k1 [label="clause"];')
    for j, b in enumerate(bf):
        atom = b["rel"] + "(" + ", ".join(map(str, b["args"])) + ")"
        out.append(f'k2{j} [label={lbl([(atom, "m"), ("ontology " + onto_tag(atom)[1], "s")])}];')
        out.append(f'k1 -> k2{j} [label="body atom"];')
        if b["evidence"]:
            out.append(f'k2{j}e [shape=note, fillcolor="#fff7d6", label={lbl(ev_rows(b["evidence"]))}];')
            out.append(f'k2{j} -> k2{j}e [label="evidence", style=dashed];')
    out.append("}")


def harness_endpoints():
    """tag -> (host, port, suite, role) parsed from the TG array in po_craft.sh."""
    import re
    src = open(os.path.join(C, "docker/tlcp-lab/harness/po_craft.sh"), encoding="utf-8").read()
    rx = re.compile(r'^\s*"(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(neg|faulty|lax|target)"', re.M)
    return {m.group(1): {"host": m.group(2), "port": m.group(3), "suite": m.group(4), "role": m.group(6)}
            for m in rx.finditer(src)}


def rejudge(r):
    """Re-derive level1/level2 from the stored distributions with judge_craft's rule; must equal summary.json."""
    viol = {c: sum(v for k, v in r["cases"][c]["dist"].items() if k.split("/")[0] != "alert:20") for c in JC.BAD}
    l1 = "violation" if any(viol.values()) else "conformant"
    l2 = "indistinguishable" if len({frozenset(r["cases"][c]["dist"]) for c in JC.BAD}) == 1 else "distinguishable"
    return viol, l1, l2
PAD_SHOW = ["normal", "faulty", "lax", "gmssl_ecc"]   # one node per signature group; groups list all members


def padding_dot():
    res, eps = POC["results"], harness_endpoints()
    check = {}
    for tag, r in res.items():
        viol, l1, l2 = rejudge(r)
        check[tag] = (viol == r["violations"] and l1 == r["level1"] and l2 == r["level2"])
    assert all(check.values()), check
    groups = {}
    for tag, r in res.items():
        sig = json.dumps({c: r["cases"][c]["dist"] for c in JC.CASES}, sort_keys=True)
        groups.setdefault(sig, []).append(tag)
    hdr = [("Verdict computed by tools/padding_oracle/craft/judge_craft.py (deterministic) and analyze_batch.py "
            "(random); NOT a Datalog proof.", "s"),
           ("R = %s trials per case; gate_failures = %s; level1/level2 re-derived from stored distributions: "
            "all %d endpoints match summary.json" % (POC["R"], POC["gate_failures"], len(check)), "s")]
    out = ['digraph G {', 'rankdir=LR; nodesep=0.18; ranksep=0.45;',
           f'node [shape=box, style="rounded,filled", fillcolor="#ffffff", fontname="{FONT}", fontsize=10];',
           f'edge [fontname="{FONT}", fontsize=8, color="#555555"];', 'labelloc=t;',
           "label=" + lbl(hdr, title="Padding check (GB/T 38636-2020 §6.3.3.4.3) — po_craft/summary.json") + ";"]
    crow = [(f"{c}  ({'baseline, must be accepted' if c == 'none' else 'recorded only, not judged' if c == 'maxpad' else 'malformed: must be fatal alert:20'})", "m") for c in JC.CASES]
    out.append(f'cases [fillcolor="#f3f3f3", label={lbl(crow, title="deterministic cases (judge_craft.CASES)")}];')
    for gi, (sig, tags) in enumerate(groups.items()):
        rep = next((t for t in PAD_SHOW if t in tags), None)
        if rep is None:
            continue
        r = res[rep]
        members = [f"{t} ({eps.get(t, {}).get('role', '?')}, {eps.get(t, {}).get('host', '?')}, {eps.get(t, {}).get('suite', '?')})" for t in tags]
        rows = [(m_, "s") for m_ in members] + [(f"{c}: " + ", ".join(f"{k} ×{v}" for k, v in r["cases"][c]["dist"].items()), "m") for c in JC.CASES]
        out.append(f'g{gi} [label={lbl(rows, title=f"observed response signature (group of {len(tags)})")}];')
        out.append(f'cases -> g{gi} [label="{len(JC.CASES)} cases × R"];')
        vrows = [(f"violations: {r['violations']}", "m"),
                 (f"Level 1 (clause conformance): {r['level1']}", "b"),
                 (f"Level 2 (distinguishability): {r['level2']}", "b")]
        col = "#fde2e2" if r["level1"] == "violation" else "#e2f5e2"
        out.append(f'v{gi} [fillcolor="{col}", label={lbl(vrows, title="judge_craft verdict")}];')
        out.append(f'g{gi} -> v{gi};')
        if rep == "lax":
            lax_gi = gi
    n = LAXR["n_pad_ok"] + LAXR["n_pad_bad"]
    rrows = [(f"padding-valid group: n_pad_ok = {LAXR['n_pad_ok']} → {LAXR['pad_ok'] or '{}'}", "m"),
             (f"padding-invalid group: n_pad_bad = {LAXR['n_pad_bad']} → {LAXR['pad_bad']}", "m"),
             (f"total samples = {n}", "s"),
             (f"Level 1: {LAXR['clause_6_3_3_4_3']}", "b"),
             (f"Level 2: {LAXR['verdict']}", "b"),
             ("analyze_batch.verdict(): an empty padding-valid group gives inconclusive", "s")]
    out.append(f'rand [fillcolor="#fff1cc", label={lbl(rrows, title="random-ciphertext probe on lax (lax_rand_verdict.json, analyze_batch.py)")}];')
    out.append(f'g{lax_gi} -> rand [style=dashed, label="same endpoint, random probe"];')
    out.append(f'rand -> v{lax_gi} [style=dotted, dir=none, color="#c0392b", constraint=false, '
               f'label="random: L1 {LAXR["clause_6_3_3_4_3"]}\\ndeterministic: L1 {res["lax"]["level1"]}"];')
    out.append("}")
    return out, {"groups": list(groups.values()), "check": check, "eps": eps}


def render(name, lines):
    dot = os.path.join(HERE, f"eg_{name}.dot")
    open(dot, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    for fmt in ("pdf", "svg"):
        subprocess.run(["dot", f"-T{fmt}", dot, "-o", os.path.join(HERE, f"eg_{name}.{fmt}")], check=True)
    return os.path.join(HERE, f"eg_{name}.svg")
def asc(s):
    s = str(s)
    return tex(s) if s.isascii() else r"\emph{(non-ASCII string; see figure)}"


def tables_tex(pad_info):
    """LaTeX fragments: per-rule sibling sessions + padding signature matrix. All cells read from data."""
    t = ["% generated by gen_evidence_graphs.py -- do not edit by hand",
         "% src: evidence_graphs/proofs.json ; docker/tlcp-lab/out/po_craft/summary.json"]
    for rid in ("C14", "D15", "G11"):
        t += [r"\newcommand{\EGtable%s}{%%" % {"C14": "Cfourteen", "D15": "Dfifteen", "G11": "Geleven"}[rid],
              r"\begin{tabular}{@{}llll@{}}\toprule",
              r"Session & subject & detail (code) & leaf evidence: frame / file offset / length / first bytes\\\midrule"]
        for sid, s in sorted(P["sessions"].items()):
            for f in s["findings"]:
                if f["rule"] != rid:
                    continue
                ev = "; ".join(r"%s / %s / %s / \texttt{%s}" % (e["frame"], e["file_offset"], e["length"], e["bytes"])
                               for e in f["evidence"])
                t.append(r"\texttt{%s} & \texttt{%s} & %s & %s\\" % (tex(sid), tex(f["subject"]), asc(f["detail"]), ev))
        t += [r"\bottomrule\end{tabular}}", ""]
    res, eps = POC["results"], pad_info["eps"]
    R = POC["R"]
    short = lambda d: ", ".join(k if v == R else "%s$\\times$%d" % (k, v) for k, v in d.items())
    t += [r"\newcommand{\EGtablepad}{%",
          r"\begin{tabular}{@{}l l " + "l" * len(JC.CASES) + r" l l@{}}\toprule",
          "Tag & role & " + " & ".join(r"\texttt{%s}" % tex(c) for c in JC.CASES) + r" & L1 & L2\\\midrule"]
    for tag, r in res.items():
        t.append(r"\texttt{%s} & %s & " % (tex(tag), tex(eps.get(tag, {}).get("role", "[TO VERIFY]")))
                 + " & ".join(r"\texttt{%s}" % tex(short(r["cases"][c]["dist"])) for c in JC.CASES)
                 + " & %s & %s\\\\" % (tex(r["level1"]), tex(r["level2"])))
    t += [r"\bottomrule\end{tabular}}", ""]
    open(os.path.join(HERE, "evidence_tables.tex"), "w", encoding="utf-8").write("\n".join(t) + "\n")


def html_out(svgs):
    parts = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Evidence graphs (generated)</title>',
             '<style>:root{color-scheme:light}body{font-family:sans-serif;background:#fff;color:#222;margin:1.5em;max-width:1400px}'
             'h2{border-bottom:1px solid #ccc;padding-bottom:.2em}.meta{font-size:.85em;color:#555}'
             'svg{max-width:100%;height:auto}section{margin-bottom:2.5em}</style></head><body>',
             '<h1>Evidence graphs generated from checker output</h1>',
             '<p class="meta">Source: %s (generated %s). Criteria fingerprint %s; equals frozen paper_numbers.json: %s. '
             'Generator: gen_evidence_graphs.py. No external resources.</p>'
             % (esc(os.path.basename(PROOFS)), esc(P["generated_at"]), esc(P["criteria_fingerprint_live"]), P["fingerprint_match"])]
    for title, path in svgs:
        svg = open(path, encoding="utf-8").read()
        svg = svg[svg.index("<svg"):]
        parts.append(f'<section><h2>{esc(title)}</h2>{svg}</section>')
    parts.append("</body></html>")
    open(os.path.join(HERE, "evidence_graphs.html"), "w", encoding="utf-8").write("\n".join(parts))


def main():
    frozen = json.load(open(os.path.join(C, "docker/tlcp-lab/out/freeze/paper_numbers.json"),
                            encoding="utf-8"))["criteria_fingerprint"]
    assert P["criteria_fingerprint_live"] == frozen and P["fingerprint_match"], "proofs.json not from frozen rule base"
    svgs = []
    lines, info = datalog_dot("c14"); lines.append("}")
    svgs.append(("C14 — " + info["sid"], render("c14", lines)))
    cv = ['digraph G {', 'rankdir=TB; nodesep=0.3; ranksep=0.35;',
          f'node [shape=box, style="rounded,filled", fillcolor="#ffffff", fontname="{FONT}", fontsize=10];',
          f'edge [fontname="{FONT}", fontsize=8, color="#555555"];']
    c14_extra(cv, info); cv.append("}")
    svgs.append(("C14 — CVE-2026-57826 control chains (pathval)", render("c14_cve57826", cv)))
    lines, info = datalog_dot("d15"); d15_contrast(lines); lines.append("}")
    svgs.append(("D15 — " + info["sid"] + " (contrast " + CONTRAST["d15"] + ")", render("d15", lines)))
    lines, info = datalog_dot("g11"); lines.append("}")
    svgs.append(("G11 — " + info["sid"], render("g11", lines)))
    lines, pinfo = padding_dot()
    svgs.append(("Padding check — judge_craft.py / analyze_batch.py", render("padding", lines)))
    tables_tex(pinfo)
    html_out(svgs)
    print("signature groups:", pinfo["groups"])
    print("rejudge matches summary.json:", pinfo["check"])


if __name__ == "__main__":
    main()
