# Artifact: Evidence-grounded Conformance Checking of TLCP Implementations for On-site Cryptographic Inspection

Anonymized artifact for double-anonymous review. **License: to be decided; provided for peer review only.**

This repository holds the complete decision chain of the checker: fact extraction from pcaps, ontology and clause
library, Datalog rules, the evaluator with stratified negation and three-valued verdicts, cryptographic back-end
adapters, report generation. It also holds the calibration evidence (release gates, mutation score, ablations,
dual-engine comparison, Z3 proofs), the 104-session benchmark with its TEST-ONLY PKI, the containerized lab
(build files only), and the frozen outputs behind every number in the paper and Additional files 1-6. This version of the
artifact corresponds to the manuscript submitted to the *Journal of Computer Security* (freeze of record 2026-11-05; on
2026-12-15 only the supplements under `paper/` and this README were updated, code, criteria and data are unchanged) and also holds the retest of the later releases
Tongsuo 8.5.0 and GmSSL 3.2.0 (Additional file 2, "Retest on Later Releases").

## 1. Quick start (sandbox path, no Docker, about 5 s)

Requires Python >= 3.10 with `cryptography` and `PyYAML`. The frozen numbers were produced with Python 3.14.8,
cryptography 46.0.7, PyYAML 6.0.3 (plus gmssl 3.2.2, numpy 2.3.5, scipy 1.16.3 for some tools). OpenSSL must provide SM3 via `hashlib`.

    pip install cryptography==46.0.7 PyYAML==6.0.3
    python3 run_demo.py                          # analyze samples/, write out/report.html, out/findings.json, out/kg.*
    python3 run_demo.py --selftest               # power-on self-test against the frozen credential

Expected console summary (checked on a fresh clone of this repo with Python 3.10.12 / cryptography 50.0.2):

    会话 104 个，检出 154 条单会话缺陷 + 14 条跨会话结论，规则集 68 条      # 104 sessions, 154 findings, 14 cross-session, 68 rules
    另有 34 条『合规但安全属性弱』结论（G15/G16）                            # 34 weak-but-conformant
    对标注缺陷：命中 121，漏检 0，标注外命中 0，检出率 100.0%                 # 121 TP / 0 FN / 0 out-of-label
    跨会话规则：期望 [X01..X05]，检出 [X01..X05]
    图谱：1050 节点 / 4273 边

`findings.json` also gives 386 conformant and 386 undecidable verdicts. `out/regress_baseline.json` holds every verdict tuple of
the frozen tree (154 finding / 478 undecidable / 1 not applicable / 43 cross-session / 386 confirmed / 34 weakness tuples, the same
counts as the dual-engine comparison in `OUT/freeze/compare_summary.json`); `python3 tools/regress.py --check out/regress_baseline.json`
compares a fresh run with it (6 independent runs on a fresh clone were identical). Console output,
docstrings and part of the clause library are in Chinese, because the standards are Chinese; rule IDs, numbers and file
names are not.

**Fingerprints.** The self-test credential (`out/selftest_certificate.json`, a copy of
`docker/tlcp-lab/out/freeze/selftest_certificate.json`) binds three fingerprints (`cryptoimpl/selftest.py`): criteria over 8
criteria files, benchmark over `samples/*.pcap` + `ground_truth.json`, code over 84 code files. This copy is the frozen tree itself,
so all three recompute to the values in the paper and `run_demo.py --selftest` reaches state `operational` (68 rules x 104 sessions)
without any flag:

| criteria | benchmark | code |
|---|---|---|
| `b0dc4f593b863a7713dc60dbc3084ebf61e3c9744d9fefda0eeffd6fd303f252` | `ef2364a653bc168e13245a1f4660c87e9c89f06077c399d7ff6f7df7cdf6ec96` | `178ddf781e342e431b99d4fcf79d913c4cd130a704463217443ccf97e1908247` |

    python3 -c "import sys;sys.path.insert(0,'.');from cryptoimpl import selftest as s;f=s.criteria_fingerprint();print(f['digest']);[print(v[:16],k) for k,v in f['files'].items()];print(s.benchmark_fingerprint()['digest']);print(s.code_fingerprint())"

Overall digest = SHA-256 over the lines `path \0 per-file-sha256 \n`, after CRLF->LF. `--allow-uncalibrated` is only needed if you
edit a criteria, benchmark or code file: the self-test then reports "uncalibrated" until `tools/verify.py` issues a new credential.

## 2. Paper claims -> script -> frozen evidence

All frozen files are under `docker/tlcp-lab/out/` (abbreviated `OUT/`). Unless noted, every number is taken from
`OUT/freeze/paper_numbers.json` (frozen_at 2026-11-05T01:56:19Z, criteria `b0dc4f59...`). The freeze was resumed twice by hand after
non-signal failures judged environmental, and two ablation steps were re-run after a signal; all four events are listed in
`OUT/freeze/signal_retries.txt` with the original logs kept (`ABORTED.*`, `*.first_gate`, `*.prev1`), see AF3 "Host instability". "AF" = Additional file.

| Paper item | Reproduce with | Frozen evidence | Key values |
|---|---|---|---|
| Table "Results on the frozen benchmark", RQ1 (Sec. 9.2) | `python3 run_demo.py` (sandbox) | `OUT/freeze/paper_numbers.json` `benchmark`, `criteria`, `detection` | 104 sessions (62 real / 30 injected / 12 synthetic); 68 rules, 167 rule clauses; 154 / 34 / 386 / 386; 14 cross-session; 121 TP, 0 FN, 0 out-of-label; 67/68 rules fired (G22 needs a back-end) |
| G22 certificate-signature oracle (3 cases) | `harness/oracle_check.sh` (lab) | `OUT/oracle/g22.txt`, `t21.txt` | 3/3 cases agree across Tongsuo, GmSSL, openHiTLS back-ends |
| Release gates, self-test credential (Sec. 8, AF3) | `python3 tools/verify.py` | `OUT/freeze/verify.json`, `selftest_certificate.json`, `pl_verify.log` | 252 / 0 (T20 frozen and not counted, see Section 5) |
| Criterion I participatory verification (Sec. 5, Prop. 1, AF4) | `harness/msverify_batch.sh` (lab); `tools/msverify/tlcp_ms_verify.py` | `OUT/msverify/summary.json`, `*_msverify.json` | ts840 / ts850 / gotlcp / openhitls: VERIFIED_INDEPENDENT; **gmssl-ecc: ERROR** (key/cert mismatch in the lab run), `gate_ok: false` - see Section 8 |
| Criterion II, random probing (Sec. 6, RQ2) | `harness/po_multi.sh` + `tools/padding_oracle/summarize_multi.py` | `OUT/po_multi/multi_impl_summary.json`, `paper_numbers.json` `padding_oracle` | 5 configs conformant/indistinguishable (dev 0 of ~1990, ub95 ~0.185%); faulty control: violation/distinguishable |
| Criterion II, deterministic cases (Sec. 6, RQ2) | `harness/po_craft.sh` + `craft/judge_craft.py` | `OUT/po_craft/summary.json` (R = 100) | lax + faulty controls flagged; GmSSL 3.1.1: Level 1 violation in all 4 malformed cases (2 s window, 400 trials), Level 2 indistinguishable; others conformant |
| GmSSL long windows (Sec. 9.3) | `harness/po_gmssl_window.sh` | `OUT/po_gmssl_window/{10s,30s}/summary.json` | 4 malformed cases x 21 (10 s) and x 20 (30 s): no alert, connection not closed; `none` / `maxpad` answered normally |
| Criterion III, C1 point check (Sec. 7, Prop. 2) | `harness/c1.sh`; `tools/c1_probe/order2_check.py` | `OUT/c1/summary.json`, `OUT/c1/*.log` | only `gotlcp-nocheck` + `order2e` completes; all 7 endpoints use the strict Hello profile |
| Hello profile adaptation (Sec. 9.1, AF6) | `tools/hello_profile/` | `OUT/c1/summary.json` `hello_profile`, `OUT/po_craft/hello_profile.json` | strict for every endpoint |
| RQ3 mutation score (Sec. 9.4, AF3) | `tools/mutation_score.py` (+ `mutation_gates.py`), run by `harness/freeze_pipeline.sh` | `OUT/freeze/mutation_score.json`, `paper_numbers.json` `mutation` | 1043 mutants, 0 crash; K1 68.36%, K2 74.98%; killed 169 load / 430 score / 114 gate / 69 regress; 261 survive; 14 unexercised clauses |
| RQ3 ablation (Table "Ablation results") | `tools/ablation.py kg|trivalent|dual|onto:...` | `OUT/freeze/ablation.json`, `pl_abl.log` | A1 4/5 cross-session rules lost; A2 108 injections, gate on 89/7/7, gate off 92/4/7; A3 27 of 104 falsely clean; A4 7 terminating faults: Souffle 6, labels 5 |
| Dual engine | `tools/export_souffle.py --export-only / --compare` + Souffle 2.5 | `OUT/freeze/compare_summary.json` | identical on all 6 relations (154/478/1/43/386/34 tuples) |
| Cost (AF3) | `tools/freeze_numbers.py --perf` | `paper_numbers.json` `performance` | 1501.2 +- 9.9 ms end-to-end, 10 runs, i9-14900HX, 32 threads, WSL2 |
| RQ4 CVE-2020-13777 (D15) | `tools/cve_controls_summary.py`; samples `cve01/cve02` | `OUT/cve_controls/summary.json` | 3.6.13 zero_key_confirmed, 3.6.14 not_zero_key, 45 OpenSSL tickets conformant; first D15 version: 11 sessions undecidable (`OUT/freeze_20261002_1708_ticketfmt_bug/ablation.json`) |
| RQ4 CVE-2026-57826 (Sec. 9.5) | `tools/cve_controls_summary.py`; chains in `samples/_raw_cve57826/` | `OUT/cve_controls/summary.json`; `samples/_raw_cve57826/README.md` | 0.3.2 accepts the v1-intermediate chain, 0.3.3 rejects; C14 invalid (issuer_not_ca) |
| RQ4 padding CVEs (2016-2107, 2019-1559) | `harness/po_cve.sh` | `OUT/po_cve/summary.json` | no alert / closure difference observed (does not match the "violation" expectation, as stated in the paper) |
| Sec. 8.1 / AF1: exclusivity (17 pairs: 10 unconditional + 7 under FDs), completeness (12 rules) | `pip install z3-solver`; `python3 tools/formal/run_all.py` (runs `z3_rules.py`, `z3_complete.py`); FD premises checked by gate T28 | `out/formal/z3_results_20261104.json`, `z3_run_20261104.txt`; `out/formal_numbers.json` | z3 4.13.0 |
| Prop. 3 (padding detection bound) | `tools/padding_oracle/summarize_multi.py` (`cp_upper`) | `paper_numbers.json` `padding_oracle[*].ub95` | |
| AF5 auditable probing | `harness/audit_demo.sh`, `tools/audit/audit_check.py` | `OUT/audit/` | |
| AF2 evidence graphs | `CRYPTOIMPL_EVAL_AT=2026-10-17T15:17:23+00:00 python3 paper/evidence_graphs/extract_proofs.py . out.json`, then `gen_evidence_graphs.py` | `paper/evidence_graphs/` (`proofs.json`: live criteria fingerprint = frozen `b0dc4f59...`) | `extract_proofs.py` aborts on a criteria-fingerprint mismatch; on a fresh clone it reproduces `proofs.json` except timestamps. `CRYPTOIMPL_EVAL_AT` pins the CVE-2026-57826 chain check to its original evaluation time (Section 8) |
| Criterion I, malformed pre-master secret (Sec. 5.4, RQ2, Table 6) | `harness/pms_probe.sh` (lab); `tools/pms_probe/judge_pms.py` | `OUT/pms_probe/sandbox_rejudge/gate.json` (authoritative; the lab judge crashed in 10 groups) | wrong version bytes accepted 20/20 by Tongsuo 8.4.0 / 8.5.0-pre2, GoTLCP v1.5.0, GmSSL 3.1.1; openHiTLS rejects; wrong length rejected by all; `vercheck` / `nolencheck` controls as built |
| Criterion II, offline three-way split of the random samples (Sec. 6.2) | `tools/padding_oracle/classify_random.py` | `OUT/po_multi/classify_random_20261102/*.json` | full 48 / length-only 2227 / invalid 9725 |
| TLS 1.2 / 1.3 participatory verification (AF3) | `tools/msverify/tls_ms_verify.py`, `test_tls_msverify.py` | `samples/_raw_msverify_tls/` | RFC 8448 trace + 7 loopback OpenSSL handshakes verified |
| Other curves (Sec. 7.3, AF2): passive G28/G29, sandbox point probe | `run_demo.py`; `tools/point_probe/run_matrix.py`; `tools/h2c/` (RFC 9380 suites + SM2 suite) | `samples/b37,b38,b40`; `out/point_probe/sandbox_openssl302_20261104/` | |
| Small-scalar keys G30/G31 (RQ4, AF1) | `run_demo.py`; `tools/weakkey/` | `samples/b41,gm43,gs16`; `tools/weakkey/out/` | |
| Retest of Tongsuo 8.5.0 / GmSSL 3.2.0 (AF2 "Retest on Later Releases", Table 6) | `docker/tlcp-lab/retest_20261105/` (`run_retest.sh`, `retest_host*.ps1`, `compose.retest.yaml`, `targets/gmssl320/`) | `docker/tlcp-lab/out_retest_20261105/` (`pms_probe/sandbox_rejudge/gate.json` authoritative, `po_craft/`, `po_gmssl_window/`, `c1/`, `host/2_*`) | outside the freeze; harness scripts unchanged, fingerprints unaffected |

## 3. Docker lab path (active criteria, freeze pipeline)

The lab runs one image per implementation under test and one checker image (`harness`), all on an
internal Docker network with no Internet access and no host ports except the harness SSH port on 127.0.0.1.

    cd docker/tlcp-lab
    ./fetch_vendor.sh              # download pinned upstream sources into vendor/, verify against versions.lock
    ssh-keygen -t ed25519 -N "" -f ./checker
    ./build_lab.sh                 # sequential image builds (harness FROMs the target images), compose up
    ssh -i ./checker -p 2222 checker@127.0.0.1 'bash /repo/docker/tlcp-lab/harness/run_all.sh'      # smoke + C1
    ssh -i ./checker -p 2222 checker@127.0.0.1 'bash /repo/docker/tlcp-lab/harness/po_craft.sh'     # deterministic padding
    ssh -i ./checker -p 2222 checker@127.0.0.1 'bash /repo/docker/tlcp-lab/harness/freeze_pipeline.sh'  # all offline numbers

Other drivers in `harness/`: `po_multi.sh` (random padding probing, 2000 trials per config), `po_gmssl_window.sh` (GmSSL
10 s / 30 s windows), `pms_probe.sh` (malformed pre-master secret), `po_cve.sh`, `msverify_batch.sh`, `oracle_check.sh`, `audit_demo.sh`, `smoke.sh`. Results are written to
`docker/tlcp-lab/out/<name>/`; `freeze_pipeline.sh` never overwrites `out/paper_numbers.json` at the repository root. Versions under
test: Tongsuo 8.4.0 and 8.5.0-pre2, GoTLCP v1.5.0, openHiTLS commit 93c13fa, GmSSL 3.1.1, OpenSSL 1.0.2g/h, GnuTLS 3.6.13/14,
openHiTLS 0.3.2/0.3.3 (CVE pair). The libraries under test are unmodified, except a port-reuse option in GmSSL's demo server.
Retest (outside the freeze): Tongsuo 8.5.0 and GmSSL 3.2.0 (unpatched), built from the tagged archives whose SHA-256 and
embedded commits are in the "retest" block of `versions.lock`; run with
`docker compose -f compose.yaml -f compose.retest.yaml up -d` and `retest_20261105/run_retest.sh` inside the harness, then
`retest_20261105/retest_host2.ps1` on the host (see `retest_20261105/README.md`, in Chinese).
Positive controls (`faulty`, `lax`, `nocheck`) are built from separate source copies inside `targets/gotlcp/Dockerfile`.
Base images are pinned by tag, not yet by digest (`versions.lock`). The five benchmark GoTLCP samples were captured from the same
GoTLCP v1.5.0 source built with Go 1.25.1 outside the lab; the lab image uses Go 1.25.0 (`samples/ground_truth.json`
`_provenance_gotlcp.version_note`).

`vendor/` in this repository holds only our own patches and `SHA256SUMS`; the about 200 MB of upstream source tarballs are
excluded and must be fetched with `fetch_vendor.sh`. When we prepared the artifact, all 15 locked digests verified against the
original tarballs. GmSSL and libboundscheck were also re-downloaded from the URLs in the script, and they match. The other URLs
are marked VERIFIED / COMMIT / TO VERIFY inside the script. The GoTLCP `go mod vendor` tarball is rebuilt locally; module
authenticity is checked against the go.sum hash, but byte-identical tar reproduction is not guaranteed (TO VERIFY).

## 4. Hardware and time

Frozen numbers: Intel i9-14900HX (32 logical CPUs), 8 GB container memory limit, Docker Desktop on WSL2, Python 3.14.8, Souffle 2.5.
Sandbox analysis of the benchmark: about 2.3 s (analysis) / 4 s (`run_demo.py` incl. self-test, report, graph) on a commodity VM.
Lab image builds: tens of minutes (Tongsuo, openHiTLS and OpenSSL from source). `freeze_pipeline.sh` (mutation score with 12 shards,
ablations, all gates) is the longest step. The freeze of record started at 2026-11-04T16:54:08Z (`OUT/freeze/env.txt`) and ended
at `frozen_at` 2026-11-05T01:56:19Z, including two pauses before manual resumption (`OUT/freeze/signal_retries.txt`); an
uninterrupted run takes well under an hour on the machine above.
Network probing time is dominated by the target and is not included in the cost figure.

## 5. What is intentionally not included, and why

* **Dual-use code (category C).** `tools/padding_oracle/` contains only the distinguisher and judging; **no plaintext-recovery code
  exists in this repository**. `tools/verify_sm2_kreuse.py` contains the (r-e) mod n bucketing detector; its `recover_d()` runs only on a
  private key the script itself generates at random, and nothing reads real signatures. Server-side keylog export appears only in lab
  targets built from self-hosted sources.
* **Never released (category D):** real third-party or real-site captures and target maps; credentials (no SSH keys are included, the
  lab uses a key pair you generate); lab topology (host addresses were replaced by `$LAB_HOST` / `CRYPTOIMPL_ORACLE_*_HOST`
  environment variables); texts of unpublished standard drafts; undisclosed findings; the automotive mapping (`automotive/`), which
  depends on a draft standard.
* **Effect of excluding `automotive/`:** since the 2026-11-05 freeze the automotive mapping is frozen and its gate group T20 is no
  longer counted. The frozen 252/0 result is in `OUT/freeze/verify.json` and
  `pl_verify.log`. We did not re-run the full `tools/verify.py` suite on this copy (it needs the lab back-ends for some groups).
* **Upstream sources** (`vendor/*.tgz`, about 200 MB), large regenerable lab captures (`po_multi/*.pcap`, positive-control pcaps and
  keylogs, about 50 MB) and prebuilt binaries: regenerate them with `fetch_vendor.sh` and the harness scripts.
* Desktop/backend UI, real-site measurement helpers, internal notes, development archives and superseded freezes.
* The full GoTLCP source tree used in development is replaced by `tools/gotlcp_keylog_patch/gotlcp-v1.5.0-keylog.patch`.

## 6. Data and anonymization notes

* **TEST-ONLY PKI.** All private keys (`samples/**/pki*`, `samples/_raw_*/*/pki/`, the one-time loopback keys in
  `samples/_raw_msverify_tls/*/server.key`, lab PKI generated at runtime by `docker/tlcp-lab/pki/gen_pki.sh`) were generated by us
  for the benchmark and the gates that re-derive Finished messages, and must never be deployed. Each such folder has a
  `TEST_ONLY.txt`. Lab PKI keys used only by lab runs (e.g. the server encryption key behind `OUT/pms_probe/`) are not included;
  the judges run without them. There are no non-test keys.
* **Clause library.** In `ontology/spec_clauses.yaml`, 22 long verbatim quotations from Chinese national/industry standards
  (GB/T 38636, GB/T 35276, GM/T 0010, GM/T 0015, GM/T 0024) were replaced by a clause reference (clause, page) plus a short English
  paraphrase, and 19 long reviewer notes were condensed. RFC, CA/B Forum and NIST excerpts are unchanged. This is the only change to
  a criteria file. The frozen run used this same shortened file; clause text is display-only and not read by any rule.
* Synthetic addresses (10.0.0.0/8 in benchmark pcaps and `ground_truth.json`, 172.28.0.0/16 Docker bridge in lab logs) are kept.
  Benchmark inputs are byte-identical to the frozen ones. Some code comments mention a generic Kali Linux VM used before the lab was
  containerized; Dockerfile-pinned probe sources were left byte-identical. See `ANONYMIZATION_REPORT.md`.

## 7. Dual-use statement

The active criteria send malformed records or ciphertexts to a target and classify the response. Run them only against systems you
own or are explicitly authorized to inspect. The repository provides no plaintext or private-key recovery capability for real traffic.
The keylog patches export only the secrets of the party that runs them.

## 8. Known gaps and items to check

* `OUT/msverify/summary.json` records `gmssl-ecc: ERROR` (the encryption key given to the verifier did not match the
  encryption certificate in that lab run) and `gate_ok: false`. GmSSL derivation was verified separately on the
  `samples/_raw_msverify/gm_*` cases (`tools/gmssl_keylog_patch/README.md`).
* Z3 proofs: the 2026-11-04 run is archived (`out/formal/z3_results_20261104.json`, `z3_run_20261104.txt`, z3 4.13.0, rules of
  re-freeze #5; G30/G31 added in #6 carry no negative verdict and are outside the Z3 scope). Re-run with `tools/formal/run_all.py`
  (requires `z3-solver`, not installed in the harness image).
* **Expired control certificates.** The CVE-2026-57826 control chains in `samples/_raw_cve57826/` expired on 2026-11-01.
  `tools/cve_controls_summary.py` evaluates them at the current time, so a re-run today adds `expired` problems that are not part of
  the experiment; the frozen verdicts (`OUT/cve_controls/summary.json`) were computed before expiry. `extract_proofs.py` accepts
  `CRYPTOIMPL_EVAL_AT` to pin the evaluation time. Benchmark sessions are evaluated at their capture time and are unaffected.
* **Host instability.** The machine behind the freeze and our review sandbox both showed sporadic interpreter crashes (SIGSEGV) and,
  rarely, runs that lost verdicts on the same input (AF3 "Host instability"). If `run_demo.py` or `tools/regress.py` crashes, re-run
  it; `tools/envcheck/detcheck.py` measures crash rate and verdict stability on your machine.
* The self-test cost quoted in the paper ("about 3 s") rests on a recorded constant (`selftest_full_s = 3.84` in
  `tools/collect_formal_numbers.py`), not a frozen measurement. Our sandbox runs took 2.8-2.9 s.
* `tools/msverify/test_msverify.py` needs the `gmssl` pip package (3.2.2); we did not run it while preparing the artifact.
* `build_lab.sh` image tags for `openhitls-legacy` and `tls12craft` were reconstructed from the Dockerfiles (TO VERIFY).

## 9. Repository layout

See `MANIFEST.md` for the full tree with sizes and categories.

    cryptoimpl/   extraction, evaluator, oracle adapters, PKI path/revocation, report, KG   (A)
    rules/ ontology/ data/params.json                                                      (A, criteria files)
    tools/        msverify, pms_probe (A), gates/mutation/ablation/generators, h2c, point_probe, weakkey, envcheck (B),
                  padding_oracle + kreuse (C)
    samples/      104-session benchmark + TEST-ONLY PKI + raw lab captures                 (B)
    docker/tlcp-lab/  lab build files, fetch_vendor.sh, build_lab.sh, frozen outputs under out/
    paper/        Additional files 1-6 (PDF + LaTeX, comments removed) and evidence_graphs/
    out/          regress_baseline.json (verdicts of the frozen tree, for tools/regress.py), formal_numbers.json, formal/,
                  hidden_negation.json, point_probe/ (sandbox point-probe results)
    docker/tlcp-lab/out_retest_20261105/, retest_20261105/   retest of Tongsuo 8.5.0 / GmSSL 3.2.0 (outside the freeze)
