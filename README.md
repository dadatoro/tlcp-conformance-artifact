# Artifact: Evidence-grounded Conformance Checking of TLCP Implementations for On-site Cryptographic Inspection

Anonymized artifact for double-anonymous review. **License: to be decided; provided for peer review only.**

This repository holds the complete decision chain of the checker: fact extraction from pcaps, ontology and clause
library, Datalog rules, the evaluator with stratified negation and three-valued verdicts, cryptographic back-end
adapters, report generation. It also holds the calibration evidence (release gates, mutation score, ablations,
dual-engine comparison, Z3 proofs), the 96-session benchmark with its TEST-ONLY PKI, the containerized lab
(build files only), and the frozen outputs behind every number in the paper and Additional files 1-6.

## 1. Quick start (sandbox path, no Docker, about 5 s)

Requires Python >= 3.10 with `cryptography` and `PyYAML`. The frozen numbers were produced with Python 3.14.8,
cryptography 46.0.7, PyYAML 6.0.3 (plus gmssl 3.2.2, numpy 2.3.5, scipy 1.16.3 for some tools). OpenSSL must provide SM3 via `hashlib`.

    pip install cryptography==46.0.7 PyYAML==6.0.3
    python3 run_demo.py                          # analyze samples/, write out/report.html, out/findings.json, out/kg.*
    python3 run_demo.py --selftest               # power-on self-test against the frozen credential

Expected console summary (checked on a copy of this repo with Python 3.10.12 / cryptography 50.0.1):

    会话 96 个，检出 138 条单会话缺陷 + 12 条跨会话结论，规则集 64 条       # 96 sessions, 138 findings, 12 cross-session, 64 rules
    另有 30 条『合规但安全属性弱』结论（G15/G16）                            # 30 weak-but-conformant
    对标注缺陷：命中 106，漏检 0，标注外命中 0，检出率 100.0%                 # 106 TP / 0 FN / 0 out-of-label
    跨会话规则：期望 [X01..X05]，检出 [X01..X05]
    图谱：970 节点 / 3971 边

`findings.json` also gives 325 conformant and 302 undecidable verdicts. Every verdict tuple of this copy on the 96
sessions is identical to the frozen run (`python3 tools/regress.py --check out/regress_baseline.json`). Console output,
docstrings and part of the clause library are in Chinese, because the standards are Chinese; rule IDs, numbers and file
names are not.

**Fingerprints.** The self-test credential (`out/selftest_certificate.json`, a copy of
`docker/tlcp-lab/out/freeze/selftest_certificate.json`) binds three fingerprints (`cryptoimpl/selftest.py`): criteria over 8
criteria files, benchmark over `samples/*.pcap` + `ground_truth.json`, code over 72 code files. This copy is the frozen tree itself,
so all three recompute to the values in the paper and `run_demo.py --selftest` reaches state `operational` (64 rules x 96 sessions)
without any flag:

| criteria | benchmark | code |
|---|---|---|
| `7bdab1b6cadd0bbd8d04d50445a0c2d315d4fcbda763337fa776911d09fa9749` | `00c722dad38be58ba6d0571f9df7a6d4b043f650d4e8e6b682a5ffd8073216db` | `85ae1ca23c0d20aaf69746cd635a17ad7ffe08b8df392cbccc6d735ea961a87d` |

    python3 -c "import sys;sys.path.insert(0,'.');from cryptoimpl import selftest as s;f=s.criteria_fingerprint();print(f['digest']);[print(v[:16],k) for k,v in f['files'].items()];print(s.benchmark_fingerprint()['digest']);print(s.code_fingerprint())"

Overall digest = SHA-256 over the lines `path \0 per-file-sha256 \n`, after CRLF->LF. `--allow-uncalibrated` is only needed if you
edit a criteria, benchmark or code file: the self-test then reports "uncalibrated" until `tools/verify.py` issues a new credential.

## 2. Paper claims -> script -> frozen evidence

All frozen files are under `docker/tlcp-lab/out/` (abbreviated `OUT/`). Unless noted, every number is taken from
`OUT/freeze/paper_numbers.json` (frozen_at 2026-10-17T15:13:59Z, criteria `7bdab1b6...`). "AF" = Additional file.

| Paper item | Reproduce with | Frozen evidence | Key values |
|---|---|---|---|
| Table "Results on the frozen benchmark", RQ1 (Sec. 9.2) | `python3 run_demo.py` (sandbox) | `OUT/freeze/paper_numbers.json` `benchmark`, `criteria`, `detection` | 96 sessions (60 real / 26 injected / 10 synthetic); 64 rules, 153 rule clauses; 138 / 30 / 325 / 302; 12 cross-session; 106 TP, 0 FN, 0 out-of-label; 63/64 rules fired (G22 needs a back-end) |
| G22 certificate-signature oracle (3 cases) | `harness/oracle_check.sh` (lab) | `OUT/oracle/g22.txt`, `t21.txt` | 3/3 cases agree across Tongsuo, GmSSL, openHiTLS back-ends |
| Release gates, self-test credential (Sec. 8, AF3) | `python3 tools/verify.py` | `OUT/freeze/verify.json`, `selftest_certificate.json`, `pl_verify.log` | 247 / 0 (see Section 5 on T20) |
| Criterion I participatory verification (Sec. 5, Prop. 1, AF4) | `harness/msverify_batch.sh` (lab); `tools/msverify/tlcp_ms_verify.py` | `OUT/msverify/summary.json`, `*_msverify.json` | ts840 / ts850 / gotlcp / openhitls: VERIFIED_INDEPENDENT; **gmssl-ecc: ERROR** (key/cert mismatch in the lab run), `gate_ok: false` - see Section 8 |
| Criterion II, random probing (Sec. 6, RQ2) | `harness/po_multi.sh` + `tools/padding_oracle/summarize_multi.py` | `OUT/po_multi/multi_impl_summary.json`, `paper_numbers.json` `padding_oracle` | 5 configs conformant/indistinguishable (dev 0 of ~1990, ub95 ~0.185%); faulty control: violation/distinguishable |
| Criterion II, deterministic cases (Sec. 6, RQ2) | `harness/po_craft.sh` + `craft/judge_craft.py` | `OUT/po_craft/summary.json` (R = 100) | lax + faulty controls flagged; GmSSL 3.1.1: Level 1 violation in all 4 malformed cases (2 s window, 400 trials), Level 2 indistinguishable; others conformant |
| GmSSL long windows (Sec. 9.3) | `harness/po_gmssl_window.sh` | `OUT/po_gmssl_window/{10s,30s}/summary.json` | 4 malformed cases x 21 (10 s) and x 20 (30 s): no alert, connection not closed; `none` / `maxpad` answered normally |
| Criterion III, C1 point check (Sec. 7, Prop. 2) | `harness/c1.sh`; `tools/c1_probe/order2_check.py` | `OUT/c1/summary.json`, `OUT/c1/*.log` | only `gotlcp-nocheck` + `order2e` completes; all 7 endpoints use the strict Hello profile |
| Hello profile adaptation (Sec. 9.1, AF6) | `tools/hello_profile/` | `OUT/c1/summary.json` `hello_profile`, `OUT/po_craft/hello_profile.json` | strict for every endpoint |
| RQ3 mutation score (Sec. 9.4, AF3) | `tools/mutation_score.py` (+ `mutation_gates.py`), run by `harness/freeze_pipeline.sh` | `OUT/freeze/mutation_score.json`, `paper_numbers.json` `mutation` | 992 mutants, 0 crash; K1 66.53%, K2 72.58%; killed 161 load / 395 score / 104 gate / 60 regress; 272 survive; 14 unexercised clauses |
| RQ3 ablation (Table "Ablation results") | `tools/ablation.py kg|trivalent|dual|onto:...` | `OUT/freeze/ablation.json`, `pl_abl.log` | A1 4/5 cross-session rules lost; A2 108 injections, gate on 89/7/7, gate off 92/4/7; A3 24 falsely clean (1 truly clean); A4 7 terminating faults: Souffle 6, labels 5 |
| Dual engine | `tools/export_souffle.py --export-only / --compare` + Souffle 2.5 | `OUT/freeze/compare_summary.json` | identical on all 6 relations (138/390/1/41/325/30 tuples) |
| Cost (AF3) | `tools/freeze_numbers.py --perf` | `paper_numbers.json` `performance` | 1427.2 +- 14.6 ms end-to-end, 10 runs, i9-14900HX, 32 threads, WSL2 |
| RQ4 CVE-2020-13777 (D15) | `tools/cve_controls_summary.py`; samples `cve01/cve02` | `OUT/cve_controls/summary.json` | 3.6.13 zero_key_confirmed, 3.6.14 not_zero_key, 45 OpenSSL tickets conformant; first D15 version: 11 sessions undecidable (`OUT/freeze_20261002_1708_ticketfmt_bug/ablation.json`) |
| RQ4 CVE-2026-57826 (Sec. 9.5) | `tools/cve_controls_summary.py`; chains in `samples/_raw_cve57826/` | `OUT/cve_controls/summary.json`; `samples/_raw_cve57826/README.md` | 0.3.2 accepts the v1-intermediate chain, 0.3.3 rejects; C14 invalid (issuer_not_ca) |
| RQ4 padding CVEs (2016-2107, 2019-1559) | `harness/po_cve.sh` | `OUT/po_cve/summary.json` | no alert / closure difference observed (does not match the "violation" expectation, as stated in the paper) |
| Sec. 8.2 / AF1: exclusivity (15 rules: 8 unconditional + 7 under FDs), completeness (10 rules) | `pip install z3-solver`; `python3 tools/formal/z3_rules.py`, `python3 tools/formal/z3_complete.py`; FD premises checked by gate T28 | `out/formal_numbers.json` (counts only) | see Section 8 |
| Prop. 3 (padding detection bound) | `tools/padding_oracle/summarize_multi.py` (`cp_upper`) | `paper_numbers.json` `padding_oracle[*].ub95` | |
| AF5 auditable probing | `harness/audit_demo.sh`, `tools/audit/audit_check.py` | `OUT/audit/` | |
| AF2 evidence graphs | `paper/evidence_graphs/extract_proofs.py`, `gen_evidence_graphs.py` | `paper/evidence_graphs/` (`proofs.json`: live criteria fingerprint = frozen) | `extract_proofs.py` aborts on a criteria-fingerprint mismatch; on this copy it runs and reproduces `proofs.json` |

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
10 s / 30 s windows), `po_cve.sh`, `msverify_batch.sh`, `oracle_check.sh`, `audit_demo.sh`, `smoke.sh`. Results are written to
`docker/tlcp-lab/out/<name>/`; `freeze_pipeline.sh` never overwrites `out/paper_numbers.json` at the repository root. Versions under
test: Tongsuo 8.4.0 and 8.5.0-pre2, GoTLCP v1.5.0, openHiTLS commit 93c13fa, GmSSL 3.1.1, OpenSSL 1.0.2g/h, GnuTLS 3.6.13/14,
openHiTLS 0.3.2/0.3.3 (CVE pair). The libraries under test are unmodified, except a port-reuse option in GmSSL's demo server.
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
ablations, all gates) is the longest step: the frozen run took about 27 minutes on the machine above (`OUT/freeze/env.txt` written
14:46:59Z, `frozen_at` 15:13:59Z).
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
* **Effect of excluding `automotive/`:** release gate group T20 (automotive mapping sync) cannot import its module and records
  1 failing check in place of the 12 checks it contributes to the frozen run (`OUT/freeze/pl_verify.log`). A fresh `tools/verify.py`
  run on this copy therefore does not reproduce "247 pass / 0 fail" and will not issue a new credential. The frozen 247/0 result is
  in `OUT/freeze/verify.json`.
* **Upstream sources** (`vendor/*.tgz`, about 200 MB), large regenerable lab captures (`po_multi/*.pcap`, positive-control pcaps and
  keylogs, about 50 MB) and prebuilt binaries: regenerate them with `fetch_vendor.sh` and the harness scripts.
* Desktop/backend UI, real-site measurement helpers, internal notes, development archives and superseded freezes.
* The full GoTLCP source tree used in development is replaced by `tools/gotlcp_keylog_patch/gotlcp-v1.5.0-keylog.patch`.

## 6. Data and anonymization notes

* **TEST-ONLY PKI.** All private keys (`samples/**/pki*`, `samples/_raw_*/*/pki/`, lab PKI generated at runtime by
  `docker/tlcp-lab/pki/gen_pki.sh`) were generated by us for the benchmark, carry `CryptoImpl-Bench ... TEST ONLY` / `Demo` subjects,
  and must never be deployed. Each such folder has a `TEST_ONLY.txt`. There are no non-test keys.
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
* Z3 proofs: no solver transcript is archived. `out/formal_numbers.json` counts rules from source, it does not run Z3. Re-run
  `tools/formal/z3_rules.py` and `z3_complete.py` (requires `z3-solver`, not pinned and not installed in the harness image).
* The self-test cost quoted in the paper ("about 3 s") rests on a recorded constant (`selftest_full_s = 3.84` in
  `tools/collect_formal_numbers.py`), not a frozen measurement. Our sandbox runs took 2.8-2.9 s.
* `tools/msverify/test_msverify.py` needs the `gmssl` pip package (3.2.2); we did not run it while preparing the artifact.
* `build_lab.sh` image tags for `openhitls-legacy` and `tls12craft` were reconstructed from the Dockerfiles (TO VERIFY).

## 9. Repository layout

See `MANIFEST.md` for the full tree with sizes and categories.

    cryptoimpl/   extraction, evaluator, oracle adapters, PKI path/revocation, report, KG   (A)
    rules/ ontology/ data/params.json                                                      (A, criteria files)
    tools/        msverify (A), gates/mutation/ablation/generators (B), padding_oracle + kreuse (C)
    samples/      96-session benchmark + TEST-ONLY PKI + raw lab captures                  (B)
    docker/tlcp-lab/  lab build files, fetch_vendor.sh, build_lab.sh, frozen outputs under out/
    paper/        Additional files 1-6 (PDF + LaTeX, comments removed) and evidence_graphs/
    out/          regress_baseline.json (verdicts of the frozen run, for tools/regress.py), formal_numbers.json
