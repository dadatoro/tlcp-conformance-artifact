# tools/

| Path | Category | Purpose |
|---|---|---|
| `msverify/` | A | participatory verification (Section 5) |
| `export_souffle.py` | A | export facts/rules to Souffle and compare tuple-by-tuple (dual engine) |
| `verify.py` | B | release gates (T1-T30); issues `out/selftest_certificate.json` only if 0 gates fail |
| `regress.py` | B | output regression against `out/regress_baseline.json` |
| `mutation_score.py`, `mutation_gates.py`, `mutation_triage.py` | B | criterion mutation score (RQ3) |
| `ablation.py` | B | ablations A1-A4 (RQ3) |
| `freeze_numbers.py` | B | collects `out/paper_numbers.json` (`--perf` adds timing) |
| `collect_*.py`, `cve_controls_summary.py` | B | summaries used by the freeze (RQ4 etc.) |
| `formal/` | B | Z3 mutual-exclusion (`z3_rules.py`) and completeness (`z3_complete.py`) proofs; FD premises (`fd_assumptions.py`) |
| `audit/audit_check.py` | B | auditable probing manifest check (Suppl. C) |
| `gen_*.py`, `remote/` | B | sample generators and the capture scripts used to produce the benchmark |
| `test_pki.py`, `test_tlsticket.py`, `inspect_tlcp_cke.py` | B | unit tests / inspection helpers |
| `gmssl_keylog_patch/`, `gotlcp_keylog_patch/` | B | client-side secret export patches (diffs against pinned upstream) |
| `hello_profile/` | B | strict/GM/T 0024 ClientHello profile switch for the inspector's client |
| `c1_probe/` | B | C1 point-check probe (Section 7) |
| `padding_oracle/` | C | padding-check distinguisher (Section 6) - detection only |
| `verify_sm2_kreuse.py` | C | SM2 nonce-reuse: (r-e) mod n bucketing detector; `recover_d()` runs only on a synthetic key generated in the script |
| `msverify/tlskdf.py`, `msverify/tls_ms_verify.py` | A | participatory verification for TLS 1.2 (incl. EMS, EtM) and TLS 1.3 (incl. HRR); RFC 8448 vectors |
| `pms_probe/` | A | malformed pre-master secret probe (Section 5.4): inspector-client hook `pmsinject.go`, `apply_pms.py` (also builds the `vercheck` / `nolencheck` GoTLCP controls), judge `judge_pms.py` |
| `padding_oracle/classify_random.py` | B | offline three-way split (full / length-only / invalid padding) of random probing samples (Section 6.2) |
| `h2c/` | B | RFC 9380 hash-to-curve, all 20 suites plus a custom SM2 suite (Z = -9); official vectors in `vectors/` |
| `point_probe/` | B | point-validation probe for TLS ECDHE groups on other curves (sandbox results in `out/point_probe/`) |
| `weakkey/`, `test_weakscalar_pipeline.py`, `gen_weakkey_bench_samples.py` | B | small-scalar private-key scanner and samples (G30/G31) |
| `envcheck/detcheck.py`, `memcheck.py`, `armcheck.py` | B | determinism and crash-rate checks of the analysis on the host (AF3 "Host instability") |
| `kreuse/` | C | SM2 and ECDSA nonce-reuse detectors with synthetic samples; recovery only on keys the scripts generate |

Most docstrings and console messages are in Chinese; CLI usage lines are given in each tool's header.
