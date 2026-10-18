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

Most docstrings and console messages are in Chinese; CLI usage lines are given in each tool's header.
