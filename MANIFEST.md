# MANIFEST

Total: about 13 MB on disk, 1 310 files (rebuilt 2026-10-17 from the freeze of record; 2026-10-18: upload guide removed for the public mirror).
Largest single file: `paper/supplementary/additional_file_2_evidence_graphs.pdf` (1.8 MB). Categories follow the open-source scope decision:
A = decision chain (must open), B = calibration and reproduction (recommended), C = dual-use, detection only,
P = paper material, R = repository/meta files.

## Tree (sizes are apparent sizes)

| Path | Size | Files | Cat. | Content |
|---|---:|---:|:-:|---|
| `README.md`, `MANIFEST.md`, `ANONYMIZATION_REPORT.md` | ~30K | 3 | R | documentation |
| `anon_check.sh`, `.gitignore`, `.gitattributes`, `.dockerignore` | ~4K | 4 | R | residual-identifier scan; git/docker hygiene |
| `run_demo.py` | 8.5K | 1 | A | one-command analysis, power-on self-test, report |
| `cryptoimpl/` | 369K | 29 | A | pcapio, tlsparse, certder, facts, absence, eccurve, layout, hssig, tlsticket, datalog, analyze, ontology, selftest, report, kg |
| `cryptoimpl/oracle/` | 38K | 7 | A | signature back-end adapters (Tongsuo, GmSSL, openHiTLS; local or SSH via env vars) |
| `cryptoimpl/pki/` | 42K | 6 | A | path validation, revocation, trust, signature verification |
| `rules/` | 145K | 5 | A | `rules.dl`, `pki.dl`, `gm.dl`, `global.dl`, `rule_meta.json` (criteria files) |
| `ontology/` | 112K | 2 | A | ontology v3.3, clause library (shortened quotations, see README section 6) |
| `data/params.json` | 84K | 1 | A | closed parameter registry (criteria file) |
| `out/` | 190K | 3 | B | `regress_baseline.json` (all verdict tuples of the frozen run, for `tools/regress.py --check`), `formal_numbers.json`, `selftest_certificate.json` (frozen credential) |
| `tools/msverify/` | 115K | 15 | A | participatory verification, pure-Python SM2/SM3/SM4/KDF, keylog peers |
| `tools/export_souffle.py` | 14K | 1 | A | dual-engine export and comparison |
| `tools/verify.py`, `regress.py`, `mutation_*.py`, `ablation.py`, `freeze_numbers.py`, `collect_*.py`, `cve_controls_summary.py` | ~250K | 10 | B | gates, regression, mutation score, ablation, freezing |
| `tools/gen_*.py`, `tools/remote/` | ~240K | 20 | B | sample generators and capture scripts |
| `tools/formal/`, `tools/audit/`, `tools/test_*.py`, `inspect_tlcp_cke.py` | ~55K | 7 | B | Z3 proofs, probe-manifest audit, unit tests |
| `tools/hello_profile/`, `tools/c1_probe/` | 37K | 8 | B | inspector-client hooks for Hello profile and C1 probe |
| `tools/gmssl_keylog_patch/`, `tools/gotlcp_keylog_patch/` | 26K | 6 | B | client-side keylog patches as unified diffs |
| `tools/padding_oracle/` | 107K | 29 | C | padding-check distinguisher and judging (no plaintext recovery) |
| `tools/verify_sm2_kreuse.py` | 4.5K | 1 | C | (r-e) bucketing detector; `recover_d()` on a synthetic key only |
| `samples/*.pcap`, `ground_truth.json` | ~0.6M | 98 | B | frozen benchmark (fingerprint `dff26137...`) |
| `samples/pki*/` | 293K | 261 | B | TEST-ONLY PKI |
| `samples/_raw_*/` | 1.9M | 552 | B | raw lab captures, logs, keylogs, TEST-ONLY PKI per case |
| `docker/tlcp-lab/` (compose, versions.lock, fetch_vendor.sh, build_lab.sh, harness/, targets/, reference/, pki/) | ~224K | 41 | B | lab build files |
| `docker/tlcp-lab/vendor/` | 15K | 4 | B | our patches + `SHA256SUMS` only |
| `docker/tlcp-lab/out/` | 680K | 172 | B | frozen outputs: freeze, c1, po_craft, po_multi (summaries), po_gmssl_window (10 s / 30 s), po_cve, cve_controls, msverify, oracle, smoke, audit |
| `paper/supplementary/` | 4.7M | 18 | P | Additional files 1-6 (PDF + LaTeX, comments removed; recompiled text identical to the submitted PDFs) and `assets/` |
| `paper/evidence_graphs/` | 1.7M | 20 | P | evidence graphs (dot/svg/pdf/html), generator scripts, `proofs.json` |

## Excluded from the source tree, with reasons

| Item | Size | Reason |
|---|---:|---|
| `docker/tlcp-lab/vendor/*.tgz, *.tar.*, *.deb` | ~203 MB | third-party upstream sources; fetched and verified by `fetch_vendor.sh` |
| `docker/tlcp-lab/vendor/gnutls-3.6.14.tar.xz.partial-truncated` | 2.7 MB | interrupted download, never used |
| `tools/gotlcp_keylog_patch/` full source tree, `gotlcp_modified.tar.gz`, `gotlcp_test_server` binary | 9.5 MB | replaced by the unified diff; contained an internal tool file |
| `tools/padding_oracle/positive_control/results/*.pcap`, `*_keylog.txt`; `docker/tlcp-lab/out/po_multi/*.pcap`, `*_keylog.txt` | ~95 MB | regenerable lab captures; verdict JSON kept |
| `tools/padding_oracle/craft/bin/` | 6.5 MB | prebuilt binary; rebuilt by the Dockerfile |
| `automotive/` | 82K | mapping onto an unpublished draft standard (category D); makes gate T20 fail (README section 5) |
| `desktop/`, `backend/`, `run_ui.py`, `tools/ui_shot.py`, `docs/screenshots/` | ~1.9 MB | UI, not on the decision chain |
| `docs/*.md`, per-tool Chinese READMEs, `tools/c1_probe/LAB*.md`, `tools/audit/探测清单格式.md`, `tools/envcheck/` | ~0.1 MB | internal notes (Chinese, lab-specific); replaced by English READMEs where needed |
| `tools/mk_target_list_tranco.py`, `resolve_targets.py`, `ct_sm2_lookup.py`, `mk_run_record.py`, `tools/remote/measure/` | ~40K | real-site measurement helpers (category D context), not used by the paper |
| `tools/gen_auto_matrix.py`, `tools/test_atc_sync_mutations.py`, `out/ATC_*.xlsx` | ~40K | automotive |
| `tools/release_check.py` | 8K | internal release hygiene check, superseded by `anon_check.sh` |
| `docker/tlcp-lab/run_lab.ps1`, `迁移对账记录_2026-09-30.md` | 15K | lab-specific paths, host address and sandbox notes; replaced by `build_lab.sh` |
| `docker/tlcp-lab/out/freeze_2026*` (except the one ablation file cited by RQ4), `_archive*`, `freeze_20260930_baseline` | ~1.6 MB | superseded freezes |
| `out/` (findings, report, kg, mutation*, souffle, regress_baseline_pre*, paper_numbers copy) | ~9 MB | generated or superseded; frozen copies live in `docker/tlcp-lab/out/freeze/` |
| `_archive/`, `data/_archive/`, `samples/_archive/`, `*.bak`, `__pycache__/` | ~18 MB | development history |
| `README.md` (old, Chinese), `标准文档卡点分析.md` | 25K | internal |
| `supplementary_h_recommendations.tex`, `*.bak_20261005`, LaTeX aux/log files, main paper sources | - | not requested / internal |
| SSH credentials, M02 key map, real-site pcaps | - | never part of the source tree; category D |
