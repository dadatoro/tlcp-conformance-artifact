# MANIFEST

Total: about 33 MB on disk, about 2 140 files (rebuilt 2026-11-14 from the freeze of record of 2026-11-05, plus the 2026-11-05 retest of
Tongsuo 8.5.0 / GmSSL 3.2.0; the 2026-10-18 version corresponded to the first submission; on 2026-12-15 the supplements in `paper/supplementary/` were
replaced by the versions submitted to the *Journal of Computer Security*).
Largest single file: `paper/supplementary/additional_file_2_evidence_graphs.pdf` (1.8 MB). Categories follow the open-source scope decision:
A = decision chain (must open), B = calibration and reproduction (recommended), C = dual-use, detection only,
P = paper material, R = repository/meta files.

## Tree (sizes are apparent sizes)

| Path | Size | Files | Cat. | Content |
|---|---:|---:|:-:|---|
| `README.md`, `MANIFEST.md`, `ANONYMIZATION_REPORT.md` | ~30K | 3 | R | documentation |
| `anon_check.sh`, `.gitignore`, `.gitattributes`, `.dockerignore` | ~4K | 4 | R | residual-identifier scan; git/docker hygiene |
| `run_demo.py` | 8.5K | 1 | A | one-command analysis, power-on self-test, report |
| `cryptoimpl/` | ~380K | 30 | A | pcapio, tlsparse, certder, facts, absence, eccurve (SM2, P-256/384/521, secp256k1, X25519/X448), weakscalar, layout, hssig, tlsticket, datalog, analyze, ontology, selftest, report, kg |
| `cryptoimpl/oracle/` | 38K | 7 | A | signature back-end adapters (Tongsuo, GmSSL, openHiTLS; local or SSH via env vars) |
| `cryptoimpl/pki/` | 42K | 6 | A | path validation, revocation, trust, signature verification |
| `rules/` | 145K | 5 | A | `rules.dl`, `pki.dl`, `gm.dl`, `global.dl`, `rule_meta.json` (criteria files) |
| `ontology/` | 112K | 2 | A | ontology v3.3, clause library (shortened quotations, see README section 6) |
| `data/params.json` | 84K | 1 | A | closed parameter registry (criteria file) |
| `out/` | 1.1M | 15 | B | `regress_baseline.json` (all verdict tuples of the frozen tree, for `tools/regress.py --check`), `formal_numbers.json`, `formal/` (Z3 results), `hidden_negation.json`, `point_probe/` (sandbox point probe), `selftest_certificate.json` (frozen credential) |
| `tools/msverify/` | ~150K | 20 | A | participatory verification (TLCP, and TLS 1.2/1.3 via `tlskdf.py`, `tls_ms_verify.py`), pure-Python SM2/SM3/SM4/KDF, keylog peers |
| `tools/pms_probe/` | 28K | 4 | A | malformed pre-master secret probe: client hook, patch tool, judge, tests |
| `tools/h2c/`, `tools/point_probe/` | 432K | 41 | B | RFC 9380 hash-to-curve (all suites + SM2 suite, official vectors); sandbox point-validation probe |
| `tools/weakkey/`, `tools/envcheck/` | 204K | 21 | B | small-scalar key scanner and samples (G30/G31 context); determinism / crash-rate checks |
| `tools/export_souffle.py` | 14K | 1 | A | dual-engine export and comparison |
| `tools/verify.py`, `regress.py`, `mutation_*.py`, `ablation.py`, `freeze_numbers.py`, `collect_*.py`, `cve_controls_summary.py` | ~250K | 10 | B | gates, regression, mutation score, ablation, freezing |
| `tools/gen_*.py`, `tools/remote/` | ~240K | 20 | B | sample generators and capture scripts |
| `tools/formal/`, `tools/audit/`, `tools/test_*.py`, `inspect_tlcp_cke.py` | ~55K | 7 | B | Z3 proofs, probe-manifest audit, unit tests |
| `tools/hello_profile/`, `tools/c1_probe/` | 37K | 8 | B | inspector-client hooks for Hello profile and C1 probe |
| `tools/gmssl_keylog_patch/`, `tools/gotlcp_keylog_patch/` | 26K | 6 | B | client-side keylog patches as unified diffs |
| `tools/padding_oracle/` | 107K | 29 | C | padding-check distinguisher and judging (no plaintext recovery) |
| `tools/verify_sm2_kreuse.py`, `tools/kreuse/` | 225K | 32 | C | SM2 (r-e) and ECDSA nonce-reuse bucketing detectors with synthetic samples; recovery only on keys the scripts generate |
| `samples/*.pcap`, `ground_truth.json` | ~0.7M | 105 | B | frozen benchmark, 104 sessions (fingerprint `ef2364a6...`) |
| `samples/pki*/` | 293K | 261 | B | TEST-ONLY PKI |
| `samples/_raw_*/` | 3.9M | ~590 | B | raw lab captures, logs, keylogs, TEST-ONLY PKI per case; `_raw_msverify_tls/` (7 loopback OpenSSL TLS 1.2/1.3 handshakes, one-time keys) |
| `docker/tlcp-lab/` (compose, versions.lock, fetch_vendor.sh, build_lab.sh, harness/, targets/, reference/, pki/) | ~224K | 41 | B | lab build files |
| `docker/tlcp-lab/vendor/` | 15K | 4 | B | our patches + `SHA256SUMS` only |
| `docker/tlcp-lab/out/` | 11M | 464 | B | frozen outputs: freeze (2026-11-05, with logs, ablation shards, determinism checks, `signal_retries.txt`), c1, po_craft, po_multi (summaries, `classify_random_20261102/`), po_gmssl_window (10 s / 30 s), pms_probe (captures, client key logs, `sandbox_rejudge/`), po_cve, cve_controls, msverify, oracle, smoke, audit |
| `docker/tlcp-lab/retest_20261105/`, `out_retest_20261105/`, `compose.retest.yaml`, `targets/gmssl320/` | 4.6M | 355 | B | retest of Tongsuo 8.5.0 / GmSSL 3.2.0 outside the freeze: scripts (Chinese README) and all results; PMS verdicts from `pms_probe/sandbox_rejudge/` |
| `paper/supplementary/` | ~5.1M | 18 | P | Additional files 1-6 as submitted to the *Journal of Computer Security* (PDF + LaTeX, comments removed) and `assets/` |
| `paper/evidence_graphs/` | 1.7M | 20 | P | evidence graphs (dot/svg/pdf/html), generator scripts, `proofs.json` (re-extracted 2026-11-13 under criteria `b0dc4f59...`) |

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
| `docker/tlcp-lab/out/pms_probe/senc.key` | <1K | lab PKI key; the published judge results do not need it |
| `tools/release_check.py`, `tools/container_souffle.py`, `tools/gen_auto_matrix.py`, `tools/remote/measure/` (except `tcp_record_relay.py`), `tools/pms_probe/README.md`, `samples/_raw_tlcp/README.md`, `tools/envcheck/*.md` and logs | ~60K | internal hygiene / UI / automotive / measurement helpers; Chinese notes |
| `docker/tlcp-lab/out/freeze_2026*` other than the freeze of record, `out/freeze_2026110*_r4`, `_r5` | ~20M | superseded or aborted freezes (listed in AF3) |
