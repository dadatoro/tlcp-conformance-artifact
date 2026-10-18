# Benchmark samples

* `*.pcap` + `ground_truth.json` - the frozen 96-session benchmark (60 real handshakes between
  implementations, 26 derived by byte injection, 10 synthetic). All traffic was produced by the authors
  between self-built endpoints using the TEST-ONLY PKI below; no third-party or real-site traffic is
  included. IP addresses inside the pcaps and `ground_truth.json` (10.0.0.0/8, 172.28.0.0/16) are
  synthetic or Docker-bridge addresses. These files are hashed into the benchmark fingerprint
  (`dff26137...`) and are left byte-identical; `ground_truth.json` descriptions are in Chinese.
* `pki*/`, `_raw_*/*/pki/` - TEST-ONLY keys and certificates (see `TEST_ONLY.txt` in each folder).
* `_raw_tlcp/`, `_raw_rfc8998/`, `_raw_msverify/`, `_raw_gotlcp/` - raw captures, logs and keylogs from
  which the derived samples were built; `_raw_msverify/` is the input of `tools/msverify/test_msverify.py`.
  Home-directory paths in logs were rewritten to `/home/user`.
* `_raw_cve57826/` - the two certificate chains for the CVE-2026-57826 differential (README there).
* `pki_trust/` - trust anchors, local CRLs and a URL map so that path/revocation checks run offline;
  `analyze_dir(samples/)` uses it automatically and disables network fetching.
