# Padding-check criterion (Section 6) - category C, detection only

Tests GB/T 38636-2020 §6.3.3.4.3 ("the receiver shall check the padding and send `bad_record_mac`
on error"). Two levels: Level 1 = clause conformance (every malformed record must draw fatal
`bad_record_mac`); Level 2 = distinguishability (do different malformed-record types draw different
observable responses?).

**Intentionally not implemented:** any byte-by-byte plaintext recovery or decryption of third-party
traffic. The tools only *send* malformed records to a self-built or authorized target and *classify* the
target's response. Decrypting the (encrypted) alert uses the inspector's own client secrets (keylog) or,
in the lab only, the server key of a self-built target (`extract_master_secret.py`).

* `relay.py` - transparent TCP relay; after ChangeCipherSpec it randomizes the body of the first
  client ApplicationData record (header and explicit IV kept). One perturbation per connection.
* `batch_probe.py` - drives N independent trials (fresh relay + client per trial).
* `multi_flow.py` - splits a multi-connection pcap into flows (four-tuple + SYN incarnation).
* `analyze_batch.py` - offline: derives record keys from the keylog, decrypts server responses after
  CCS, classifies alerts, self-checks each MAC, gives Level 1/Level 2.
* `summarize_multi.py` - aggregates per-configuration verdicts with a Clopper-Pearson 95% upper bound (`positive_control/results/multi_impl_summary.json`).
* `craft/` - deterministic cases (`mac`, `padcontent`, `padlen`, `padmac`, `maxpad`, `none`):
  `pocraft.go` + `apply_pocraft.py` add a client-side hook to GoTLCP, `judge_craft.py` judges
  (`python3 judge_craft.py <result-dir> <config> <R> <summary.json>`). `tls12_*` = TLS 1.2 variant for RQ4.
* `positive_control/` - single-difference positive control: `apply_fault.py` makes GoTLCP report
  `decryption_failed` on bad padding (a separate source copy, never the image under test).
  `results/` keeps verdict JSON and build notes; the 6-9 MB pcaps and keylogs are omitted (regenerate
  with `docker/tlcp-lab/harness/po_multi.sh`).
* Tests: `python3 test_padding_oracle_tools.py` (7/7), `test_suites.py`.
