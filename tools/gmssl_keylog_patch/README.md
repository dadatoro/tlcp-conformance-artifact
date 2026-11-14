# GmSSL 3.1.1 TLCP keylog patch (category B)

* `gmssl-3.1.1-tlcp-keylog.patch` - diff against upstream `gmssl-3.1.1.tar.gz`
  (sha256 `23ed2ce7...4c134dd5263`), `patch -p1`; 3 files, 31 lines. Adds a keylog callback to the
  TLCP handshake that emits NSS `CLIENT_RANDOM <client_random> <master_secret>` lines (TLCP only).
* `test_server.c` - minimal TLCP server using the callback; the client counterpart is
  `tools/msverify/remote/gmssl_keylog_client.c`.

Validated value-by-value with `tools/msverify/tlcp_ms_verify.py` (independent derivation from pcap +
encryption key, closed by both Finished messages, then byte comparison with the keylog) on the
`samples/_raw_msverify/{gm_srv_ts_cli,gm_srv_gm_cli,ts_srv_gm_cli}` cases. GmSSL 3.1.1 implements only
ECC_SM4_CBC_SM3, so there are no GCM/ECDHE cases.

Notes: the patch adds fields to public structs (`TLS_CTX`, `TLS_CONNECT`), so programs must be rebuilt
against the new headers; the callback fires before the peer's Finished is checked; the lab target image
uses the **unmodified** library by default (`GMSSL_KEYLOG=0`). GmSSL is Apache-2.0.
