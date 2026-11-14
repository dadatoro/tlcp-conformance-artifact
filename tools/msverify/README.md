# Participatory verification (Section 5) - category A

`tlcp_ms_verify.py` re-derives the TLCP master secret from a capture and closes the loop with the
target's Finished messages:

    python3 tools/msverify/tlcp_ms_verify.py CAP.pcap --port PORT [--key senc.key [--pass PW]] \
        [--keylog keylog.txt] [--json out.json] [-v]

Chain A (ECC suites, needs the server encryption key - lab/self-built targets): SM2Cipher in
ClientKeyExchange -> pure-Python SM2 decryption with C3 check -> PMS -> PRF -> master secret.
Chain B (optional): keylog exported by the inspector's own client. Closure: expand key_block, decrypt
both Finished records, the MAC/GCM tag must verify and verify_data must equal
PRF(ms, "client/server finished", SM3(handshake))[0..11]. ECDHE: PMS cannot be derived offline
(forward secrecy), so only the keylog value is checked by closure.

Pure-Python primitives: `sm2pure.py`, `sm3pure.py`, `sm4pure.py`, `tlcpkdf.py`, standard vectors in
`std_vectors.py`. Tests: `test_cryptopure.py` (no external deps), `test_msverify.py` (needs `gmssl` pip
package; runs over `samples/_raw_msverify/`). `remote/` = keylog-exporting peers used in the lab.
Example (no network, ~1 s):

    python3 tools/msverify/tlcp_ms_verify.py samples/_raw_msverify/ts_ts_ecc_sm2_sm4_cbc_sm3/ts_ts_ecc_sm2_sm4_cbc_sm3.pcap \
        --port 15101 --key samples/_raw_msverify/ts_ts_ecc_sm2_sm4_cbc_sm3/pki/senc.key \
        --keylog samples/_raw_msverify/ts_ts_ecc_sm2_sm4_cbc_sm3/server_keylog.txt
    # -> VERIFIED_INDEPENDENT_KEYLOG_MATCH
