# CVE-2026-57826 differential: test certificate chains (ECDSA P-256, 30-day validity, TEST ONLY)

Used only in the self-built lab to compare openHiTLS 0.3.2 / 0.3.3. Private keys are not included.

| File | Content |
|---|---|
| root.crt | v3 self-signed root, basicConstraints critical CA:TRUE, keyUsage keyCertSign/cRLSign |
| inter.crt | **v1** intermediate CA (no extensions), signed by root |
| leaf.crt | v3 leaf (CA:FALSE), signed by the v1 intermediate |
| inter3.crt / leaf3.crt | control: same intermediate key issued as v3 + CA:TRUE, leaf signed by it |
| ca_v1inter.pem / ca_v3inter.pem | root + v1 / v3 intermediate, for `hitls verify -CAfile` |
| ext.cnf | extension config used at generation |

Recorded results (2026-10-02, `hitls verify -nokeyusage -verbose -CAfile ...` in Docker):

| Validator | v1-intermediate chain | v3-intermediate chain |
|---|---|---|
| openHiTLS 0.3.2 | `OK`, exit 0 (**CVE behaviour: accept**) | `OK` |
| openHiTLS 0.3.3 | `verification failed, errCode = 67108902`, exit 28 | `OK` |
| this work, C14 | invalid (issuer_not_ca) | valid |
| OpenSSL 3.0.2 | error 79 (invalid CA certificate) | OK |

67108902 = 0x04000026 = `HITLS_X509_ERR_VFY_INTERCA_INVALID_VERSION` (from 0.3.3 `include/pki/hitls_pki_errno.h`),
i.e. the check added by the fix. The certificates expire 30 days after generation; regenerate before re-running,
otherwise the time check fails first and results are not comparable.
