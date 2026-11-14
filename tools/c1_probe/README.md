# C1 point-check probe (Section 7)

Checks whether a TLCP server performs step B1 of GB/T 32918.4 §7.1 (verify that C1 of the SM2
ciphertext in ClientKeyExchange lies on the curve). The probe places the off-curve point (x0, 0),
x0 = SM3("CRYPTOIMPL-C1-ORDER2"), in C1; a completed handshake proves B1 was not performed (Prop. 2).

* `order2_check.py` - independent arithmetic (no SM2 library): curve self-test, n prime => no order-2
  point on E, (x0,0) on the twist-like curve E' with order 2, d*P in {P, O}, and the expected KDF/C2/C3.
  `python3 order2_check.py [d_hex] [pms_hex]`, exit 0 = all assertions hold.
* `c1inject.go` + `apply_c1.py` - client-side hook for GoTLCP that substitutes C1 (modes
  `offcurve` = y-coordinate LSB flipped, `order2` / `order2e` = (x0, 0) with C2/C3 built assuming d odd / even); `gotlcp_c1_client.go` - the probing client; `c1dbg.go` - library-level
  check of the gmsm decryption path. These files are byte-pinned by sha256 in
  `docker/tlcp-lab/targets/gotlcp/Dockerfile` and therefore left unmodified (comments in Chinese).
* Lab driver: `docker/tlcp-lab/harness/c1.sh` -> `docker/tlcp-lab/out/c1/summary.json`.
