# _raw_msverify_tls —— msverify TLS 1.2/1.3 路径的真实握手样本（2026-11-03）

由 `tools/gen_tls_msverify_samples.py` 在沙箱里用本机 OpenSSL 3.0.2 的 s_server/s_client 经 TCP 中继录流合成。
每个目录：`<tag>.pcap`、`client_keylog.txt`（s_client -keylogfile）、`server.crt`、`server.key`。

**server.key 是生成时现签的一次性自签名测试私钥**，只为让 TLS 1.2 RSA 路径能做独立推导（S2b 双来源比对）。
它不保护任何真实系统。但与 `docker/tlcp-lab/out/pms_probe/senc.key` 同一处置：**打包匿名仓库时排除全部 `*.key`**，
测试在缺私钥时自动退化为只走 keylog 链（tls_ms_verify 的 `--key` 可选）。

不进基准 `samples/`，不进 benchmark_fingerprint。
