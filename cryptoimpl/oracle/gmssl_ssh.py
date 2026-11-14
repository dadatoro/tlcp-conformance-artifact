"""gmssl_ssh — 经 SSH 调用 Kali VM 上编译的 GmSSL 3.1.1 的验签后端。

用什么验、怎么判定
------------------
`gmssl certverify -in <leaf.pem> -cacert <issuer.pem> -sm2_id 1234567812345678`。
**显式传 `-sm2_id`，不依赖其"不传时用默认值"的行为**——虽然 2026-09-28
实测过 GmSSL 的默认值确实是 `1234567812345678`（`certverify -help` 文档也
写明了这一点），但同一天在 openHiTLS 上踩到"不传 ID 参数时默认值与其他
两库不同、结果整体判反"的坑之后，这条纪律改成"绝不依赖任何后端的隐式
默认值，能显式传的都显式传"，即使当前这个后端的默认值经查证是对的。

GmSSL 的失败输出不是 Tongsuo 那种 `error <N> at <depth> depth` 数字码，
是一份函数调用栈式的错误轨迹（GmSSL 自己的错误处理风格）。判定方法：

* `rc == 0` 且输出含 "Verification success" → VALID。
* `rc != 0` 且轨迹里出现 `sm2_verify_finish(` 或 `sm2_do_verify(`
  ——说明失败发生在 SM2 验签这一步内部 → INVALID。
* 其它 `rc != 0`（比如 "load CA certificate failure"，chain 都没建起来，
  根本没走到验签那步）→ INDETERMINATE，不当作签名判定。

已用真实样本核实（2026-09-28）：真实链 VALID；篡改签名/gs08/gs08b 均在
轨迹里出现 `sm2_verify_finish(` → INVALID；配不相关 issuer 报
"load CA certificate failure"（无 sm2_verify 轨迹）→ INDETERMINATE。
三个后端（Tongsuo/GmSSL/openHiTLS，配 openHiTLS 正确 `-userid` 后）
对同一组样本判定完全一致——这正是"自洽互验"要验的东西。

CSR 自签名验证：这版 GmSSL CLI 没有直接暴露"验 CSR 自签名"的子命令
（`reqparse` 只解析不验证），要做只能自己摆弄 `sm2verify` 配裸字节，
本期不做，`verify_csr_signature` 老实返回 INDETERMINATE。
"""
from __future__ import annotations

import os
import time

from ._ssh_transport import SSHTransport, pem
from .base import OracleResult, SignatureVerifyOracle, Verdict
from .tongsuo_ssh import SM2_DEFAULT_USERID, _b64  # 同一个假设 ID，同一个 b64 小工具


class GmSSLSSHOracle(SignatureVerifyOracle):
    def __init__(
        self,
        host: str,
        *,
        user: str = "tester",
        key: str = "",
        prefix: str = "~/opt/gmssl-3.1.1",
        version_label: str = "3.1.1",
        sm2_id: str = SM2_DEFAULT_USERID,
        connect_timeout: int = 10,
        call_timeout: int = 30,
        availability_ttl: float = 60.0,
    ) -> None:
        self.prefix = prefix
        self.sm2_id = sm2_id
        self.name = f"gmssl-ssh:{version_label}"
        self.call_timeout = call_timeout
        self.availability_ttl = availability_ttl
        self._t = SSHTransport(host, user=user, key=key, connect_timeout=connect_timeout)
        self._avail_cache: tuple[float, bool] | None = None

    def _env(self) -> str:
        return f"export LD_LIBRARY_PATH={self.prefix}/lib\n"

    def available(self) -> bool:
        now = time.monotonic()
        if self._avail_cache is not None:
            ts, ok = self._avail_cache
            if now - ts < self.availability_ttl:
                return ok
        rc, out = self._t.run_bash(
            self._env() + f"test -x {self.prefix}/bin/gmssl && {self.prefix}/bin/gmssl version\n",
            self._t.connect_timeout + 5)
        ok = rc == 0 and "GmSSL" in out
        self._avail_cache = (now, ok)
        return ok

    def verify_cert_signature(self, leaf_der: bytes, issuer_der: bytes) -> OracleResult:
        if not self.available():
            return OracleResult(Verdict.UNAVAILABLE, self.name,
                                 detail="SSH 探测失败或远端无 GmSSL")
        leaf_b64 = _b64(pem(leaf_der))
        issuer_b64 = _b64(pem(issuer_der))
        script = (
            self._env() +
            "set -u\nD=$(mktemp -d)\n"
            f"echo {leaf_b64} | base64 -d > \"$D/leaf.pem\"\n"
            f"echo {issuer_b64} | base64 -d > \"$D/issuer.pem\"\n"
            f"{self.prefix}/bin/gmssl certverify -in \"$D/leaf.pem\" "
            f"-cacert \"$D/issuer.pem\" -sm2_id {self.sm2_id}\n"
            "RC=$?\nrm -rf \"$D\"\nexit $RC\n"
        )
        rc, out = self._t.run_bash(script, self.call_timeout)
        if rc == 255:
            return OracleResult(Verdict.UNAVAILABLE, self.name, detail=out)
        if rc == 0 and "Verification success" in out:
            return OracleResult(Verdict.VALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_id)
        if "sm2_verify_finish(" in out or "sm2_do_verify(" in out:
            return OracleResult(Verdict.INVALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_id)
        return OracleResult(Verdict.INDETERMINATE, self.name, detail=out)

    def verify_csr_signature(self, csr_der: bytes) -> OracleResult:
        return OracleResult(
            Verdict.INDETERMINATE, self.name,
            detail="GmSSL 3.1.1 CLI 未暴露 CSR 自签名验证子命令（reqparse 只解析不验证），"
                   "本期未实现，需要用 sm2verify 摆弄裸字节才能做")


def make_from_env(version_label: str = "3.1.1",
                   prefix: str | None = None) -> GmSSLSSHOracle | None:
    host = os.environ.get("CRYPTOIMPL_ORACLE_GMSSL_HOST")
    if not host:
        return None
    return GmSSLSSHOracle(
        host=host,
        user=os.environ.get("CRYPTOIMPL_ORACLE_GMSSL_USER", "tester"),
        key=os.environ.get("CRYPTOIMPL_ORACLE_GMSSL_KEY", ""),
        prefix=prefix or os.environ.get("CRYPTOIMPL_ORACLE_GMSSL_PREFIX",
                                         "~/opt/gmssl-3.1.1"),
        version_label=version_label,
    )
