"""openhitls_ssh — 经 SSH 调用 Kali VM 上编译的 openHiTLS 0.4.0 的验签后端。

⚠ 本文件的存在理由本身就是一条实测教训，先讲清楚再讲实现
------------------------------------------------------------
2026-09-28 实测：`hitls verify -CAfile <issuer> <leaf>` **不显式传 `-userid`
时**，用真实（Tongsuo/GmSSL 都判 VALID 的）证书链会判 **INVALID**
（`errCode = 67108892` = `HITLS_X509_ERR_VFY_CERT_SIGN_FAIL`），而已知
签名早已失效的 gs08/gs08b 样本反而判 **OK**——与另外两个后端的结果
**完全相反**。原因：openHiTLS 在没有显式指定时使用的 SM2 用户 ID 默认值
与 GM/T 0009-2012 的 `1234567812345678`（Tongsuo/GmSSL 的默认值）不同，
且它的 `-help` 不像 GmSSL 那样把默认值写出来，容易被当成"这个库不用管
ID"而漏掉。**这正是本项目决定做"多后端自洽互验"要抓的那类问题**：
单独跑 openHiTLS、不做交叉对比的话，这个方向相反的错误判定会被当成
正常结果收下——不是"程序跑挂了"那种容易发现的失败，是"跑得很正常、
答案是反的"那种。

**因此本后端的实现纪律是：`verify_cert_signature`/`verify_csr_signature`
一律显式传 `-userid`/`-userid`，且默认值取 `SM2_DEFAULT_USERID`
（跟 Tongsuo/GmSSL 对齐），绝不留给 openHiTLS 自己的隐式默认。**

判定方法
--------
`hitls verify` 的错误码是数字枚举（`include/pki/hitls_pki_errno.h`），
比 GmSSL 的函数调用栈好解析：

* `rc == 0` → VALID。
* `rc != 0` 且 `errCode == 67108892`（`0x0400001C`，
  `HITLS_X509_ERR_VFY_CERT_SIGN_FAIL`）→ INVALID。
* 其它 errCode（比如 67108911 = `0x0400002F`
  `VFY_ISSUE_CERT_NOT_FOUND_LOCALLY`，对应 issuer 配错）→ INDETERMINATE。

已用真实样本核实（配上正确 `-userid` 之后）：真实链 VALID；篡改签名/
gs08/gs08b 均 INVALID（errCode 67108892）；配不相关 issuer INDETERMINATE
（errCode 67108911）——与 Tongsuo、GmSSL 三方一致。CSR 自验证同理，用
`hitls req -verify -noout -userid <id> -in <csr>`，真实 CSR 报
"verify ok."，篡改后报 "verify failure, errCode = ..."。
"""
from __future__ import annotations

import os
import re
import time

from ._ssh_transport import SSHTransport, pem
from .base import OracleResult, SignatureVerifyOracle, Verdict
from .tongsuo_ssh import SM2_DEFAULT_USERID, _b64

_ERRCODE_RE = re.compile(r"errCode\s*=\s*(\d+)")
HITLS_X509_ERR_VFY_CERT_SIGN_FAIL = 0x0400001C  # 67108892


class OpenHiTLSSSHOracle(SignatureVerifyOracle):
    def __init__(
        self,
        host: str,
        *,
        user: str = "tester",
        key: str = "",
        prefix: str = "~/opt/openhitls",
        version_label: str = "0.4.0",
        sm2_userid: str = SM2_DEFAULT_USERID,
        connect_timeout: int = 10,
        call_timeout: int = 30,
        availability_ttl: float = 60.0,
    ) -> None:
        self.prefix = prefix
        self.sm2_userid = sm2_userid
        self.name = f"openhitls-ssh:{version_label}"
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
            self._env() + f"test -x {self.prefix}/bin/hitls && {self.prefix}/bin/hitls version\n",
            self._t.connect_timeout + 5)
        ok = rc == 0 and "openHiTLS" in out
        self._avail_cache = (now, ok)
        return ok

    def verify_cert_signature(self, leaf_der: bytes, issuer_der: bytes) -> OracleResult:
        if not self.available():
            return OracleResult(Verdict.UNAVAILABLE, self.name,
                                 detail="SSH 探测失败或远端无 openHiTLS")
        leaf_b64 = _b64(pem(leaf_der))
        issuer_b64 = _b64(pem(issuer_der))
        script = (
            self._env() +
            "set -u\nD=$(mktemp -d)\n"
            f"echo {leaf_b64} | base64 -d > \"$D/leaf.pem\"\n"
            f"echo {issuer_b64} | base64 -d > \"$D/issuer.pem\"\n"
            f"{self.prefix}/bin/hitls verify -userid {self.sm2_userid} "
            "-CAfile \"$D/issuer.pem\" \"$D/leaf.pem\"\n"
            "RC=$?\nrm -rf \"$D\"\nexit $RC\n"
        )
        rc, out = self._t.run_bash(script, self.call_timeout)
        if rc == 255:
            return OracleResult(Verdict.UNAVAILABLE, self.name, detail=out)
        if rc == 0:
            return OracleResult(Verdict.VALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_userid)
        m = _ERRCODE_RE.search(out)
        if m and int(m.group(1)) == HITLS_X509_ERR_VFY_CERT_SIGN_FAIL:
            return OracleResult(Verdict.INVALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_userid)
        return OracleResult(Verdict.INDETERMINATE, self.name, detail=out)

    def verify_csr_signature(self, csr_der: bytes) -> OracleResult:
        if not self.available():
            return OracleResult(Verdict.UNAVAILABLE, self.name,
                                 detail="SSH 探测失败或远端无 openHiTLS")
        b64 = _b64(pem(csr_der, label="CERTIFICATE REQUEST"))
        script = (
            self._env() +
            "set -u\nD=$(mktemp -d)\n"
            f"echo {b64} | base64 -d > \"$D/req.pem\"\n"
            f"{self.prefix}/bin/hitls req -verify -noout -userid {self.sm2_userid} "
            "-in \"$D/req.pem\"\n"
            "RC=$?\nrm -rf \"$D\"\nexit $RC\n"
        )
        rc, out = self._t.run_bash(script, self.call_timeout)
        if rc == 255:
            return OracleResult(Verdict.UNAVAILABLE, self.name, detail=out)
        if rc == 0 and "verify ok" in out:
            return OracleResult(Verdict.VALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_userid)
        if "verify failure" in out:
            return OracleResult(Verdict.INVALID, self.name, detail=out,
                                 assumed_signer_id=self.sm2_userid)
        return OracleResult(Verdict.INDETERMINATE, self.name, detail=out)


def make_from_env(version_label: str = "0.4.0",
                   prefix: str | None = None) -> OpenHiTLSSSHOracle | None:
    host = os.environ.get("CRYPTOIMPL_ORACLE_OPENHITLS_HOST")
    if not host:
        return None
    return OpenHiTLSSSHOracle(
        host=host,
        user=os.environ.get("CRYPTOIMPL_ORACLE_OPENHITLS_USER", "tester"),
        key=os.environ.get("CRYPTOIMPL_ORACLE_OPENHITLS_KEY", ""),
        prefix=prefix or os.environ.get("CRYPTOIMPL_ORACLE_OPENHITLS_PREFIX",
                                         "~/opt/openhitls"),
        version_label=version_label,
    )
