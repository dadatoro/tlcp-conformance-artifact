"""tongsuo_ssh — 经 SSH 调用 Kali VM 上已编译 Tongsuo 的验签后端。

为什么是 SSH + CLI，不是 Python 绑定
------------------------------------
2026-09-28 决定：各种密码库统一先装在 VMware 虚机里用，等这条路线跑顺了
再统一迁移到容器；沙箱/开发机本身不装任何这类大体积编译产物。传输层见
`_ssh_transport.py`（与 `tools/remote_souffle.py` 跑 Soufflé 双引擎比对
同一套手法：SSH 免密钥 + 单个 base64 脚本执行）。

用什么验、为什么这样验
----------------------
用 `openssl verify -partial_chain -no_check_time -trusted <issuer> <leaf>`：

* `-partial_chain`：只验这一级链接，不要求构建到根证书。
* `-no_check_time`：关掉有效期检查——那是 C 组规则的职责，不该混进
  验签预言机的结论（否则一张过期但签名健康的证书会被误判成"验签失败"）。
* 解析 `error <N> at <depth> depth`：只把 **depth 0 且错误码 7/8**
  （CERT_SIGNATURE_FAILURE / CRL_SIGNATURE_FAILURE）当作签名判定，
  其它错误码（issuer 缺 keyCertSign、basicConstraints 不对等）一律
  INDETERMINATE——这类失败原因与"签名是否有效"无关。

已用真实样本核实（2026-09-28，Kali 实验机，Tongsuo 8.4.0）：
真实链验签 OK；签名字节异或损坏后报 "error 7 at 0 depth ... certificate
signature failure"；配不相关 issuer 报 "error 20 ... unable to get local
issuer certificate"（未被误判成签名坏）；gs08/gs08b（点编码注入导致签名
早已失效的样本）均正确判 INVALID。三库交叉见 `gmssl_ssh.py`/
`openhitls_ssh.py` 顶部注释——**这轮交叉测试直接抓到 openHiTLS 默认
SM2 用户 ID 与 Tongsuo/GmSSL 不一致的问题**，若只用单一后端不会发现。
"""
from __future__ import annotations

import os
import re
import time

from ._ssh_transport import SSHTransport, pem
from .base import OracleResult, SignatureVerifyOracle, Verdict

# 源码确认：Tongsuo include/crypto/sm2.h
#   #define SM2_DEFAULT_USERID "1234567812345678"
# 也是 GM/T 0009-2012 的建议值。GmSSL 的 `-sm2_id` 默认值文档确认与此一致；
# openHiTLS 的 `hitls verify` **不带 -userid 时默认值与此不同**
# （2026-09-28 实测：不传 -userid 时真实合法证书链被判 INVALID，
#  已知签名失效的 gs08/gs08b 反而判 OK——必须显式传 -userid，见 openhitls_ssh.py）。
SM2_DEFAULT_USERID = "1234567812345678"

_ERROR_RE = re.compile(r"error (\d+) at (\d+) depth")
_SIGNATURE_ERROR_CODES = {7, 8}  # CERT_SIGNATURE_FAILURE, CRL_SIGNATURE_FAILURE


class TongsuoSSHOracle(SignatureVerifyOracle):
    def __init__(
        self,
        host: str,
        *,
        user: str = "tester",
        key: str = "",
        prefix: str = "~/opt/tongsuo-8.4.0",
        version_label: str = "8.4.0",
        connect_timeout: int = 10,
        call_timeout: int = 30,
        availability_ttl: float = 60.0,
    ) -> None:
        self.prefix = prefix
        self.name = f"tongsuo-ssh:{version_label}"
        self.call_timeout = call_timeout
        self.availability_ttl = availability_ttl
        self._t = SSHTransport(host, user=user, key=key, connect_timeout=connect_timeout)
        self._avail_cache: tuple[float, bool] | None = None

    def available(self) -> bool:
        now = time.monotonic()
        if self._avail_cache is not None:
            ts, ok = self._avail_cache
            if now - ts < self.availability_ttl:
                return ok
        rc, out = self._t.run_bash(
            f"test -x {self.prefix}/bin/openssl && {self.prefix}/bin/openssl version\n",
            self._t.connect_timeout + 5)
        ok = rc == 0 and "Tongsuo" in out
        self._avail_cache = (now, ok)
        return ok

    def verify_cert_signature(self, leaf_der: bytes, issuer_der: bytes) -> OracleResult:
        if not self.available():
            return OracleResult(Verdict.UNAVAILABLE, self.name,
                                 detail="SSH 探测失败或远端无 Tongsuo")
        leaf_b64 = _b64(pem(leaf_der))
        issuer_b64 = _b64(pem(issuer_der))
        script = (
            "set -u\n"
            "D=$(mktemp -d)\n"
            f"echo {leaf_b64} | base64 -d > \"$D/leaf.pem\"\n"
            f"echo {issuer_b64} | base64 -d > \"$D/issuer.pem\"\n"
            f"{self.prefix}/bin/openssl verify -partial_chain -no_check_time "
            "-trusted \"$D/issuer.pem\" \"$D/leaf.pem\"\n"
            "RC=$?\nrm -rf \"$D\"\nexit $RC\n"
        )
        rc, out = self._t.run_bash(script, self.call_timeout)
        if rc == 255:
            return OracleResult(Verdict.UNAVAILABLE, self.name, detail=out)
        if rc == 0:
            return OracleResult(Verdict.VALID, self.name, detail=out,
                                 assumed_signer_id=SM2_DEFAULT_USERID)
        m = _ERROR_RE.search(out)
        if m and int(m.group(2)) == 0 and int(m.group(1)) in _SIGNATURE_ERROR_CODES:
            return OracleResult(Verdict.INVALID, self.name, detail=out,
                                 assumed_signer_id=SM2_DEFAULT_USERID)
        return OracleResult(Verdict.INDETERMINATE, self.name, detail=out)

    def verify_csr_signature(self, csr_der: bytes) -> OracleResult:
        """验 CSR 自签名。

        ⚠ 2026-09-28 实测踩出两处坑，一并修正：

        1. **必须显式设 `OPENSSL_CONF=/dev/null`**——不设时这台 Kali VM 上
           `openssl req -verify` 会先尝试加载
           `<prefix>/ssl/openssl.cnf`（该文件根本不存在，是这套 Tongsuo
           安装本来就没带配置目录，不是本次改动引入的环境问题），报
           "Can't open ... for reading" 直接失败，从未真正走到验签那一步，
           此前的实现对这类失败一律吞成 INDETERMINATE，从未被人发现过。
        2. **原来的判定只认 "verify OK"，从不识别失败文本，把所有真正的
           验签失败也归为 INDETERMINATE**——`openssl req -verify` 的失败
           输出是 "Certificate request self-signature verify failure"
           这行英文，rc 本身**恒为 0**（不像 `openssl verify` 那样能靠
           退出码分辨成败，必须解析文本），因此新增这一支判定。

        `-sm2-id` 是这条 CLI 专属的参数名（不是 cert 侧 `verify` 用的
        `-trusted`/无 ID 参数，也不是 GmSSL 的 `-sm2_id`——三个后端三套
        参数名，一处坑）。实测：真实 Tongsuo 签发的 CSR 上，加不加
        `-sm2-id` 结果一致（都能正确验出 valid），但仍然显式传，理由与
        `openhitls_ssh.py` 一致——不依赖任何后端的隐式默认值，哪怕这次
        查证过默认值是对的。
        """
        if not self.available():
            return OracleResult(Verdict.UNAVAILABLE, self.name,
                                 detail="SSH 探测失败或远端无 Tongsuo")
        b64 = _b64(pem(csr_der, label="CERTIFICATE REQUEST"))
        script = (
            "set -u\n"
            "export OPENSSL_CONF=/dev/null\n"
            "D=$(mktemp -d)\n"
            f"echo {b64} | base64 -d > \"$D/req.pem\"\n"
            f"{self.prefix}/bin/openssl req -verify -noout "
            f"-sm2-id {SM2_DEFAULT_USERID} -in \"$D/req.pem\"\n"
            "RC=$?\nrm -rf \"$D\"\nexit $RC\n"
        )
        rc, out = self._t.run_bash(script, self.call_timeout)
        if rc == 255:
            return OracleResult(Verdict.UNAVAILABLE, self.name, detail=out)
        if "verify OK" in out:
            return OracleResult(Verdict.VALID, self.name, detail=out,
                                 assumed_signer_id=SM2_DEFAULT_USERID)
        if "self-signature verify failure" in out:
            return OracleResult(Verdict.INVALID, self.name, detail=out,
                                 assumed_signer_id=SM2_DEFAULT_USERID)
        return OracleResult(Verdict.INDETERMINATE, self.name, detail=out)


def _b64(s: str) -> str:
    import base64
    return base64.b64encode(s.encode("ascii")).decode("ascii")


def make_from_env(version_label: str = "8.4.0",
                   prefix: str | None = None) -> TongsuoSSHOracle | None:
    """按环境变量构造；缺 host 返回 None（"没配置"，不是异常）。不自动 register。

    环境变量：CRYPTOIMPL_ORACLE_TONGSUO_HOST / _USER / _KEY / _PREFIX
    """
    host = os.environ.get("CRYPTOIMPL_ORACLE_TONGSUO_HOST")
    if not host:
        return None
    return TongsuoSSHOracle(
        host=host,
        user=os.environ.get("CRYPTOIMPL_ORACLE_TONGSUO_USER", "tester"),
        key=os.environ.get("CRYPTOIMPL_ORACLE_TONGSUO_KEY", ""),
        prefix=prefix or os.environ.get("CRYPTOIMPL_ORACLE_TONGSUO_PREFIX",
                                         "~/opt/tongsuo-8.4.0"),
        version_label=version_label,
    )
