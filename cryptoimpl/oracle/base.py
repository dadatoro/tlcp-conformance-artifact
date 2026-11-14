"""验签预言机的统一契约 —— 不绑定具体密码库，不绑定具体版本。

设计原则
--------
* 调用方（rules/gm.dl 对应的规则装配代码、ATC 的 M5、K05 等）只认这个契约，
  不 import 任何具体后端。换库、加库、换版本只在 `registry` 里改注册表。
* 一个证书链验签动作可能同时有好几个后端能答（Tongsuo 8.4.0、8.5.0-pre2、
  将来的 GmSSL、openHiTLS），`registry.available_oracles()` 把它们都暴露出来，
  上层可以选"任意一个可用的就行"，也可以选"多个后端一致才采信"（三源判定
  方法论要用到的就是这一层）。

⚠ SM2 验签的根本局限（读完再实现调用方逻辑）
--------------------------------------------
SM2 验签需要签名者标识 ID（GB/T 32918.2 的 Z 值输入之一），X.509 证书没有
字段携带它，签发 CA 实际用哪个 ID 无法仅凭证书或流量确定 —— 这是
`rules/gm.dl` 规则 U15 已经写清楚的局限，不是"验签库暂不支持"这种可以
靠换库解决的问题。

本包的后端在验"证书签名"这类场景时，只能按 GM/T 0009-2012 的建议值
ID="1234567812345678"（多数实现的默认值，含 Tongsuo/OpenSSL 的
`SM2_DEFAULT_USERID`）去验证。这意味着：

* `Verdict.VALID`  —— 假设成立就是成立，结论可信：因为如果签发方用的是
  别的 ID，本来就不会算出"验签通过"这个结果，VALID 不依赖假设是否为真。
* `Verdict.INVALID` —— **不能当成"签名被伪造"的证据**。它同样可能是
  "签名本来有效，只是签发方用了别的 ID"。调用方拼结论文本时必须原样带上
  `OracleResult.caveat`，不能省略、不能升级成确定性断言。
* 这条局限只影响"验证书/CSR 的签发签名"。验"本项目自己生成的测试数据"
  （比如 A-P2 的 gm/gs 系列基准，签发身份是本项目自己，ID 已知就是默认值）
  不受此限——那种场景下 INVALID 就是真的表示签名被破坏了。
"""
from __future__ import annotations

import dataclasses
import enum


class Verdict(enum.Enum):
    VALID = "valid"
    INVALID = "invalid"
    INDETERMINATE = "indeterminate"  # 预言机跑通了，但这次失败不能归因于签名本身
    UNAVAILABLE = "unavailable"      # 预言机不可达 / 未部署，调用方必须回退到静态声明


@dataclasses.dataclass(frozen=True)
class OracleResult:
    verdict: Verdict
    backend: str                       # 例如 "tongsuo-ssh:8.4.0"
    detail: str                        # 原始诊断文本，供人工复核，不进结论正文
    assumed_signer_id: str | None = None  # 本次判定假设的 SM2 签名者 ID；不涉及则为 None

    @property
    def caveat(self) -> str | None:
        """规则层拼结论文本时应当附带的一句话局限说明；不适用时返回 None。"""
        if self.verdict is Verdict.INVALID and self.assumed_signer_id:
            return (
                f"本判定假设签名者标识 ID={self.assumed_signer_id}"
                "（GM/T 0009-2012 建议值）；若签发方实际使用其他 ID，"
                "本判定不成立，不能作为签名被伪造的证据。"
            )
        return None


class SignatureVerifyOracle:
    """SM2 证书/CSR 签名验证预言机的统一契约（子类实现具体后端）。"""

    #: 后端标识，格式建议 "<机制>:<版本>"，例如 "tongsuo-ssh:8.4.0"。
    name: str = "unnamed"

    def available(self) -> bool:
        """本次调用环境里这个后端是否可用（能连上、能跑）。

        必须**不抛异常**——探测失败也是一种"不可用"，调用方靠这个方法
        决定要不要真的发起验签调用，抛异常会打断上层规则装配的其它部分。
        """
        raise NotImplementedError

    def verify_cert_signature(self, leaf_der: bytes, issuer_der: bytes) -> OracleResult:
        """验证 leaf 证书的签名是否由 issuer 证书对应的私钥签发。

        入参用 DER 字节而不是文件路径或 PEM——`certder.py` 解析出来的就是
        DER 字节，调用方不该为了适配某个后端的 CLI 而反过来学 PEM 编码。
        """
        raise NotImplementedError

    def verify_csr_signature(self, csr_der: bytes) -> OracleResult:
        """验证 CSR 的自签名（申请人用自己的私钥签自己的公钥）。

        ⚠ 2026-09-28 修正一处早期的错误判断：本方法**同样受 ID 假设局限**，
        不是"没有第三方 ID 猜测问题"——CSR 结构里同样没有字段携带签名者用的
        SM2 ID，申请方的生成工具用哪个 ID 完全是约定俗成，验证方一样只能
        假设默认值。跟 `verify_cert_signature` 的差别只在"猜错的概率"，
        不在"是否存在猜测"：本项目自己生成的 CSR 样本大概率用默认 ID
        （工具链一致），但这不是结构性保证。`OracleResult.caveat` 的判断
        逻辑（基于 `assumed_signer_id` 是否非空）对两个方法一样适用，
        不需要也不应该有两套文案。
        """
        raise NotImplementedError
