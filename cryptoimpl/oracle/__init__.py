"""cryptoimpl.oracle — 可插拔跨库验签预言机（L1 / B-1·K 组 合并后的落地位置）。

背景：ATC 规划里的 L1（共享密码库：openHiTLS 静态库 / SDF→SoftHSM 互操作对端 /
GmSSL 3.x 独立第三源）与蓝本自己规划的 B-1/K 组验签预言机，2026-09-28 决定合并——
两者本质都是"调用一个独立的密码学实现，去验证本项目自己解析出的证书/签名是否
有效"，没有理由各建一套。本包就是合并后的统一落地位置。

对外只暴露 `base.SignatureVerifyOracle`（契约）与 `registry`（多后端注册表），
具体后端各自一个模块，互不感知彼此存在。首个后端见 `tongsuo_ssh`。
"""
from .base import OracleResult, Verdict, SignatureVerifyOracle
from . import registry

__all__ = ["OracleResult", "Verdict", "SignatureVerifyOracle", "registry"]
