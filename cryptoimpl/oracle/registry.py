"""多后端注册表——调用方按名字取一个，或者取"当前都可用的"那一批。

不在 import 时自动探测网络/自动注册任何具体后端：注册动作由各后端模块的
`register_default()`（如果它选择提供）或调用方显式调用，模块本身只是一个
容器。这样"分析主管线默认不碰网络"这条纪律不会因为多了一个 import 就被
悄悄打破——只有显式调用 `tongsuo_ssh.register_default()` 之类的入口后，
这个后端才会出现在 `available_oracles()` 里。
"""
from __future__ import annotations

from .base import SignatureVerifyOracle

_REGISTRY: dict[str, SignatureVerifyOracle] = {}


def register(oracle: SignatureVerifyOracle) -> None:
    _REGISTRY[oracle.name] = oracle


def unregister(name: str) -> None:
    _REGISTRY.pop(name, None)


def get(name: str) -> SignatureVerifyOracle | None:
    return _REGISTRY.get(name)


def all_registered() -> list[str]:
    return sorted(_REGISTRY)


def available_oracles() -> list[SignatureVerifyOracle]:
    """当前真正探测为可用的后端（可能为空列表——那是正常状态，不是错误）。"""
    out = []
    for o in _REGISTRY.values():
        try:
            if o.available():
                out.append(o)
        except Exception:
            # available() 的实现纪律要求不抛异常，这里再兜一层纯防御；
            # 真出现异常，按"不可用"处理，不让探测失败波及调用方。
            continue
    return out


def register_all_from_env() -> list[str]:
    """按环境变量注册全部三个已知后端，未设置的静默跳过，返回实际注册的名字。

    这段逻辑原来在 ATC 的 `tools/run_atc.py` 里单独抄了一份——"不启用就是
    环境变量没设、不是报错"这条纪律与"分析侧默认零外部依赖"一致，理应只
    写一次。凡是需要"命令行一启动就能用上预言机、不必调用方自己 register()"
    的入口（`tools/export_souffle.py`、`tools/remote_souffle.py`，以及蓝本
    自己的 T21 门禁）都应调用这里，而不是各自重抄一遍三行 import。
    `tools/run_atc.py` 的既有写法保持不动，不因为多了这个函数就去改一份
    已经在跑、没有问题的代码。
    """
    from . import gmssl_ssh, openhitls_ssh, tongsuo_ssh
    names = []
    for mk in (tongsuo_ssh.make_from_env, gmssl_ssh.make_from_env,
               openhitls_ssh.make_from_env):
        o = mk()
        if o is not None:
            register(o)
            names.append(o.name)
    return names
