"""cryptobackend —— msverify 验证链上 SM3 / HMAC-SM3 / SM4 的后端选择。

环境变量 MSVERIFY_CRYPTO：
  pure     （默认）纯 Python 实现（sm3pure / sm4pure），与 OpenSSL 血统代码零共享；
  openssl  hashlib + cryptography（二者链接 OpenSSL），仅供对照；
  cross    每次调用两个后端都算，不一致立即抛 BackendDisagreement。

为什么默认是 pure：被测的 Tongsuo 是 OpenSSL fork。若验证链也走 OpenSSL，
"检查方独立复算"就与被测实现共享了代码——这正是异构冗余叙事下最不该出现的共模通道。

边界（如实声明）：PBES2 加密私钥的装载（sm2pure._decrypt_pbes2）仍走 OpenSSL。
那是装载我方实验室 PKI 的私钥，不在"复算被测实现"的链上；且 GmSSL 私钥的
PBKDF2 迭代数较高，纯 Python HMAC-SM3 约 1800 次/秒，逐个装载会慢到不可用。
"""
from __future__ import annotations
import os
import hmac as _hmac

import sm3pure as _p3
import sm4pure as _p4

MODE = os.environ.get("MSVERIFY_CRYPTO", "pure").lower()
if MODE not in ("pure", "openssl", "cross"):
    raise ValueError(f"MSVERIFY_CRYPTO={MODE!r} 不合法（pure/openssl/cross）")


class BackendDisagreement(RuntimeError):
    """cross 模式下两个后端给出不同结果——这是需要人查的事件，不是可以吞掉的异常。"""


def _o_sm3(b):
    import hashlib
    return hashlib.new("sm3", b).digest()


def _o_hmac(k, m):
    return _hmac.new(k, m, "sm3").digest()


def _o_cbc(k, iv, ct):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.SM4(k), modes.CBC(iv)).decryptor()
    return d.update(ct) + d.finalize()


def _o_gcm(k, nonce, ct, tag, aad):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:
        d = Cipher(algorithms.SM4(k), modes.GCM(nonce, tag)).decryptor()
        d.authenticate_additional_data(aad)
        return d.update(ct) + d.finalize()
    except Exception:
        raise ValueError("SM4-GCM 认证标签不匹配")


_IMPL = {
    "sm3": (_p3.sm3, _o_sm3),
    "hmac_sm3": (_p3.hmac_sm3, _o_hmac),
    "sm4_cbc_decrypt": (_p4.cbc_decrypt, _o_cbc),
    "sm4_gcm_decrypt": (_p4.gcm_decrypt, _o_gcm),
}


def _dispatch(name, *args):
    pure, ossl = _IMPL[name]
    if MODE == "pure":
        return pure(*args)
    if MODE == "openssl":
        return ossl(*args)
    # cross：两边都算；异常也要一致（GCM 标签错时两边都应抛）
    res = []
    for f in (pure, ossl):
        try:
            res.append(("ok", f(*args)))
        except ValueError as e:
            res.append(("err", type(e).__name__))
    if res[0] != res[1]:
        raise BackendDisagreement(f"{name}: pure={res[0]!r:.80} openssl={res[1]!r:.80}")
    if res[0][0] == "err":
        raise ValueError("SM4-GCM 认证标签不匹配")
    return res[0][1]


def sm3(b: bytes) -> bytes:
    return _dispatch("sm3", bytes(b))


def hmac_sm3(k: bytes, m: bytes) -> bytes:
    return _dispatch("hmac_sm3", bytes(k), bytes(m))


def sm4_cbc_decrypt(k: bytes, iv: bytes, ct: bytes) -> bytes:
    return _dispatch("sm4_cbc_decrypt", bytes(k), bytes(iv), bytes(ct))


def sm4_gcm_decrypt(k: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes) -> bytes:
    return _dispatch("sm4_gcm_decrypt", bytes(k), bytes(nonce), bytes(ct), bytes(tag), bytes(aad))


def describe() -> str:
    return {"pure": "纯 Python（sm3pure/sm4pure）",
            "openssl": "OpenSSL（hashlib/cryptography）",
            "cross": "双后端逐次交叉"}[MODE]
