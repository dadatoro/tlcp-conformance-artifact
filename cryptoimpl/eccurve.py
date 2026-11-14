#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eccurve — 椭圆曲线点的**数学**有效性判定。

这个模块要补的缺口
------------------
在它出现之前，`tlsparse.classify_ec_point()` 与 `certder.classify_key()`
判的都只是 `(长度, 首字节)`：长度 65、首字节 0x04 就叫 ``uncompressed``。
于是 G17/G19 给出"点编码合规"这个结论时，**并没有验证 (x, y) 满足曲线方程**。
一个把 X 分量改掉一个比特的点，编码形式分毫不差，照样拿到绿灯——
检查器给出了它根本没检查过的那件事的保证。这与本项目反复批评的
"门禁看起来在工作、其实没在工作"是同一类失效，只是载体换成了判据本身。

**编码形式与点的数学有效性是两个正交的属性**，因此这里另立一个判定，
而不是把它塞进 `classify_ec_point()` 的返回值里：同一个点完全可能
"编码合规但不在曲线上"，也可能"编码不合规但确实是曲线上的点"
（压缩点就是如此）。合并成一个枚举会让这两种情形无法分别表达。

关于子群检验（必须说清楚，否则就是过度主张）
--------------------------------------------
外部建议里把"小子群攻击"与"无效曲线攻击"并列。对 SM2 而言这两者
**地位完全不同**：

* GB/T 32918.5-2017 推荐曲线的余因子 **h = 1**，即曲线上的点总数就是
  素数阶 n。于是"在曲线上"**蕴含**"在素数阶子群中"，
  单独的子群检验在 SM2 上是**空操作**。声称"我们还做了子群检验"
  是一句不诚实的话——它没有排除任何东西。
* 真正被曲线方程检验挡住的是**无效曲线攻击**：攻击者送来的点落在
  另一条（阶含小因子的）曲线上。这一类 on-curve 检验确实能防。

所以本模块对每条曲线显式记录 `h`，并在 `h != 1` 时**拒绝**声称子群成立，
把结论降为不可判定，而不是默默按 h=1 处理。

还有一件事这里做不到
--------------------
"对端有没有校验它收到的点"——那发生在对端本地，pcap 里没有任何字节
能证实或证伪。本模块只判**我们看见的坐标是不是那条曲线上的点**。
两者的区别由 U 组声明写明（U24），不能混为一谈。

还有一件**编码层面**的事本模块刻意不做（登记在案，不是遗漏）：
X9.62 §4.3.6 规定混合点 06/07 的首字节低位必须等于 y 的奇偶。
`06‖X‖Y` 而 Y 为奇数是一个自相矛盾的编码，但那两个坐标**确实在曲线上**，
所以它不属于"点在不在曲线上"这个问题，塞进来会违反本模块与
`classify_ec_point()` 的分工。**当前全系统没有任何谓词能区分
奇偶位自洽与不自洽的混合点** —— 这是一处已知缺口，登记于此。
在 TLCP 剖面下它被掩盖（混合点本身已被 G17/G19 判不合规，只是理由不对），
一旦将来引入允许混合点的剖面，它会立刻变成静默放行。
"""

from __future__ import annotations

# ---------------------------------------------------------------- 曲线表
#
# 只列我们**有参数、且核对过出处**的曲线。判不了的曲线一律走
# `undecidable`，绝不按"大概也是 256 位素域曲线"去套——那正是
# `classify_ec_point()` 写死 32 字节分量埋下的那类隐患。
CURVES = {
    # GB/T 32918.5-2017 推荐曲线参数（sm2p256v1 / curveSM2）
    "sm2p256v1": {
        "p":  0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
        "a":  0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
        "b":  0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
        "n":  0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123,
        "gx": 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
        "gy": 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
        "h":  1,          # 余因子；h=1 ⇒ on-curve 蕴含素数阶子群
        "bytes": 32,      # 分量字节数
        "src": "GB/T 32918.5-2017 推荐曲线参数",
    },
    # ---- 2026-11-02 扩曲线（国际算法与国密并列支持）。参数出处：SEC 2 v2.0 §2.4/§2.5/§2.6（P 曲线、secp256k1）。
    # 与 tools/h2c/h2c.py 的曲线常量互校（tools/verify.py 的 eccurve 组）；基点与阶在 self_test 里用 Hasse 界与 n·G = O 复核。
    "secp256r1": {
        "p":  0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a":  0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b":  0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n":  0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        "h": 1, "bytes": 32, "src": "SEC 2 v2.0 §2.4.2 (= NIST P-256)",
    },
    "secp384r1": {
        "p":  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        "a":  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        "b":  0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        "n":  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        "gx": 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        "gy": 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        "h": 1, "bytes": 48, "src": "SEC 2 v2.0 §2.5.1 (= NIST P-384)",
    },
    "secp521r1": {
        "p":  (1 << 521) - 1,
        "a":  (1 << 521) - 4,
        "b":  0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        "n":  0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
        "gx": 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        "gy": 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        "h": 1, "bytes": 66, "src": "SEC 2 v2.0 §2.6.1 (= NIST P-521)",
    },
    "secp256k1": {
        "p":  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "a":  0,
        "b":  7,
        "n":  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        "gx": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        "gy": 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        "h": 1, "bytes": 32, "src": "SEC 2 v2.0 §2.4.1",
    },
}

# ---- Montgomery 曲线（RFC 7748）：线上只传 u 坐标，**没有 y**，判不了"在不在曲线上"。
# 能判的是另一件事：u 是否落在 RFC 7748 §6.1 列出的**低阶点**上（这些点让共享秘密恒为 0，
# RFC 9846 §7.4.2 要求收到全零共享秘密时中止）。所以这类曲线走单独的值域 MONTGOMERY_LOW_ORDER /
# MONTGOMERY_UNDECIDABLE，不与 on_curve/off_curve 混用——否则"判了低阶点"会被读成"验了曲线方程"。
MONTGOMERY = {
    "x25519": {"p": (1 << 255) - 19, "bytes": 32, "A": 486662, "h": 8, "src": "RFC 7748 §4.1/§6.1"},
    "x448":   {"p": (1 << 448) - (1 << 224) - 1, "bytes": 56, "A": 156326, "h": 4, "src": "RFC 7748 §4.2/§6.1"},
}
# 低阶点的 u 坐标。25519：0、1、p−1 以及阶 4/8 的两个点（各有 u 与 u+p 两种非规范编码，见 RFC 7748 §5 的掩码说明）。
# 448：0、1、p−1。数值来自 RFC 7748 §6.1 的列表与 Cremers–Jackson 2019 的汇总；self_test 用曲线方程复核每个 u 对应的点确实低阶。
MONTGOMERY_LOW_ORDER_U = {
    "x25519": (0, 1, (1 << 255) - 19 - 1,
               0x00B8495F16056286FDB1329CEB8D09DA6AC49FF1FAE35616AEB8413B7C7AEBE0,
               0x57119FD0DD4E22D8868E1C58C45C44045BEF839C55B1D0B1248C50A3BC959C5F),
    "x448":   (0, 1, (1 << 448) - (1 << 224) - 1 - 1),
}
MONTGOMERY_LOW_ORDER = "low_order"
MONTGOMERY_NOT_LOW_ORDER = "not_low_order"

# TLCP 线上命名曲线名 / 证书里的曲线 OID → 曲线表的键
CURVE_ALIASES = {
    "curveSM2": "sm2p256v1",
    "sm2p256v1": "sm2p256v1",
    "1.2.156.10197.1.301": "sm2p256v1",       # OID_SM2_CURVE
    # TLS NamedGroup 名（data/params.json supported_groups）与证书曲线 OID（RFC 5480 §2.1.1.1 / SEC 2 附录 A）
    "secp256r1": "secp256r1", "prime256v1": "secp256r1", "P-256": "secp256r1", "1.2.840.10045.3.1.7": "secp256r1",
    "secp384r1": "secp384r1", "P-384": "secp384r1", "1.3.132.0.34": "secp384r1",
    "secp521r1": "secp521r1", "P-521": "secp521r1", "1.3.132.0.35": "secp521r1",
    "secp256k1": "secp256k1", "1.3.132.0.10": "secp256k1",
}

# 判定结果的值域。必须与本体枚举 ``PointValidity`` 逐字对应——
# "返回值即值域"这条约束是 A-P2 踩出来的：抽取层发了本体没声明的取值，
# 8 份样本全部在加载期门禁上硬失败。
ON_CURVE = "on_curve"
OFF_CURVE = "off_curve"
UNDECIDABLE = "undecidable"


def curve_of(name_or_oid: str) -> tuple:
    """把线上曲线名或证书里的曲线 OID 解析成 (键, 参数)。认不出返回 (None, None)。"""
    key = CURVE_ALIASES.get((name_or_oid or "").strip())
    return (key, CURVES[key]) if key else (None, None)


def _is_qr(v: int, p: int) -> bool:
    """欧拉判别：v 是模 p 的**非零**二次剩余吗。

    ⚠ v=0 **刻意不算**。v=0 意味着 y=0，对应一个 2 阶点：它确实在曲线上，
    但落在 2 阶子群里，绝不是一个可用的密钥交换公钥。
    原先写的是 `v == 0 or ...`，在 SM2 上无害（n 为奇素数，群内没有 2 阶点，
    故 x³+ax+b=0 在 F_p 无根），但只要表里出现一条 h≠1 的曲线，
    它就是一条**放绿灯**的路径。由调用方单独处理 v=0，不在这里含糊过去。
    """
    return v != 0 and pow(v, (p - 1) // 2, p) == 1


def validate_point(curve: str, pt: bytes) -> dict:
    """判定 `pt` 是否为 `curve` 上的合法点。

    返回 ``{status, detail, subgroup_implied}``：
      * ``status``            落在 ``[on_curve, off_curve, undecidable]``；
      * ``detail``            人话理由，直接进结论文本，不是调试字符串；
      * ``subgroup_implied``  仅当曲线余因子 h=1 时为真。h≠1 时**不得**
                              声称点落在素数阶子群内（本函数也不会去算）。

    压缩点同样给出确定结论：只需判 ``x³+ax+b`` 是不是二次剩余，
    不必真的把 y 解出来。这一点值得写明——否则很容易以为
    "压缩点判不了"，从而给它一个不该有的不可判定。
    """
    key, C = curve_of(curve)
    if not C:
        return {"status": UNDECIDABLE,
                "detail": f"曲线 {curve or '未知'} 的参数不在已核对的曲线表内，"
                          f"不对其上的点做数学判定",
                "subgroup_implied": False}

    p, a, b, nb = C["p"], C["a"], C["b"], C["bytes"]
    if not pt:
        return {"status": UNDECIDABLE, "detail": "ECPoint 为空",
                "subgroup_implied": False}

    first = pt[0]
    # 无穷远点：X9.62 编码为单字节 0x00。它在数学上是曲线元素，
    # 但作为密钥交换的公钥是非法的。这里不把它判成 off_curve
    # （那是错的），交给上层——目前现役实现不会发它，故不造结论。
    if first == 0x00 and len(pt) == 1:
        return {"status": UNDECIDABLE,
                "detail": "ECPoint 为无穷远点编码（0x00），不承载公钥，不做曲线方程判定",
                "subgroup_implied": False}

    if first in (0x04, 0x06, 0x07) and len(pt) == 1 + 2 * nb:
        x = int.from_bytes(pt[1:1 + nb], "big")
        y = int.from_bytes(pt[1 + nb:1 + 2 * nb], "big")
        # 坐标必须落在基域内。不先查这一条的话，x ≥ p 的非规范编码
        # 会在下面取模时被**悄悄接受**——这正是"检查器替被测对象
        # 把输入修好了"的那类错误。
        if x >= p or y >= p:
            return {"status": OFF_CURVE,
                    "detail": f"坐标不在基域内（x 或 y ≥ p），"
                              f"不是 {key} 上的点",
                    "subgroup_implied": False}
        lhs = (y * y) % p
        rhs = (x * x % p * x + a * x + b) % p
        if lhs == rhs:
            return {"status": ON_CURVE,
                    "detail": f"(x, y) 满足 {key} 的曲线方程 y² = x³ + ax + b (mod p)",
                    "subgroup_implied": C["h"] == 1}
        return {"status": OFF_CURVE,
                "detail": f"(x, y) 不满足 {key} 的曲线方程 y² = x³ + ax + b (mod p)，"
                          f"该点不在声称的命名曲线上",
                "subgroup_implied": False}

    if first in (0x02, 0x03) and len(pt) == 1 + nb:
        x = int.from_bytes(pt[1:1 + nb], "big")
        if x >= p:
            return {"status": OFF_CURVE,
                    "detail": f"压缩点的 x 坐标不在基域内（x ≥ p），不是 {key} 上的点",
                    "subgroup_implied": False}
        rhs = (x * x % p * x + a * x + b) % p
        if rhs == 0:
            # y = 0：点在曲线上，但它是 2 阶点，不构成可用的密钥交换公钥。
            # 不判 on_curve（那会放行），也不判 off_curve（那是错的）。
            return {"status": UNDECIDABLE,
                    "detail": f"压缩点的 x³ + ax + b ≡ 0，对应 y = 0 的 2 阶点："
                              f"它在 {key} 上但不落在素数阶子群内，"
                              f"不构成可用的公钥，本判据不对其下结论",
                    "subgroup_implied": False}
        if _is_qr(rhs, p):
            return {"status": ON_CURVE,
                    "detail": f"压缩点的 x³ + ax + b 是模 p 的二次剩余，"
                              f"存在对应的 y，该点在 {key} 上",
                    "subgroup_implied": C["h"] == 1}
        return {"status": OFF_CURVE,
                "detail": f"压缩点的 x³ + ax + b 不是模 p 的二次剩余，"
                          f"{key} 上不存在以该 x 为横坐标的点",
                "subgroup_implied": False}

    # 首字节合法但长度不符、或首字节根本不是已定义编码：
    # 从字节上分不清是编码错还是截断，不编造结论（与 classify_ec_point 同一态度）
    return {"status": UNDECIDABLE,
            "detail": f"ECPoint 编码形式无法识别（首字节 0x{first:02X}、"
                      f"长度 {len(pt)}），无法取出坐标做曲线方程判定",
            "subgroup_implied": False}


def validate_montgomery_u(curve: str, u_bytes: bytes) -> dict:
    """RFC 7748 曲线的线上公钥只有 u 坐标（小端）。判不了曲线方程（没有 v），只判两件事：
    长度是否为该曲线规定的 32/56 字节；解码后的 u（按 RFC 7748 §5 掩掉 25519 的最高位）是否落在
    已知低阶点列表上。返回 ``{status, detail}``，status ∈ {low_order, not_low_order, undecidable}。

    "not_low_order" 的含义只是"不在列表上"：u 坐标**总能**对应曲线或其二次扭曲线上的某个点，
    X25519 的设计就是两者都接受，所以这里没有 off_curve 这个结论可下。"""
    key = (curve or "").strip().lower()
    M = MONTGOMERY.get(key)
    if not M:
        return {"status": UNDECIDABLE, "detail": f"{curve or '未知'} 不是已登记的 Montgomery 曲线"}
    if len(u_bytes) != M["bytes"]:
        return {"status": UNDECIDABLE,
                "detail": f"{key} 公钥应为 {M['bytes']} 字节，实际 {len(u_bytes)} 字节，不解码"}
    u = int.from_bytes(u_bytes, "little")
    if key == "x25519":
        u &= (1 << 255) - 1                     # RFC 7748 §5：解码时忽略最高位
    u_norm = u % M["p"]                         # 非规范编码 u ≥ p 与 u−p 指向同一点
    if u_norm in MONTGOMERY_LOW_ORDER_U[key]:
        return {"status": MONTGOMERY_LOW_ORDER,
                "detail": f"{key} 的 u 坐标是 RFC 7748 §6.1 列出的低阶点"
                          f"{'（非规范编码 u ≥ p）' if u != u_norm else ''}；以它做密钥交换共享秘密恒为全零"}
    return {"status": MONTGOMERY_NOT_LOW_ORDER,
            "detail": f"{key} 的 u 坐标不在低阶点列表上（本判据不验曲线方程：只有 u 没有 v）"}


def _montgomery_point_order_small(key: str, u: int) -> bool:
    """自检用：u 对应的点（在曲线或其扭曲线上）阶是否整除 8。用 Montgomery 阶梯的 x-only 公式算 8·P 的 u 是否为无穷远。
    无穷远在射影 (X:Z) 下表现为 Z = 0。"""
    M = MONTGOMERY[key]
    p, A = M["p"], M["A"]
    a24 = (A + 2) * pow(4, p - 2, p) % p

    def dbl(X, Z):
        s_, d_ = (X + Z) % p, (X - Z) % p
        s2, d2 = s_ * s_ % p, d_ * d_ % p
        return s2 * d2 % p, (s2 - d2) * (d2 + a24 * (s2 - d2)) % p

    X, Z = u % p, 1
    if X == 0:                                  # (0,0) 是 2 阶点
        return True
    for _ in range(3):                          # 8·P
        X, Z = dbl(X, Z)
        if Z == 0:
            return True
    return False


def self_test() -> list:
    """用曲线自身的基点 G 与几个构造点做自检，返回失败项清单。

    放在模块里而不是只写进 verify.py：这段判定是**所有点合法性结论的
    唯一来源**，它错了，上层每一条结论都跟着错，且错的方向是"放绿灯"。
    门禁会调用它，这里也允许单独跑。
    """
    bad = []
    for key, C in CURVES.items():
        nb = C["bytes"]
        g = b"\x04" + C["gx"].to_bytes(nb, "big") + C["gy"].to_bytes(nb, "big")
        if validate_point(key, g)["status"] != ON_CURVE:
            bad.append(f"{key}: 基点 G 未被判为在曲线上")
        # 翻 X 的最低位：以压倒性概率离开曲线
        bx = bytearray(g)
        bx[nb] ^= 0x01
        if validate_point(key, bytes(bx))["status"] != OFF_CURVE:
            bad.append(f"{key}: X 分量翻一位后仍被判为在曲线上")
        # 翻 Y 的最低位：必然离开曲线（y 与 p-y 奇偶不同，改一位必不满足方程）
        by = bytearray(g)
        by[2 * nb] ^= 0x01
        if validate_point(key, bytes(by))["status"] != OFF_CURVE:
            bad.append(f"{key}: Y 分量翻一位后仍被判为在曲线上")
        # 坐标越界必须被拦，而不是被取模"修好"
        over = b"\x04" + (C["p"] + 1).to_bytes(nb, "big") + C["gy"].to_bytes(nb, "big")
        if validate_point(key, over)["status"] != OFF_CURVE:
            bad.append(f"{key}: x ≥ p 的非规范编码未被判为非法")
        # 压缩点：G 的压缩形式必须判在曲线上
        comp = bytes([0x02 + (C["gy"] & 1)]) + C["gx"].to_bytes(nb, "big")
        if validate_point(key, comp)["status"] != ON_CURVE:
            bad.append(f"{key}: 基点的压缩编码未被判为在曲线上")
        # n·G = O 且 h·n 落在 Hasse 区间：抄错 n 或 G 的任何一位都过不了
        if _mul(C, C["n"], (C["gx"], C["gy"])) is not None:
            bad.append(f"{key}: n·G ≠ O，基点或阶抄错")
        import math
        lo, hi = C["p"] + 1 - 2 * math.isqrt(C["p"]), C["p"] + 1 + 2 * math.isqrt(C["p"])
        if not (lo <= C["h"] * C["n"] <= hi):
            bad.append(f"{key}: h·n 不在 Hasse 区间内")
    # 未知曲线一律不判（brainpoolP256r1 不在表内）
    g = b"\x04" + CURVES["sm2p256v1"]["gx"].to_bytes(32, "big") + CURVES["sm2p256v1"]["gy"].to_bytes(32, "big")
    if validate_point("brainpoolP256r1", g)["status"] != UNDECIDABLE:
        bad.append("未在曲线表内的曲线没有被判为不可判定")
    # Montgomery：列出的每个低阶 u 必须真的低阶（8·P = O）；基点 u=9（25519）/ u=5（448）必须不低阶
    for key, us in MONTGOMERY_LOW_ORDER_U.items():
        for u in us:
            if not _montgomery_point_order_small(key, u):
                bad.append(f"{key}: 低阶点列表里的 u={hex(u)[:12]}… 实际不是低阶点")
        nb = MONTGOMERY[key]["bytes"]
        base = {"x25519": 9, "x448": 5}[key]
        if _montgomery_point_order_small(key, base):
            bad.append(f"{key}: 基点 u={base} 被判成低阶")
        if validate_montgomery_u(key, base.to_bytes(nb, "little"))["status"] != MONTGOMERY_NOT_LOW_ORDER:
            bad.append(f"{key}: 基点 u 未被判为 not_low_order")
        if validate_montgomery_u(key, (0).to_bytes(nb, "little"))["status"] != MONTGOMERY_LOW_ORDER:
            bad.append(f"{key}: u=0 未被判为 low_order")
        if validate_montgomery_u(key, bytes(nb - 1))["status"] != UNDECIDABLE:
            bad.append(f"{key}: 长度错的公钥没有被判为不可判定")
    # 25519 的非规范编码：u + p（最高位掩掉后仍 ≥ p）应与 u 同判
    p25 = MONTGOMERY["x25519"]["p"]
    if validate_montgomery_u("x25519", (1 + p25).to_bytes(32, "little"))["status"] != MONTGOMERY_LOW_ORDER:
        bad.append("x25519: 非规范编码 u=1+p 未被判为 low_order")
    return bad


def _mul(C: dict, k: int, P):
    """自检用的仿射标量乘（不追求速度）。"""
    p, a = C["p"], C["a"]

    def add(P1, P2):
        if P1 is None:
            return P2
        if P2 is None:
            return P1
        (x1, y1), (x2, y2) = P1, P2
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = (3 * x1 * x1 + a) * pow(2 * y1, p - 2, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    R = None
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


if __name__ == "__main__":
    problems = self_test()
    print("\n".join(problems) if problems else "eccurve 自检通过")
