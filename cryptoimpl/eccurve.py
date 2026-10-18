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
}

# TLCP 线上命名曲线名 / 证书里的曲线 OID → 曲线表的键
CURVE_ALIASES = {
    "curveSM2": "sm2p256v1",
    "sm2p256v1": "sm2p256v1",
    "1.2.156.10197.1.301": "sm2p256v1",       # OID_SM2_CURVE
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
        # 未知曲线一律不判
        if validate_point("secp384r1", g)["status"] != UNDECIDABLE:
            bad.append("未在曲线表内的曲线没有被判为不可判定")
    return bad


if __name__ == "__main__":
    problems = self_test()
    print("\n".join(problems) if problems else "eccurve 自检通过")
