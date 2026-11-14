#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""z3_complete —— 规则集"完备性"证明：判据被触发时，结论三值必居其一。

性质（对规则号 R 与它的触发事实 T）：
    ∀ 输入.  前提(S) ∧ T(S, …)  ⇒  finding(S,R,…) ∨ confirmed(S,R,…) ∨ undetermined_by(S, U_R)
即"观测到了该判据要看的事实，却既不报不符合、也不报符合、也不声明判不了"不可能发生。
交 Z3 判  前提 ∧ T ∧ ¬结论  的可满足性：unsat = 证毕；sat = 给出漏判的反例输入。

两类公理把"任意输入"收窄到"抽取层可能产出的输入"：
  * 枚举公理：本体 args 声明了 enum 的位置只取该枚举的值（运行期由本体加载期门禁保证）；
  * 剖面前提：TLCP 规则只在 TLCP 剖面下谈完备，剖面判不了时由 U12 整体接管（不在本性质内）。

COVER 表是人工维护的受控数据：每条判据"看哪个事实""由哪几条 U 规则兜底"——
写错了 Z3 会给反例，这正是要它做的事。
"""
from __future__ import annotations

import os
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from z3_rules import Enc, Val, const, load_rules   # noqa: E402

TLCP, TLS, ANY = "tlcp", "tls", None
# 规则号: (触发谓词, 元数, 剖面族前提（None = 不限剖面）, 兜底的 undetermined 规则号)
# 2026-11-04：第三项由布尔"限 TLCP?"改为剖面族名，以便纳入 TLS 族的 G28；G28/G29 为 11-02 多曲线扩展新增规则。
COVER = {
    "G11": ("cke_layout", 3, TLCP, ["U20"]),
    "G12": ("tlcp_ske_curve", 2, TLCP, []),
    "G20": ("ec_point_validity", 3, TLCP, ["U23"]),
    "G22": ("cert_sig_oracle", 6, ANY, ["U32"]),
    "G23": ("hs_sig", 3, TLCP, ["U30"]),
    "G24": ("hs_sig", 3, TLCP, ["U30"]),
    "G25": ("hs_sig_struct", 3, TLCP, []),
    "G26": ("cke_sm2cipher", 3, TLCP, []),
    "G27": ("cke_sm2cipher", 3, TLCP, ["U31"]),
    "G28": ("ec_point_validity", 3, TLS, ["U33"]),
    "G29": ("montgomery_u_validity", 3, ANY, ["U33b"]),
    "D15": ("session_ticket_key", 4, ANY, ["D15"]),
}
# 槽位类判据只对自己的槽位谈完备（G23 不对 CV 负责）
SLOT = {"G23": (1, "server_key_exchange"), "G24": (1, "certificate_verify")}
# 判据的适用域还需额外前提：G11/G12 只管 ECDHE 会话（ECC 分支本就不由它们判）
EXTRA = {"G11": [("kx_branch", ["S", "ECDHE"])], "G12": [("kx_branch", ["S", "ECDHE"])]}
# 包含依赖（抽取层不变式）：验签结果只对存在的证书发出。运行期由 T28 核验
INCL = [("cert_sig_oracle", 6, [0, 1], "cert", 4, [0, 1])]


def incl_axioms(enc):
    out = []
    for rel, k, pos, rel2, k2, pos2 in INCL:
        xs = [z3.Const(f"a{i}", Val) for i in range(k)]
        ys = [z3.Const(f"b{i}", Val) for i in range(k2)]
        free = [y for j, y in enumerate(ys) if j not in pos2]
        body = enc.fn(rel2, k2)(*[xs[pos[pos2.index(j)]] if j in pos2 else y for j, y in enumerate(ys)])
        out.append(z3.ForAll(xs, z3.Implies(enc.fn(rel, k)(*xs), z3.Exists(free, body))))
    return out


def enum_axioms(enc, onto):
    """对规则里出现过的每个 EDB 谓词，enum 位置只取枚举值。"""
    out = []
    for (rel, k), f in list(enc.fns.items()):
        p = onto.predicates.get(rel)
        if p is None or len(p.args) != k:
            continue
        xs = [z3.Const(f"e{i}", Val) for i in range(k)]
        cons = [z3.Or([xs[i] == const(v) for v in onto.enums[a.enum]])
                for i, a in enumerate(p.args) if a.enum and a.enum in onto.enums]
        if cons:
            out.append(z3.ForAll(xs, z3.Implies(f(*xs), z3.And(cons))))
    return out


def heads(enc, rel, pred, S):
    """rel(S, …) 中只展开满足 pred(rule) 的那几条规则。"""
    sub = Enc([])
    sub.by, sub.fns, sub.n = dict(enc.by), enc.fns, enc.n
    sub.by[rel] = [r for r in enc.by[rel] if pred(r)]
    if not sub.by[rel]:
        return z3.BoolVal(False)
    k = len(sub.by[rel][0].head.terms)
    rest = [sub.fresh() for _ in range(k - 1)]
    f = sub.unfold(rel, [S] + rest)
    enc.n = sub.n
    return z3.Exists(rest, f)


def complete(enc, onto, rid, timeout_ms=60000, drop_fallback=False):
    trig, k, family, us = COVER[rid]
    S = z3.Const("S", Val)
    args = [S] + [enc.fresh() for _ in range(k - 1)]
    if rid in SLOT:
        i, v = SLOT[rid]
        args[i] = const(v)
    T = enc.fn(trig, k)(*args)
    pre = [T]
    for rel, a in EXTRA.get(rid, []):
        pre.append(enc.fn(rel, len(a))(*[S if x == "S" else const(x) for x in a]))
    if family:
        P = enc.fresh()
        pre += [enc.fn("protocol_profile", 3)(S, P, enc.fresh()),
                enc.fn("profile_family", 2)(P, const(family))]
    concl = z3.Or(heads(enc, "finding", lambda r: r.head.terms[1] == rid, S),
                  heads(enc, "confirmed", lambda r: r.head.terms[1] == rid, S),
                  heads(enc, "undetermined", lambda r: (not drop_fallback) and r.rid in us, S))
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(enum_axioms(enc, onto) + incl_axioms(enc))
    s.add(pre + [z3.Not(concl)])
    res = s.check()
    witness = None
    if res == z3.sat:
        m = s.model()
        witness = [str(m.eval(a, model_completion=True)) for a in args]
    return res, witness


if __name__ == "__main__":
    b = load_rules()
    enc = Enc(b["local"])
    for rid in sys.argv[1:] or list(COVER):
        r, w = complete(enc, b["onto"], rid)
        print(f"{rid}: {'证毕（unsat）' if r == z3.unsat else r}" + (f"  反例触发事实参数 {w}" if w else ""))
