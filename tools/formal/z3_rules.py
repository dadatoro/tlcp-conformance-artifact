#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""z3_rules —— 把单会话 Datalog 规则集翻译为一阶公式，交 Z3 证明结论性质。

为什么可以这样做
----------------
规则集无递归、分层否定（加载期已检查，见 cryptoimpl/datalog.py），此时
Clark 完备化（每个派生谓词 p 取"p(x̄) ⇔ 各条规则体之析取"）与分层语义
**严格等价**。于是"存在某个输入事实库使 φ 成立"可以化为一阶可满足性：
  * unsat ⇒ 对**一切**输入，φ 都不成立（证明，不是抽样测试）；
  * sat   ⇒ Z3 给出反例输入。

输入谓词（EDB）作未解释函数，取值域为 Val（字符串 | 整数 | 实数）。
否定字面量里的通配符 `_` 在否定**内部**量化：`!p(S,_)` 译为 ¬∃v.p(S,v)。

用法：python3 tools/formal/z3_rules.py [规则号 ...]
"""
from __future__ import annotations

import os
import sys
from collections import defaultdict

import z3

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from cryptoimpl.analyze import load_rules      # noqa: E402
from cryptoimpl.datalog import Var             # noqa: E402

Val = z3.Datatype("Val")
Val.declare("s", ("sv", z3.StringSort()))
Val.declare("i", ("iv", z3.IntSort()))
Val.declare("r", ("rv", z3.RealSort()))
Val = Val.create()


def const(t):
    if isinstance(t, bool):
        raise TypeError("布尔常量不在规则语法内")
    if isinstance(t, int):
        return Val.i(z3.IntVal(t))
    if isinstance(t, float):
        return Val.r(z3.RealVal(t))
    return Val.s(z3.StringVal(t))


class Enc:
    def __init__(self, rules):
        self.by = defaultdict(list)
        for r in rules:
            self.by[r.head.rel].append(r)
        self.fns, self.n = {}, 0

    def fresh(self):
        self.n += 1
        return z3.Const(f"v{self.n}", Val)

    def fn(self, rel, k):
        key = (rel, k)
        if key not in self.fns:
            self.fns[key] = z3.Function(rel, *([Val] * k), z3.BoolSort())
        return self.fns[key]

    def term(self, t, env, locs):
        if isinstance(t, Var):
            if t == "_":
                v = self.fresh(); locs.append(v); return v
            if t not in env:
                env[t] = self.fresh(); locs.append(env[t])
            return env[t]
        return const(t)

    def atom(self, a, env, locs):
        args = [self.term(t, env, locs) for t in a.terms]
        if a.rel in self.by:
            return self.unfold(a.rel, args)
        return self.fn(a.rel, len(args))(*args)

    def cmp(self, l, op, r):
        if op == "=":
            return l == r
        if op == "!=":
            return l != r
        ops = {"<": lambda a, b: a < b, ">": lambda a, b: a > b,
               "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}[op]
        return z3.Or(z3.And(Val.is_i(l), Val.is_i(r), ops(Val.iv(l), Val.iv(r))),
                     z3.And(Val.is_r(l), Val.is_r(r), ops(Val.rv(l), Val.rv(r))))

    def lit(self, b, env, locs):
        if b[0] == "pos":
            return self.atom(b[1], env, locs)
        if b[0] == "neg":                       # 通配符在否定内部量化
            inner = []
            f = self.atom(b[1], env, inner)
            return z3.Not(z3.Exists(inner, f) if inner else f)
        _, l, op, r = b
        return self.cmp(self.term(l, env, locs), op, self.term(r, env, locs))

    def unfold(self, rel, args):
        ors = []
        for r in self.by[rel]:
            env, locs = {}, []
            cs = [self.term(t, env, locs) == x for t, x in zip(r.head.terms, args)]
            cs += [self.lit(b, env, locs) for b in r.body]
            f = z3.And(cs)
            ors.append(z3.Exists(locs, f) if locs else f)
        return z3.Or(ors) if ors else z3.BoolVal(False)


def fd_axiom(enc, rel, arity, key, val):
    """函数依赖：同一 key 位上取值相同的两条 rel 事实，val 位也相同。"""
    xs = [z3.Const(f"x{i}", Val) for i in range(arity)]
    ys = [z3.Const(f"y{i}", Val) for i in range(arity)]
    p = enc.fn(rel, arity)
    same_key = z3.And([xs[i] == ys[i] for i in key])
    same_val = z3.And([xs[i] == ys[i] for i in val])
    return z3.ForAll(xs + ys, z3.Implies(z3.And(p(*xs), p(*ys), same_key), same_val))


def head_for(enc, rel, rid, S):
    """rid 号规则产出 rel(S, rid, …) 的条件（只展开该规则号的那几条）。"""
    sub = Enc([])
    sub.by, sub.fns = dict(enc.by), enc.fns
    sub.by[rel] = [r for r in enc.by[rel] if r.head.terms[1] == rid]
    k = len(sub.by[rel][0].head.terms) if sub.by[rel] else 0
    rest = [sub.fresh() for _ in range(k - 2)]
    f = sub.unfold(rel, [S, const(rid)] + rest)
    return z3.Exists(rest, f) if rest else f


def exclusive(enc, rid, axioms, timeout_ms=60000):
    """证明：不存在会话 S 使 finding(S,rid,…) 与 confirmed(S,rid,…) 同时成立。"""
    S = z3.Const("S", Val)
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(axioms)
    s.add(head_for(enc, "finding", rid, S), head_for(enc, "confirmed", rid, S))
    return s.check(), s


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from fd_assumptions import FDS
    enc = Enc(load_rules()["local"])
    for rid in sys.argv[1:] or ["G11"]:
        r0, _ = exclusive(enc, rid, [])
        ax = [fd_axiom(enc, rel, k, key, val) for rel, k, key, val, dep, _ in FDS if dep == rid]
        r1, _ = exclusive(enc, rid, ax) if ax else (r0, None)
        print(f"{rid}: 无前提 {r0}；加本规则的 FD 前提（{len(ax)} 条）{r1}")
