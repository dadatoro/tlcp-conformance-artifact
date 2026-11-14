#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""absence — 语义否定的静态盘点，以及 SR 等级的机械化部分。

**这个模块要解决的问题**

SR（Soundness Rating）声称可从规则形式机械判定：否定深度越深、被否定的
谓词越不可靠，误报风险越高。Soufflé 的分层（stratification）分析确实能
机械算出否定深度——但它只看得见**语法**否定，即规则体里写出来的 `not`。

一个名为 `ext_absent` 的谓词语法上完全正向，stratum 深度算出来是 0，
而它的实际稳健性等级是最低的一档：`ext_absent` 为真的依据是"抽取层扫了
一遍没找到"，否定被挪进了抽取器，引擎从头到尾看不见。这类谓词比显式
`not` **更危险**，因为显式否定至少能被看见、能被分层分析计入。

所以"SR 可机械计算"这句话如果不加限定，是一个可被直接反驳的过度主张。
本模块补上缺口的**可机械化那一半**：本体里每个谓词都必须声明
`encodes_absence`（加载期强制），于是"哪些正向原子其实在消费一个否定"
就变成可以静态扫出来的了。

**仍然不可机械化的那一半**：标注本身对不对。一个建模者把 `lacks_validation`
标成 `encodes_absence: false`，本模块无话可说。门禁强制的是声明齐备，
不是声明正确——后者没有预言机。论文中陈述该度量时必须带这条限定。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RuleNegation:
    """单条规则的否定盘点。"""
    rid: str
    syntactic: list = field(default_factory=list)   # 规则体里写出的 not
    semantic: list = field(default_factory=list)    # 正向消费的缺失编码谓词

    @property
    def has_hidden(self) -> bool:
        return bool(self.semantic)

    @property
    def visible_depth(self) -> int:
        """Soufflé 分层分析看得见的否定个数。"""
        return len(self.syntactic)

    @property
    def effective_depth(self) -> int:
        """计入语义否定后的否定个数。"""
        return len(self.syntactic) + len(self.semantic)


def scan_rule(rule, onto) -> RuleNegation:
    """盘点一条规则的语法否定与语义否定。

    语义否定的判定逐原子进行、并考虑实参取值：
    `cke_layout(S, B, "bare")` 消费的是"线上缺少 u16 长度前缀"这一否定，
    而 `cke_layout(S, B, "u16_prefixed")` 消费的是一个积极事实。
    只按谓词名一刀切会把后者也算进去，报告就失去分辨力。
    """
    out = RuleNegation(rid=getattr(rule, "rid", "?"))
    for item in rule.body:
        if not item or item[0] not in ("pos", "neg"):
            continue
        kind, atom = item[0], item[1]
        p = onto.predicates.get(atom.rel)
        if p is None:
            continue
        if kind == "neg":
            out.syntactic.append(atom.rel)
        elif p.atom_encodes_absence(atom.terms):
            out.semantic.append(str(atom))
    return out


def scan(rules, onto) -> list:
    return [scan_rule(r, onto) for r in rules]


def hidden_negation_report(rules, onto) -> dict:
    """汇总：哪些规则含引擎看不见的否定。

    返回的 `hidden` 是论文里该报的那张表——它说明的是
    "语法否定深度"与"有效否定深度"在本规则集上的差距有多大。
    差距为 0 才能说 stratum 深度单独够用；不为 0 就必须带限定。
    """
    scans = scan(rules, onto)
    hidden = [s for s in scans if s.has_hidden]
    return {
        "n_rules": len(scans),
        "n_with_syntactic": sum(1 for s in scans if s.syntactic),
        "n_with_hidden": len(hidden),
        "hidden": sorted(
            ({"rid": s.rid,
              "visible_depth": s.visible_depth,
              "effective_depth": s.effective_depth,
              "hidden_atoms": s.semantic} for s in hidden),
            key=lambda d: d["rid"]),
        "absence_predicates": sorted(
            p.name for p in onto.predicates.values()
            if p.encodes_absence in ("true", "conditional")),
    }
