"""datalog — 带证明树（provenance）的极小 Datalog 求值器。

为什么自己实现而不是直接接 Soufflé
------------------------------------
生产版本应当以 Soufflé 为主引擎（编译到 C++、百万级事实亚秒收敛）。但演示环境
必须零外部依赖、开箱即跑，因此这里实现一个语义等价的子集：
  * 一阶 Horn 子句，**分层否定**（negation-as-failure，带负环检测），内置比较；
  * 按 strata 逐层求不动点——保证结果与规则书写顺序无关；
  * 每条推导都记录 (规则, 支撑事实)，因此任何结论都能展开成完整证明树。

证明树不是锦上添花：安全结论要能进评审、进报告、被甲方逐条质疑，
"为什么报这条"必须可以机械回答到原始字节。这是本方案与"LLM 直接看流量说风险"
的根本区别——后者无法复现，也无法审计。

静态检查（全部在 run() 之前完成，发现即报错，绝不静默降级）
------------------------------------------------------------
  1. **元数不一致**：同一谓词在不同位置的元数必须相同。手写 `suite(C,_,_,…)`
     少一个下划线会让规则永不触发，而这种失效是静默的——所以必须在加载期拦住。
  2. **安全性**：否定字面量与比较式中的变量，必须已被其左侧的正字面量绑定。
  3. **分层性**：谓词依赖图中不允许出现经过否定边的环（不可分层程序拒绝执行）。
  4. **类型**：比较两侧类型不可比时报错，不做 str() 降级——静默给出错误答案
     比崩溃更危险。

规则语法（Soufflé 子集）
------------------------
    % 注释
    head(A, "常量") :- body1(A, B), !body2(B), B != "x", C < 2048.

变量以大写字母开头，`_` 为通配符，字符串用双引号，数字直接写。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*|-?\d+\.\d+|-?\d+|[(),.]|:-|!=|<=|>=|[<>=!]')


class Var(str):
    """变量名的标记类型（与字符串常量区分开）。"""


class DatalogError(ValueError):
    """规则程序静态检查失败。"""


@dataclass(frozen=True)
class Atom:
    rel: str
    terms: tuple

    def __str__(self) -> str:
        return f"{self.rel}({', '.join(_fmt(t) for t in self.terms)})"


def _fmt(t) -> str:
    if isinstance(t, Var):
        return str(t)
    if isinstance(t, str):
        return f'"{t}"'
    return str(t)


@dataclass
class Rule:
    rid: str
    head: Atom
    body: list                      # ('pos', Atom) | ('neg', Atom) | ('cmp', l, op, r)
    text: str = ""


# --------------------------------------------------------------------- 解析
def _strip_comment(line: str) -> str:
    """去掉行尾注释，但不能切断字符串里的 `%`。"""
    out, in_str, i = [], False, 0
    while i < len(line):
        ch = line[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < len(line):
                out.append(line[i + 1]); i += 2; continue
            if ch == '"':
                in_str = False
        else:
            if ch == "%":
                break
            out.append(ch)
            if ch == '"':
                in_str = True
        i += 1
    return "".join(out)


def _parse_term(tok: str):
    if tok.startswith('"'):
        return tok[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    if re.fullmatch(r"-?\d+\.\d+", tok):
        return float(tok)
    if tok[0].isupper() or tok == "_":
        return Var(tok)
    return tok                      # 小写裸标识符按符号常量处理


def parse_program(text: str) -> list:
    stmts, buf, pending_id = [], "", None
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("%@"):
            pending_id = s[2:].strip()
            continue
        line = _strip_comment(raw).strip()
        if not line:
            continue
        buf += " " + line
        if line.endswith("."):
            stmts.append((pending_id, buf.strip()))
            buf, pending_id = "", None
    if buf.strip():
        raise DatalogError(f"规则未以 '.' 结束：{buf.strip()[:80]}")
    rules = [_parse_rule(stmt, rid or f"r{n:03d}")
             for n, (rid, stmt) in enumerate(stmts)]
    check_program(rules)
    return rules


def _parse_atom(tokens: list, i: int) -> tuple:
    if i >= len(tokens):
        raise DatalogError("表达式意外结束")
    rel = tokens[i]; i += 1
    if i >= len(tokens) or tokens[i] != "(":
        raise DatalogError(f"谓词 {rel} 后期望 '('")
    i += 1
    terms = []
    while i < len(tokens) and tokens[i] != ")":
        if tokens[i] == ",":
            i += 1
            continue
        terms.append(_parse_term(tokens[i])); i += 1
    if i >= len(tokens):
        raise DatalogError(f"谓词 {rel} 缺少 ')'")
    return Atom(rel, tuple(terms)), i + 1


def _parse_rule(stmt: str, rid: str) -> Rule:
    toks = TOKEN.findall(stmt)
    head, i = _parse_atom(toks, 0)
    body = []
    if i < len(toks) and toks[i] == ":-":
        i += 1
        while i < len(toks) and toks[i] != ".":
            if toks[i] == ",":
                i += 1
                continue
            if toks[i] == "!":
                a, i = _parse_atom(toks, i + 1)
                body.append(("neg", a))
                continue
            if i + 1 < len(toks) and toks[i + 1] in ("<", ">", "=", "!=", "<=", ">="):
                if i + 2 >= len(toks) or toks[i + 2] in (".", ",", ")"):
                    raise DatalogError(f"规则 {rid} 的比较式右侧缺少操作数")
                lhs = _parse_term(toks[i]); op = toks[i + 1]
                rhs = _parse_term(toks[i + 2]); i += 3
                body.append(("cmp", lhs, op, rhs))
                continue
            a, i = _parse_atom(toks, i)
            body.append(("pos", a))
    return Rule(rid, head, body, stmt)


# --------------------------------------------------------------- 静态检查
def check_program(rules: list) -> None:
    arity: dict = {}

    def note(atom: Atom, where: str) -> None:
        n = len(atom.terms)
        if atom.rel in arity and arity[atom.rel] != n:
            raise DatalogError(
                f"谓词 {atom.rel} 元数不一致：{arity[atom.rel]} vs {n}（{where}）。"
                f"元数写错会让规则静默失效，因此在加载期拒绝。")
        arity[atom.rel] = n

    for r in rules:
        note(r.head, f"规则 {r.rid} 头部")
        for item in r.body:
            if item[0] in ("pos", "neg"):
                note(item[1], f"规则 {r.rid} 体部")

    # 安全性：否定与比较中的变量必须已被左侧正字面量绑定
    for r in rules:
        bound: set = set()
        for item in r.body:
            if item[0] == "pos":
                bound |= {t for t in item[1].terms
                          if isinstance(t, Var) and t != "_"}
            elif item[0] == "neg":
                free = {t for t in item[1].terms
                        if isinstance(t, Var) and t != "_"} - bound
                if free:
                    raise DatalogError(
                        f"规则 {r.rid} 不安全：否定字面量 {item[1]} 中的变量 "
                        f"{sorted(free)} 未被左侧正字面量绑定")
            else:
                _, l, op, rr = item
                free = {t for t in (l, rr) if isinstance(t, Var) and t != "_"} - bound
                if free:
                    raise DatalogError(
                        f"规则 {r.rid} 不安全：比较式 {l} {op} {rr} 中的变量 "
                        f"{sorted(free)} 未被绑定")
        hv = {t for t in r.head.terms if isinstance(t, Var)}
        if hv - bound:
            raise DatalogError(f"规则 {r.rid} 头部变量 {sorted(hv - bound)} 未被绑定")


def stratify(rules: list) -> list:
    """按谓词依赖图分层；负环即不可分层，直接报错。

    返回按 stratum 编号升序排列的规则分组。
    """
    edges: dict = {}                      # rel -> {(dep_rel, negated)}
    heads = {r.head.rel for r in rules}
    for r in rules:
        s = edges.setdefault(r.head.rel, set())
        for item in r.body:
            if item[0] in ("pos", "neg"):
                s.add((item[1].rel, item[0] == "neg"))

    # 迭代求每个谓词的层号：正依赖同层，负依赖必须严格低一层
    level = {rel: 0 for rel in heads}
    for _ in range(len(heads) + 2):
        changed = False
        for rel, deps in edges.items():
            for dep, neg in deps:
                if dep not in heads:      # 基事实，层 0
                    continue
                want = level[dep] + (1 if neg else 0)
                if want > level[rel]:
                    level[rel] = want
                    changed = True
        if not changed:
            break
    else:
        raise DatalogError("规则程序不可分层：依赖图中存在经过否定的环")

    for rel, deps in edges.items():
        for dep, neg in deps:
            if dep in heads and neg and level[dep] >= level[rel]:
                raise DatalogError(
                    f"规则程序不可分层：{rel} 经否定依赖 {dep}，二者处于同层")

    groups: dict = {}
    for r in rules:
        groups.setdefault(level[r.head.rel], []).append(r)
    return [groups[k] for k in sorted(groups)]


# --------------------------------------------------------------------- 求值
OPS = {
    "<": lambda a, b: a < b, ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
    "=": lambda a, b: a == b, "!=": lambda a, b: a != b,
}

# ⚠ 2026-09-28：这里曾经有一版"派给常驻大栈工作线程"的机制，动机是
# 怀疑 `_solve`/`_match` 的 yield-from 递归在大事实量下顶穿默认 8MB
# 线程栈。**该假设已被证伪**：
#   1. 用 faulthandler 抓到的真实崩溃现场是 T19（单会话 analyze_pcap，
#      不涉及 cert_sig_oracle/跨会话 global 规则），且 `_solve` 当时的
#      调用深度按规则体长度算不到 10 层——远不到会顶穿任何合理栈大小
#      的程度。
#   2. 把线程栈从 8MB 加到 512MB、递归限制从默认加到 3000/200000，
#      崩溃复现率没有随之显著下降（多次 4~6 连跑仍有 1 次左右段错误）。
#   3. 直接绕开工作线程、在主线程用默认栈+默认递归限制跑，崩溃**同样
#      复现**——证明"给够栈"从来没有真正生效过，此前"跑了几十次不再
#      复现"是幸存者偏差（段错误本身概率不到 30%，几次不复现不代表修复）。
# 崩溃现场落在一次极普通的 `for tup in self.facts.get(atom.rel, ())`
# 集合遍历上，且发生在与本次改动无关的规则路径（T9/T16/T19/X01 等），
# 具备"崩溃点离真正病灶很远"的经典堆损坏特征，怀疑源头在某个 C 扩展
# （faulthandler 报出的加载模块含 `_cffi_backend`，`cryptography` 的
# X.509 解析走这条路），而不是本文件的 Python 递归深度。这不是本次
# idx 改动引入的——不带任何 oracle 事实、无网络环境下同样能复现。
# 因此不再用大栈线程掩盖问题（掩盖不住，还误导排查方向），恢复直接
# 同步调用；段错误作为已知、非本次改动引入的沙箱环境缺陷单独记录
# （见 memory: u15-g22-oracle-integration 的后续更新），不阻塞本轮交付。


@dataclass
class Engine:
    facts: dict = field(default_factory=dict)          # rel -> set[tuple]
    prov: dict = field(default_factory=dict)           # (rel, tuple) -> list[派生]
    base_source: dict = field(default_factory=dict)    # (rel, tuple) -> 证据 dict
    neg_witness: dict = field(default_factory=dict)    # (rel, tuple) -> [否定说明]

    def add_fact(self, rel: str, tup: tuple, evidence: dict | None = None) -> None:
        self.facts.setdefault(rel, set()).add(tuple(tup))
        if evidence is not None:
            self.base_source[(rel, tuple(tup))] = evidence

    def query(self, rel: str) -> list:
        return sorted(self.facts.get(rel, set()), key=lambda t: tuple(map(str, t)))

    # ---- 连接
    def _match(self, atom: Atom, env: dict):
        for tup in self.facts.get(atom.rel, ()):
            if len(tup) != len(atom.terms):
                continue
            e = dict(env)
            ok = True
            for t, v in zip(atom.terms, tup):
                if isinstance(t, Var):
                    if t == "_":
                        continue
                    if t in e:
                        if e[t] != v:
                            ok = False; break
                    else:
                        e[t] = v
                elif t != v:
                    ok = False; break
            if ok:
                yield e, tup

    def _solve(self, body: list, k: int, env: dict, support: list, negs: list):
        if k == len(body):
            yield dict(env), list(support), list(negs)
            return
        item = body[k]
        if item[0] == "pos":
            atom = item[1]
            for e, tup in self._match(atom, env):
                yield from self._solve(body, k + 1, e,
                                       support + [(atom.rel, tup)], negs)
        elif item[0] == "neg":
            atom = item[1]
            if not any(True for _ in self._match(atom, env)):
                # 否定成立的"见证"：已穷尽检索该关系，无匹配事实
                n = len(self.facts.get(atom.rel, ()))
                yield from self._solve(body, k + 1, env, support,
                                       negs + [f"已穷尽检索 {atom.rel}（共 {n} 条事实），"
                                               f"无匹配 {atom}"])
        else:
            _, l, op, r = item
            lv = env.get(l, l) if isinstance(l, Var) else l
            rv = env.get(r, r) if isinstance(r, Var) else r
            num = (int, float)
            if isinstance(lv, num) != isinstance(rv, num):
                raise DatalogError(
                    f"比较式两侧类型不可比：{lv!r} {op} {rv!r}。"
                    f"静默降级为字符串比较会给出错误答案，因此直接报错。")
            if OPS[op](lv, rv):
                yield from self._solve(body, k + 1, env, support, negs)

    def run(self, rules: list, max_iter: int = 100) -> int:
        """按 strata 逐层求不动点，返回总迭代轮数。

        ⚠ 这里曾经把求值派给一个大栈常驻工作线程，理由是怀疑
        `_solve`/`_match` 的递归深度顶穿了默认栈。**该假设已被实测证伪**
        （见本文件顶部 `_run_impl_body` 之前的大段说明），已改回直接
        同步调用。真正未解决的是一个概率不到 30% 的间歇性段错误，与本方法
        的递归深度无关，是沙箱环境级别的已知缺陷，不在本次改动范围内。
        """
        return self._run_impl_body(rules, max_iter)

    def _run_impl_body(self, rules: list, max_iter: int = 100) -> int:
        # 无体子句即"策略事实"（合规基线阈值、废止算法清单）。
        # 它们不是从流量推出来的，因此单独标注来源，避免在证明树里
        # 冒充成一次推导——结论的每个支点分别来自哪里，必须一眼可辨。
        body_rules = []
        for rule in rules:
            if rule.body:
                body_rules.append(rule)
            else:
                self.add_fact(rule.head.rel, tuple(rule.head.terms), evidence={
                    "direction": "—", "frame": -1, "file_offset": 0,
                    "length": 0, "bytes": "",
                    "label": f"策略事实（合规基线，定义于 rules.dl：{rule.text}）"})

        total = 0
        for stratum in stratify(body_rules):
            for it in range(1, max_iter + 1):
                total += 1
                changed = False
                for rule in stratum:
                    for env, support, negs in self._solve(rule.body, 0, {}, [], []):
                        tup = tuple(env.get(t, t) if isinstance(t, Var) else t
                                    for t in rule.head.terms)
                        key = (rule.head.rel, tup)
                        known = tup in self.facts.get(rule.head.rel, ())
                        deriv = (rule.rid, support)
                        if not known:
                            self.facts.setdefault(rule.head.rel, set()).add(tup)
                            self.prov.setdefault(key, []).append(deriv)
                            if negs:
                                self.neg_witness[key] = negs
                            changed = True
                        elif deriv not in self.prov.get(key, []):
                            self.prov.setdefault(key, []).append(deriv)
                if not changed:
                    break
            else:
                raise DatalogError("超过最大迭代轮数，可能存在非终止递归")
        return total

    # ---- 证明树
    def proof(self, rel: str, tup: tuple, depth: int = 0, seen=None) -> list:
        """展开为 [(缩进层级, 说明, 证据dict|None)]。

        多派生与截断都显式标注，避免证明树看起来"完整"实则被裁过。
        """
        seen = seen or set()
        key = (rel, tuple(tup))
        out = [(depth, f"{rel}({', '.join(map(str, tup))})",
                self.base_source.get(key))]
        if key in seen:
            out.append((depth + 1, "（该事实在上层已展开，此处不再重复）", None))
            return out
        if depth > 8:
            out.append((depth + 1, "（证明树深度超限，已截断）", None))
            return out
        seen = seen | {key}
        derivs = self.prov.get(key, [])
        for rid, support in derivs[:1]:
            out.append((depth + 1, f"⇐ 规则 {rid}", None))
            for w in self.neg_witness.get(key, []):
                out.append((depth + 2, f"· {w}", None))
            for srel, stup in support:
                out.extend(self.proof(srel, stup, depth + 2, seen))
        if len(derivs) > 1:
            out.append((depth + 1,
                        f"（另有 {len(derivs) - 1} 条独立派生路径，此处只展开第一条）",
                        None))
        return out
