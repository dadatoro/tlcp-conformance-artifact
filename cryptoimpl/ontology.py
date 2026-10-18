"""ontology — 本体加载、加载期门禁、以及 KG / Soufflé 的共用 schema。

本体在这里不是"文档"，而是 **可执行的契约**。三道门禁：

  1. **事实门禁**：抽取层发出的每条关系必须已声明，元数一致，
     枚举型参数的取值必须落在值域内。关系名拼错、参数顺序写反这类错误，
     在没有本体时只会表现为"规则从此不再命中"——一种静默失效。
  2. **规则门禁**：规则程序里出现的每个谓词必须已声明。
  3. **溯源门禁**：每条规则必须至少绑定一个真实存在的 SpecClause。
     引用不到条款的结论，在评审场合等于没有依据。

同一份声明还供两处消费：KG 构建（每个谓词声明了怎么变成节点/边/属性）
与 Soufflé 导出（`.decl` 的类型由参数的 datatype/class 推出）。
一份 schema，三处使用，避免三处各自漂移。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ONTO_DIR = os.path.join(ROOT, "ontology")



# evidence: required 的精确豁免（谓词, 第 2 个参数取值）。见 Ontology.check_evidence。
EVIDENCE_EXEMPT = {("protocol_profile", "unknown")}

class OntologyError(ValueError):
    """本体门禁失败。"""


class _StrictLoader(yaml.SafeLoader):
    """拒绝重复键的 YAML 加载器。

    PyYAML 默认对重复键取**最后一个**，不报错也不警告。本体与条款库是
    人工维护的长文件，同一个谓词名或条款 ID 写两遍完全可能发生，而后果是
    前一份声明被静默丢弃——如果丢掉的恰好是被引用的那一份，表现出来就是
    "规则明明写了却不生效"。（实例：A-P1 开工时发现 `RFC5280#4.1.1.2`
    在 spec_clauses.yaml 里出现两次，取值不同，一直是后者生效。）
    """


def _no_duplicates(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise OntologyError(
                f"YAML 中键 `{key}` 重复定义（第 {key_node.start_mark.line + 1} 行）。"
                f"PyYAML 会静默取最后一个，被覆盖的那份声明将无声失效。")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


@dataclass
class Arg:
    name: str
    cls: str | None = None
    datatype: str | None = None
    enum: str | None = None
    # 来源等级。registered = IANA 登记内容；normative = 标准规范表或实现侧
    # 镜像；derived = 由前两级确定性推导；observed = 直接读自报文字节。
    # 之所以声明在参数级而非谓词级：suite/11 一条谓词里就同时含三种来源，
    # 而 aead/pfs/anon 这些判定依据恰恰是推导值——标成"注册表"会让证明树
    # 的叶子说谎。None 表示该参数不属于参数封闭集（如会话标识）。
    tier: str | None = None

    @property
    def is_number(self) -> bool:
        return self.datatype == "int"

    def souffle_type(self) -> str:
        return "number" if self.is_number else "symbol"


@dataclass
class Predicate:
    name: str
    id: str
    kind: str
    evidence: str
    args: list
    graph: dict
    doc: str = ""
    # 该谓词为真时，是否断言了"某物不存在 / 未观测到"。三取值：
    #   "false"       不编码缺失
    #   "true"        每条元组都编码缺失
    #   "conditional" 仅当某参数取特定值时编码缺失（取值范围见 absence_when）
    #
    # 为什么必须显式声明：Soufflé 的分层分析只能看见**语法**否定。一个
    # 名为 `lacks_x` / `ext_absent` 的谓词语法正向、语义否定，stratum 深度
    # 算出来是 0，而它的实际稳健性等级是最低的一档——否定被挪进了抽取层，
    # 引擎看不见。这类谓词比显式 `not` 危险，因为显式否定至少能被看见。
    # 该识别无法自动化（名字不可靠，见 cert_not_before_epoch），只能由
    # 建模者逐条回答，因此做成加载期强制字段：答错了留下可追责的记录，
    # 不答则加载失败。
    encodes_absence: str = "false"
    absence_when: dict | None = None      # {"arg": 参数名, "values": [...]}
    absence_note: str = ""

    @property
    def arity(self) -> int:
        return len(self.args)

    @property
    def absence_arg_index(self) -> int | None:
        if not self.absence_when:
            return None
        names = [a.name for a in self.args]
        try:
            return names.index(self.absence_when["arg"])
        except ValueError:
            return None

    def atom_encodes_absence(self, terms) -> bool:
        """给定一个原子的实参，判断这次使用是否落在"编码缺失"的取值上。

        这是 `encodes_absence` 做成机器可读的意义所在：
        `cke_layout(S, B, "bare")` 消费的是缺失（线上没有 u16 长度前缀），
        而 `cke_layout(S, B, "u16_prefixed")` 消费的是一个积极事实。
        只按谓词名一刀切会把后者也算成隐藏否定，SR 报告就失去分辨力。

        变量位置无法静态判定，**保守地算作可能命中**——宁可高报隐藏否定，
        不可漏报。
        """
        if self.encodes_absence == "true":
            return True
        if self.encodes_absence != "conditional":
            return False
        i = self.absence_arg_index
        if i is None or i >= len(terms):
            return True
        term = terms[i]
        # ⚠ `datalog.Var` 是 `str` 的子类，`isinstance(term, str)` 对变量也为真，
        #    会把 `cke_layout(S, B, Layout)` 里的变量当成常量字面量去比值域，
        #    比不中就返回 False——保守回退反而变成了漏报。必须用 `type() is`。
        if type(term) is not str and not isinstance(term, (int, float, bool)):
            return True                    # 变量：无法静态判定，保守算命中
        allowed = [str(v) for v in (self.absence_when or {}).get("values", [])]
        return str(term) in allowed


@dataclass
class Ontology:
    namespace: str
    version: str
    classes: dict
    enums: dict
    predicates: dict
    clauses: dict = field(default_factory=dict)

    # ------------------------------------------------------------ 门禁
    def check_fact(self, rel: str, tup: tuple, where: str = "") -> None:
        p = self.predicates.get(rel)
        if p is None:
            raise OntologyError(
                f"关系 `{rel}` 未在本体中声明{('（' + where + '）') if where else ''}。"
                f"未声明的关系无法进入 KG，也无法导出 Soufflé，"
                f"且拼写错误会表现为规则静默失效，因此在此拦截。")
        if len(tup) != p.arity:
            raise OntologyError(
                f"关系 `{rel}` 元数不符：本体声明 {p.arity}，实得 {len(tup)}")
        for i, (a, v) in enumerate(zip(p.args, tup)):
            if a.enum:
                allowed = self.enums[a.enum]
                if v not in allowed and str(v) not in [str(x) for x in allowed]:
                    raise OntologyError(
                        f"关系 `{rel}` 第 {i} 参数 `{a.name}` 取值 {v!r} "
                        f"不在值域 {a.enum}={allowed} 内")
            if a.is_number and not isinstance(v, (int, float)):
                raise OntologyError(
                    f"关系 `{rel}` 第 {i} 参数 `{a.name}` 应为数值，实得 {v!r}")

    def check_facts(self, facts: list, where: str = "") -> None:
        for item in facts:
            rel, tup = item[0], item[1]
            self.check_fact(rel, tup, where)
            if len(item) > 2:
                self.check_evidence(rel, item[2], where, tup)

    def check_evidence(self, rel: str, ev, where: str = "", tup: tuple = ()) -> None:
        """``evidence: required`` 的谓词，每条事实都必须带能落到 pcap 字节的证据。

        审稿意见 M10（2026-10-17）：此前 ``evidence`` 声明只存不查。
        "能落到字节"指：证据非空、帧号 ≥ 1、文件偏移 ≥ 0、长度 > 0。
        证据缺失不是"少一条说明"，而是这条结论的证明树叶子悬空，故按本体违规拒载。
        """
        p = self.predicates.get(rel)
        if p is None or p.evidence != "required":
            return
        # 唯一豁免：未观测到 ServerHello 时剖面只能判 unknown，此时"没有字节"本身就是结论，
        # 无处可指（T7 模糊测试 2026-10-17 抓到：门禁把这类会话整体判成分析失败）。
        # 豁免按 (谓词, 取值) 精确列出，不放宽其它任何事实。
        if (rel, tup[1] if len(tup) > 1 else None) in EVIDENCE_EXEMPT:
            return
        ok = (isinstance(ev, dict) and isinstance(ev.get("frame"), int) and ev["frame"] >= 1
              and isinstance(ev.get("file_offset"), int) and ev["file_offset"] >= 0
              and isinstance(ev.get("length"), int) and ev["length"] > 0)
        if not ok:
            raise OntologyError(
                f"{where}：谓词 `{rel}` 声明 evidence: required，但该事实的证据"
                f"{'缺失' if not ev else '不能落到 pcap 字节'}（{ev!r:.120}）")

    def check_emitted_kinds(self, rels) -> None:
        """抽取层发出的关系不得声明为 ``kind: derived``。

        本体里 ``derived`` 的含义是"**规则**推导所得"。一个由抽取层直接发出
        的关系若被误标为 derived，本地求值不会有任何异常——它照样是事实——
        但 Soufflé 导出会把它当成规则产物而**不写 .facts**，于是所有以它为
        前提的规则在 Soufflé 侧集体失去前提。表现出来是"两个引擎结果不一致"，
        根因却在本体标注，排查方向会被完全带偏。

        `kx_branch` 就这样错标过一次，害 G07/G08 在 Soufflé 侧少报 4 条。
        """
        bad = [r for r in rels
               if r in self.predicates and self.predicates[r].kind == "derived"]
        if bad:
            raise OntologyError(
                f"抽取层发出的关系 {sorted(bad)} 在本体中被标为 kind: derived"
                f"（= 规则推导所得）。这会让 Soufflé 导出不为它们写 .facts，"
                f"以它们为前提的规则将在另一个引擎上静默失效。"
                f"抽取层的确定性计算结果应标为 computed。")

    def check_rules(self, rules: list) -> None:
        """规则程序里的每个谓词都必须已声明，且元数一致。"""
        for r in rules:
            atoms = [r.head] + [it[1] for it in r.body if it[0] in ("pos", "neg")]
            for a in atoms:
                p = self.predicates.get(a.rel)
                if p is None:
                    raise OntologyError(
                        f"规则 {r.rid} 使用了未声明的谓词 `{a.rel}`")
                if len(a.terms) != p.arity:
                    raise OntologyError(
                        f"规则 {r.rid} 中 `{a.rel}` 元数 {len(a.terms)} "
                        f"与本体声明的 {p.arity} 不符")

    def check_rule_clauses(self, meta: dict) -> list:
        """每条规则必须绑定至少一个真实存在的 SpecClause。

        另含**条款成熟度门禁**：若某条规则绑定的条款尚未对照标准正式文本
        核验（`checked` 为空），该规则必须带 `advisory: true`。
        本方法的全部价值建立在条款可追溯上——用二手资料整理的条款去下
        "违反规范"的结论，是在拿判定的可信度冒险。把它做成加载期门禁，
        才不至于依赖谁记得住哪几条还没核。
        """
        problems = []
        for rid, m in meta.items():
            if rid.startswith("_"):
                continue
            ids = m.get("clauses") or []
            if not ids:
                problems.append(f"规则 {rid} 未绑定任何 SpecClause")
                continue
            unchecked = []
            for cid in ids:
                if cid not in self.clauses:
                    problems.append(f"规则 {rid} 引用了不存在的条款 `{cid}`")
                elif not (self.clauses[cid].get("checked") or ""):
                    unchecked.append(cid)
            if unchecked and not m.get("advisory"):
                problems.append(
                    f"规则 {rid} 依赖尚未核对标准原文的条款 {unchecked}，"
                    f"必须标 advisory: true（核对后回填该条款的 checked 字段即可解除）")
        if problems:
            raise OntologyError("溯源门禁未通过：\n  - " + "\n  - ".join(problems))
        return sorted({c for m in meta.values() if isinstance(m, dict)
                       for c in (m.get("clauses") or [])})

    # ------------------------------------------------------------ IRI
    def iri(self, cls: str, key) -> str:
        slug = re.sub(r"[^A-Za-z0-9_.:*@\-]", "_", str(key))
        return f"{cls}/{slug}"

    def class_of_arg(self, rel: str, idx: int) -> str | None:
        p = self.predicates.get(rel)
        if not p or idx >= p.arity:
            return None
        return p.args[idx].cls


# 名字里暗示"缺失"的词根。命中不代表该谓词就编码缺失（`cert_not_before_epoch`
# 的 not 是 X.509 字段名的一部分），只用来**要求写明理由**：名字像缺失却判为
# false 的，必须给出 absence_note。抓的是"明显该标却漏标"这一类反向错误。
#
# ⚠ 启发式只能抓名字露了马脚的。真正危险的是名字完全正常、语义却是缺失的
#    谓词——那类只能靠逐条声明，这也是该字段必须强制的原因。
ABSENCE_HINT_WORDS = {
    "no", "not", "non", "lack", "lacks", "missing", "absent", "without",
    "omitted", "unknown", "unparsable", "incomplete", "truncated", "gap",
    "none", "empty", "fail", "failed",
}

ABSENCE_VALUES = {"true", "false", "conditional"}


def _norm_absence(pred: str, v) -> str:
    """把 YAML 的 true/false 布尔与 "conditional" 字符串归一为字符串。

    YAML 1.1 会把裸 `yes`/`no`/`on`/`off` 也当布尔，所以这里统一收口，
    不在各消费方各自判断类型。
    """
    if isinstance(v, bool):
        return "true" if v else "false"
    s = str(v).strip().lower()
    if s not in ABSENCE_VALUES:
        raise OntologyError(
            f"谓词 `{pred}` 的 encodes_absence={v!r} 非法，"
            f"只能是 {sorted(ABSENCE_VALUES)}")
    return s


def load(onto_dir: str = ONTO_DIR) -> Ontology:
    with open(os.path.join(onto_dir, "cryptoproto-onto.yaml"), encoding="utf-8") as f:
        raw = yaml.load(f, Loader=_StrictLoader)
    with open(os.path.join(onto_dir, "spec_clauses.yaml"), encoding="utf-8") as f:
        clauses = yaml.load(f, Loader=_StrictLoader)["clauses"]

    enums_raw = raw["enums"]

    def mk_arg(a: dict) -> Arg:
        dt = a.get("datatype")
        en = a.get("enum")
        # 取值全为整数的枚举（如 Flag01）在 Soufflé 里必须声明为 number，
        # 否则规则里的 `cert_ca_flag(F, 1)` 会因字面量类型不符而编译失败。
        if en and all(isinstance(v, int) for v in enums_raw.get(en, [])):
            dt = "int"
        return Arg(a["name"], a.get("class"), dt, en, a.get("tier"))

    preds = {}
    for name, d in raw["predicates"].items():
        args = [mk_arg(a) for a in d["args"]]
        if "encodes_absence" not in d:
            raise OntologyError(
                f"谓词 `{name}` 未声明 `encodes_absence`。\n"
                f"  每个谓词都必须回答：这条事实为真时，它是否断言了"
                f"『某物不存在 / 未观测到』？\n"
                f"  取值 true / false / conditional；后者需配 absence_when。\n"
                f"  这道门禁不能判断答案对不对，只能强制答案存在——"
                f"编码缺失的谓词若不标出，它承载的否定就对 Soufflé 的"
                f"分层分析完全隐身，SR 等级会被算高。")
        preds[name] = Predicate(
            name, d["id"], d["kind"], d.get("evidence", "none"),
            args, d.get("graph", {}), d.get("doc", ""),
            _norm_absence(name, d["encodes_absence"]),
            d.get("absence_when"), d.get("absence_note", ""))

    # 本体自身的自洽性：参数引用的类与枚举必须存在
    classes, enums = raw["classes"], raw["enums"]

    # 谓词 ID 必须唯一。看着像"编号卫生"，实则是契约的完整性：ID 是谓词在
    # 论文、KG schema 图与条款矩阵里的对外标识，撞号会让"R29"同时指向两个
    # 东西，而三处消费方各自解析、谁都不会报错——典型的静默失效。
    # （A-P0 把 20 个新谓词从 R23 起编号，与既有谓词全线相撞，正是缺这道门禁。）
    seen: dict = {}
    for name, d in raw["predicates"].items():
        if d["id"] in seen:
            raise OntologyError(
                f"谓词 ID `{d['id']}` 被 `{seen[d['id']]}` 与 `{name}` 同时使用。"
                f"ID 是谓词的对外标识，必须唯一。")
        seen[d["id"]] = name
    cls_ids: dict = {}
    for name, d in classes.items():
        if d.get("id") in cls_ids:
            raise OntologyError(
                f"类 ID `{d['id']}` 被 `{cls_ids[d['id']]}` 与 `{name}` 同时使用")
        cls_ids[d.get("id")] = name

    TIERS = {"registered", "normative", "derived", "observed"}
    for p in preds.values():
        for a in p.args:
            if a.cls and a.cls not in classes:
                raise OntologyError(f"谓词 {p.name} 的参数 {a.name} 引用了未定义的类 {a.cls}")
            if a.enum and a.enum not in enums:
                raise OntologyError(f"谓词 {p.name} 的参数 {a.name} 引用了未定义的枚举 {a.enum}")
            if a.tier is not None and a.tier not in TIERS:
                raise OntologyError(
                    f"谓词 {p.name} 的参数 {a.name} 的 tier={a.tier!r} 非法，"
                    f"只能是 {sorted(TIERS)}")
            # ⚠ 这一条必须留在内层循环里。它原先写在 `if p.kind == "closed_set"`
            #    块内、内层 for 之外，于是 `a` 是循环结束后残留的**最后一个**
            #    参数——这道门禁实际上只检查了每个谓词的最后一个参数，
            #    首个参数漏声明类型照样放行。
            if not a.cls and not a.datatype and not a.enum:
                raise OntologyError(f"谓词 {p.name} 的参数 {a.name} 缺少类型声明")
        # 参数封闭集类谓词的每个参数都必须声明来源等级。
        # 不强制会退回到"笼统称作注册表"的老问题：判定依据里混着推导值，
        # 而证明树的叶子看不出区别。
        if p.kind == "closed_set":
            missing = [a.name for a in p.args if a.tier is None]
            if missing:
                raise OntologyError(
                    f"谓词 {p.name} 声明为 closed_set，但参数 {missing} 未标 tier。"
                    f"封闭集里混着 registered/normative/derived 三种来源，"
                    f"不逐参数标明，依赖它的规则就无法说清结论的出处。")

    # ---------------------------------------------------------- 缺失语义门禁
    # 强制的是**声明齐备**，不是声明正确——后者没有预言机，只能靠人读。
    # 但有三件事可以机械保证，而且每一件都堵过一类真实失效：
    #   ① conditional 的取值必须落在该参数的值域内 —— 值域一改、标注不跟，
    #      标注就会静默失效（`cke_layout` 的值域漂移已经发生过一次）；
    #   ② 名字暗示缺失却判 false 的，必须写明理由 —— 抓漏标；
    #   ③ absence_when 不得残留在非 conditional 的谓词上 —— 抓改了一半。
    absence_problems = []
    for p in preds.values():
        arg_names = [a.name for a in p.args]

        if p.encodes_absence == "conditional":
            w = p.absence_when
            if not isinstance(w, dict) or "arg" not in w or "values" not in w:
                absence_problems.append(
                    f"{p.name}: encodes_absence=conditional 必须配 "
                    f"absence_when: {{arg: <参数名>, values: [...]}}")
            else:
                if w["arg"] not in arg_names:
                    absence_problems.append(
                        f"{p.name}: absence_when.arg=`{w['arg']}` 不是该谓词的参数"
                        f"（实有 {arg_names}）")
                else:
                    a = p.args[arg_names.index(w["arg"])]
                    vals = w["values"]
                    if not isinstance(vals, list) or not vals:
                        absence_problems.append(
                            f"{p.name}: absence_when.values 必须是非空列表")
                    elif a.enum:
                        domain = [str(x) for x in enums.get(a.enum, [])]
                        stray = [v for v in vals if str(v) not in domain]
                        if stray:
                            absence_problems.append(
                                f"{p.name}: absence_when.values 中 {stray} "
                                f"不在参数 `{a.name}` 的值域 {a.enum}={domain} 内。"
                                f"值域改了而标注没跟上，标注就会静默失效。")
        elif p.absence_when is not None:
            absence_problems.append(
                f"{p.name}: encodes_absence={p.encodes_absence} 却残留 "
                f"absence_when，说明改了一半。")

        if p.encodes_absence in ("true", "conditional") and not p.absence_note:
            absence_problems.append(
                f"{p.name}: 声明了编码缺失，必须用 absence_note 写明"
                f"「编码的是什么缺失、由谁判定」。消费方要据此决定能否正向使用它。")

        if p.encodes_absence == "false":
            hit = set(p.name.split("_")) & ABSENCE_HINT_WORDS
            if hit and not p.absence_note:
                absence_problems.append(
                    f"{p.name}: 名字里的 {sorted(hit)} 暗示缺失语义，却判为 "
                    f"false 且未说明理由。若确实是积极观测，请在 absence_note "
                    f"里写清它与『缺失』的区别（例：cert_unparsable 是"
                    f"『解析失败』这一已发生事件，不是『没有证书』）。")

    if absence_problems:
        raise OntologyError(
            "缺失语义门禁未通过：\n  - " + "\n  - ".join(absence_problems))

    return Ontology(raw["namespace"], str(raw["version"]), classes, enums,
                    preds, clauses)


# Soufflé 的保留字。本体里的参数名如果撞上它们，生成的 .decl 会直接语法报错——
# 这类问题在纸面上看不出来，只有真的跑一次 Soufflé 才会暴露（`count` 就是这么发现的）。
SOUFFLE_RESERVED = {
    "count", "sum", "min", "max", "mean", "all", "as", "autoinc", "band", "bnot",
    "bor", "bshl", "bshr", "bxor", "cat", "contains", "decl", "else", "end",
    "eqrel", "false", "float", "functor", "if", "inline", "input", "land", "lnot",
    "lor", "lxor", "match", "nil", "number", "ord", "output", "override", "plan",
    "pragma", "printsize", "range", "record", "strlen", "substr", "symbol",
    "to_float", "to_number", "to_string", "true", "type", "unsigned", "init",
    "component", "namespace", "limitsize", "choice", "brie", "btree", "nullary",
}


def souffle_name(name: str) -> str:
    return name + "_" if name.lower() in SOUFFLE_RESERVED else name


def souffle_decl(p: Predicate) -> str:
    inner = ", ".join(f"{souffle_name(a.name)}:{a.souffle_type()}" for a in p.args)
    return f".decl {p.name}({inner})"


def check_souffle_names(onto: "Ontology") -> list:
    """报告哪些参数名撞上了 Soufflé 保留字（已自动加下划线规避，仅作提示）。"""
    hits = []
    for p in onto.predicates.values():
        for a in p.args:
            if a.name.lower() in SOUFFLE_RESERVED:
                hits.append(f"{p.name}.{a.name}")
        if p.name.lower() in SOUFFLE_RESERVED:
            hits.append(f"关系名 {p.name}")
    return sorted(hits)
