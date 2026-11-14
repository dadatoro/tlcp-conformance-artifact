"""kg — 把本体化事实装配成知识图谱，并导出 / 可视化。

为什么要有这一层
----------------
单会话规则在一次握手的边界内闭合。把多次会话的事实按 **实体** 对齐之后
（证书指纹、签发者 DN、随机值、服务身份），出现了单会话视角下不存在的
可判定性：同一张证书铺在几台主机上、某个 CA 的缺陷波及了哪些业务、
两次握手的随机数是否逐字节相同。X 组规则就跑在这张图上。

图的 schema 不是另写的，而是直接来自本体声明：每个谓词自己说明了
它映射成节点属性还是边。一份声明，KG 与 Soufflé 导出共用。

导出格式（全部手写，不引入 rdflib / networkx —— 保持零依赖）：
  * Turtle  —— 可导入任何三元组库 / GraphDB 做 SPARQL 查询
  * GraphML —— 可用 Gephi / yEd 打开做人工探查
  * JSON    —— 报告与前端直接消费
"""

from __future__ import annotations

import html
import json
import os
from collections import defaultdict

CLASS_COLOR = {
    "Session": "#0f766e", "Certificate": "#b45309", "Issuer": "#7c3aed",
    "Endpoint": "#0369a1", "DnsName": "#15803d", "RandomValue": "#b91c1c",
    "CipherSuite": "#4d7c0f", "ProtocolVersion": "#a16207",
    "NamedGroup": "#0e7490", "Extension": "#78716c",
    "Finding": "#b91c1c", "CrossSessionFinding": "#7f1d1d",
    # 合规但弱另用一色，且刻意不用红系 —— 它不是缺陷
    "Weakness": "#7c3aed",
    "Rule": "#1f2937", "SpecClause": "#334155",
}


class KnowledgeGraph:
    def __init__(self, onto):
        self.onto = onto
        self.nodes: dict = {}          # id -> {cls, key, props}
        self.edges: list = []          # (s, pred, o)
        self._edge_set: set = set()

    # ------------------------------------------------------------ 构建
    def node(self, cls: str, key, **props) -> str:
        nid = self.onto.iri(cls, key)
        n = self.nodes.setdefault(nid, {"cls": cls, "key": str(key), "props": {}})
        n["props"].update({k: v for k, v in props.items() if v is not None})
        return nid

    def edge(self, s: str, pred: str, o: str) -> None:
        k = (s, pred, o)
        if k not in self._edge_set:
            self._edge_set.add(k)
            self.edges.append(k)

    def add_facts(self, facts) -> None:
        """按本体的 graph 声明把事实装配成图。"""
        for item in facts:
            rel, tup = item[0], item[1]
            p = self.onto.predicates.get(rel)
            if not p or not p.graph:
                continue
            si = p.graph.get("subject")
            if si is None or si >= len(tup):
                continue
            scls = p.args[si].cls
            if not scls:                # 主语不是实体（如策略阈值），不入图
                continue
            sid = self.node(scls, tup[si])
            for idx, name in (p.graph.get("props") or {}).items():
                i = int(idx)
                if i < len(tup):
                    self.nodes[sid]["props"][name] = tup[i]
            e = p.graph.get("edge")
            if e:
                oi = int(e["object"])
                ocls = p.args[oi].cls
                if ocls and oi < len(tup):
                    oid = self.node(ocls, tup[oi])
                    self.edge(sid, e["pred"], oid)

    def add_findings(self, results: list, meta: dict) -> None:
        """把单会话结论投影进图。

        finding 与 weakness **都要进**，但用不同的节点类，绝不合并成一类：
        图是要被查询的，`Finding` 这个类若混进合规配置，任何一句"数一数
        有多少缺陷"的查询都会静默多算。

        ⚠ weakness 一度完全没有进图，而本体里它的 `graph: {subject: 0}`
        声明与 finding **逐字相同**——本体许下了投影承诺、实现没兑现，
        且没有任何门禁看得见。这与"注释写了承诺、实现没跟上"是同一类
        失效，只是载体换成了本体。已补 T18 的图投影断言。
        """
        for r in results:
            sid = self.node("Session", r["session"])
            self._project(r, r["findings"], sid, "Finding", "detectedIn")
            self._project(r, r.get("weaknesses", []), sid,
                          "Weakness", "observedIn")

    def _project(self, r: dict, items: list, sid, node_cls: str,
                 edge_pred: str) -> None:
        for f in items:
            fid = self.node(node_cls, f"{r['session']}:{f['rule']}:{f['subject']}",
                            rule=f["rule"], severity=f["severity"],
                            title=f["title"], detail=str(f["detail"]))
            self.edge(fid, edge_pred, sid)
            rid = self.node("Rule", f["rule"], title=f["title"],
                            severity=f["severity"], sr=f["sr"])
            self.edge(fid, "byRule", rid)
            for cid in f.get("clauses", []):
                c = self.onto.clauses.get(cid, {})
                cl = self.node("SpecClause", cid, doc=c.get("doc"),
                               title=c.get("title"), level=c.get("level"),
                               url=c.get("url"))
                self.edge(rid, "groundedIn", cl)
            # 结论指向它所讨论的实体（证书 / 套件），便于反查
            subj = str(f["subject"])
            if len(subj) == 16 and all(ch in "0123456789abcdef" for ch in subj):
                self.edge(fid, "concerns", self.node("Certificate", subj))
            elif subj.startswith("0x"):
                self.edge(fid, "concerns", self.node("CipherSuite", subj))

    def add_global_findings(self, gfindings: list) -> None:
        for g in gfindings:
            gid = self.node("CrossSessionFinding", f"{g['rule']}:{g['key']}",
                            rule=g["rule"], severity=g["severity"],
                            title=g["title"], sessions=len(g["sessions"]))
            rid = self.node("Rule", g["rule"], title=g["title"],
                            severity=g["severity"], sr=g["sr"])
            self.edge(gid, "byRule", rid)
            for cid in g.get("clauses", []):
                c = self.onto.clauses.get(cid, {})
                cl = self.node("SpecClause", cid, doc=c.get("doc"),
                               title=c.get("title"), level=c.get("level"),
                               url=c.get("url"))
                self.edge(rid, "groundedIn", cl)
            for s in g["sessions"]:
                self.edge(gid, "spansSession", self.node("Session", s))

    # ------------------------------------------------------------ 统计
    def stats(self) -> dict:
        by_cls = defaultdict(int)
        for n in self.nodes.values():
            by_cls[n["cls"]] += 1
        by_pred = defaultdict(int)
        for _, p, _ in self.edges:
            by_pred[p] += 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "by_class": dict(sorted(by_cls.items(), key=lambda kv: -kv[1])),
                "by_predicate": dict(sorted(by_pred.items(), key=lambda kv: -kv[1]))}

    # ------------------------------------------------------------ 导出
    def to_turtle(self) -> str:
        ns = self.onto.namespace
        out = [f"@prefix ex: <{ns}> .",
               "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .",
               "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .",
               "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .", ""]
        out.append("# ---- 本体（类）")
        for cls, d in self.onto.classes.items():
            out.append(f'ex:{cls} a rdfs:Class ; rdfs:label "{d.get("label", cls)}" .')
        out.append("")
        out.append("# ---- 实例")
        adj = defaultdict(list)
        for s, p, o in self.edges:
            adj[s].append((p, o))
        for nid, n in self.nodes.items():
            subj = f"ex:{_esc_iri(nid)}"
            lines = [f"a ex:{n['cls']}", f'rdfs:label "{_esc_lit(n["key"])}"']
            for k, v in n["props"].items():
                if isinstance(v, (int, float)):
                    lines.append(f'ex:{k} {v}')
                else:
                    lines.append(f'ex:{k} "{_esc_lit(v)}"')
            for p, o in adj.get(nid, []):
                lines.append(f"ex:{p} ex:{_esc_iri(o)}")
            out.append(subj + " " + " ;\n    ".join(lines) + " .")
        return "\n".join(out) + "\n"

    def to_graphml(self) -> str:
        out = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
               '  <key id="cls" for="node" attr.name="class" attr.type="string"/>',
               '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
               '  <key id="pred" for="edge" attr.name="predicate" attr.type="string"/>',
               '  <graph id="G" edgedefault="directed">']
        for nid, n in self.nodes.items():
            out.append(f'    <node id="{html.escape(nid)}">'
                       f'<data key="cls">{html.escape(n["cls"])}</data>'
                       f'<data key="label">{html.escape(n["key"])}</data></node>')
        for i, (s, p, o) in enumerate(self.edges):
            out.append(f'    <edge id="e{i}" source="{html.escape(s)}" '
                       f'target="{html.escape(o)}">'
                       f'<data key="pred">{html.escape(p)}</data></edge>')
        out += ["  </graph>", "</graphml>"]
        return "\n".join(out) + "\n"

    def to_json(self) -> dict:
        return {"namespace": self.onto.namespace,
                "nodes": [{"id": k, **v} for k, v in self.nodes.items()],
                "edges": [{"s": s, "p": p, "o": o} for s, p, o in self.edges],
                "stats": self.stats()}

    def export(self, outdir: str) -> dict:
        os.makedirs(outdir, exist_ok=True)
        paths = {}
        for name, data in (("kg.ttl", self.to_turtle()),
                           ("kg.graphml", self.to_graphml()),
                           ("kg.json", json.dumps(self.to_json(), ensure_ascii=False,
                                                  indent=1))):
            p = os.path.join(outdir, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(data)
            paths[name] = p
        return paths


def _esc_iri(s: str) -> str:
    return s.replace(" ", "_").replace('"', "")


def _esc_lit(s) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


# ------------------------------------------------------------------ 可视化
# 本体 schema 图的手工坐标与关系。提到模块级是因为 **报告的 SVG 与桌面端的
# 画布必须用同一份排布** —— 两处各排一次，迟早会长成两张不一样的图。
SCHEMA_POS = {
    "CipherSuite": (430, 40),
    "Endpoint": (130, 90), "Issuer": (960, 90),
    "Session": (430, 180), "Certificate": (740, 180), "Rule": (1140, 180),
    "DnsName": (130, 265), "Finding": (960, 265),
    "Weakness": (960, 490),
    "SpecClause": (1140, 330),
    "RandomValue": (430, 340), "ProtocolVersion": (620, 340),
    "CrossSessionFinding": (830, 420),
}

SCHEMA_EDGES = [
    ("Session", "servedBy", "Endpoint"),
    ("Session", "requestedName", "DnsName"),
    ("Session", "presentsCertificate", "Certificate"),
    ("Session", "clientRandom", "RandomValue"),
    ("Session", "negotiatedSuite", "CipherSuite"),
    ("Session", "negotiatedVersion", "ProtocolVersion"),
    ("Certificate", "issuedBy", "Issuer"),
    ("Certificate", "coversName", "DnsName"),
    ("Finding", "detectedIn", "Session"),
    ("Finding", "concerns", "Certificate"),
    ("Finding", "byRule", "Rule"),
    ("Weakness", "observedIn", "Session"),
    ("Weakness", "byRule", "Rule"),
    ("CrossSessionFinding", "spansSession", "Session"),
    ("CrossSessionFinding", "byRule", "Rule"),
    ("Rule", "groundedIn", "SpecClause"),
]


def schema_svg(onto) -> str:
    """本体 schema 图：类与它们之间的关系。坐标手工排布，保证可读。"""
    pos = dict(SCHEMA_POS)
    edges = list(SCHEMA_EDGES)
    W, H = 1290, 470
    out = [f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" '
           f'style="width:100%;height:auto;font-family:Segoe UI,PingFang SC,sans-serif">',
           '<defs><marker id="ah" markerWidth="9" markerHeight="7" refX="9" refY="3.5" '
           'orient="auto"><polygon points="0 0, 9 3.5, 0 7" fill="#9ca3af"/></marker></defs>']
    for a, p, b in edges:
        x1, y1 = pos[a]; x2, y2 = pos[b]
        dx, dy = x2 - x1, y2 - y1
        L = max((dx * dx + dy * dy) ** 0.5, 1)
        ox, oy = dx / L * 62, dy / L * 24
        out.append(f'<line x1="{x1 + ox:.0f}" y1="{y1 + oy:.0f}" '
                   f'x2="{x2 - ox:.0f}" y2="{y2 - oy:.0f}" stroke="#cbd5e1" '
                   f'stroke-width="1.4" marker-end="url(#ah)"/>')
        # 标签沿线错位摆放（从 Session 出发的放 40% 处，其余放 60% 处），
        # 否则多条线在中点附近会把文字叠在一起
        t = {"Session": 0.40, "CrossSessionFinding": 0.26}.get(a, 0.62)
        mx, my = x1 + dx * t, y1 + dy * t - 5
        out.append(f'<text x="{mx:.0f}" y="{my:.0f}" font-size="10.5" fill="#64748b" '
                   f'text-anchor="middle">{html.escape(p)}</text>')
    for cls, (x, y) in pos.items():
        c = CLASS_COLOR.get(cls, "#475569")
        label = onto.classes.get(cls, {}).get("label", cls)
        cid = onto.classes.get(cls, {}).get("id", "")
        out.append(f'<rect x="{x - 62}" y="{y - 20}" width="124" height="40" rx="8" '
                   f'fill="{c}" opacity="0.10" stroke="{c}" stroke-width="1.4"/>')
        out.append(f'<text x="{x}" y="{y - 3}" font-size="12" font-weight="600" '
                   f'fill="{c}" text-anchor="middle">{html.escape(cls)}</text>')
        out.append(f'<text x="{x}" y="{y + 12}" font-size="10" fill="#64748b" '
                   f'text-anchor="middle">{html.escape(str(cid))} {html.escape(label)}</text>')
    out.append("</svg>")
    return "\n".join(out)


def cross_session_svg(gfindings: list, max_items: int = 5) -> str:
    """跨会话结论的 hub-spoke 图：中心是被共享的实体，辐条是涉及的会话。"""
    items = gfindings[:max_items]
    if not items:
        return ""
    def rows_of(g):
        return max(1, (min(len(g["sessions"]), 8) + 3) // 4)

    heights = [rows_of(g) * 46 + (22 if len(g["sessions"]) > 8 else 0) + 26
               for g in items]
    W, H = 1290, sum(heights) + 20
    out = [f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" '
           f'style="width:100%;height:auto;font-family:Segoe UI,PingFang SC,sans-serif">']
    y0 = 16
    for i, g in enumerate(items):
        cy = y0 + heights[i] / 2
        color = {"critical": "#b91c1c", "high": "#c2410c",
                 "medium": "#a16207", "low": "#4d7c0f"}.get(g["severity"], "#475569")
        key = str(g["key"])
        short = key if len(key) <= 26 else key[:24] + "…"
        out.append(f'<rect x="20" y="{cy - 26}" width="250" height="52" rx="9" '
                   f'fill="{color}" opacity="0.12" stroke="{color}" stroke-width="1.6"/>')
        out.append(f'<text x="145" y="{cy - 6}" font-size="12.5" font-weight="700" '
                   f'fill="{color}" text-anchor="middle">{html.escape(g["rule"])} · '
                   f'{html.escape(g["title"][:14])}</text>')
        out.append(f'<text x="145" y="{cy + 12}" font-size="10.5" fill="#475569" '
                   f'text-anchor="middle" font-family="monospace">{html.escape(short)}</text>')
        sess = g["sessions"][:8]
        extra = len(g["sessions"]) - len(sess)
        nrow = rows_of(g)
        top = cy - (nrow * 46) / 2 + 4
        for j, s in enumerate(sess):
            sx = 360 + (j % 4) * 228
            sy = top + (j // 4) * 46
            out.append(f'<line x1="272" y1="{cy}" x2="{sx - 4}" y2="{sy + 12}" '
                       f'stroke="{color}" stroke-width="1" opacity="0.45"/>')
            out.append(f'<rect x="{sx}" y="{sy}" width="214" height="24" rx="6" '
                       f'fill="#ffffff" stroke="#cbd5e1"/>')
            out.append(f'<text x="{sx + 8}" y="{sy + 16}" font-size="10.5" '
                       f'fill="#334155" font-family="monospace">'
                       f'{html.escape(s[:28])}</text>')
        if extra > 0:
            out.append(f'<text x="362" y="{top + nrow * 46 + 12:.0f}" font-size="10.5" '
                       f'fill="#64748b">…另有 {extra} 个会话</text>')
        y0 += heights[i]
    out.append("</svg>")
    return "\n".join(out)


def build(results: list, gfindings: list, onto, meta: dict) -> KnowledgeGraph:
    kg = KnowledgeGraph(onto)
    for r in results:
        kg.add_facts(r.get("_facts_ev", []))
    kg.add_findings(results, meta)
    kg.add_global_findings(gfindings)
    return kg
