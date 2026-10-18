"""report — 生成单文件、可离线打开的 HTML 分析报告。

报告的设计目标不是"好看"，而是 **可质疑**：
每一条结论都必须能当场回答三个问题——
  依据哪条规范？由哪些事实推出？这些事实出自 pcap 的哪几个字节？
所以每条告警下都挂着规范条款、证明树和字节级证据。

同样重要的是三态呈现。一个会话可能是"有告警"、"未见异常"，
也可能是"部分不可判定"——后者绝不能显示成绿色。
报告层把不可判定折叠进绿色，是整条链路上最容易犯、也最致命的失真。
"""

from __future__ import annotations

import datetime as dt
import html
import json
import os
import subprocess

SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
SEV_COLOR = {"critical": "#b91c1c", "high": "#c2410c",
             "medium": "#a16207", "low": "#4d7c0f"}
STATE_COLOR = {"finding": "#b91c1c", "partial": "#a16207",
               "clean": "#15803d", "error": "#7c3aed"}

CSS = """
:root{color-scheme:light;--ink:#1c1917;--muted:#78716c;--line:#e7e5e4;
--bg:#fafaf9;--card:#fff;--accent:#0f766e;--accent-soft:#f0fdfa}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font-family:"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif;
font-size:15px;line-height:1.7}
.wrap{max-width:1180px;margin:0 auto;padding:32px 24px 80px}
header.top{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:26px}
h1{font-size:27px;margin:0 0 6px;letter-spacing:-.3px}
.sub{color:var(--muted);font-size:13.5px}
h2{font-size:19px;margin:44px 0 14px;padding-left:11px;border-left:4px solid var(--accent)}
h3{font-size:15.5px;margin:22px 0 8px}
p{margin:10px 0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:12px;margin:22px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:9px;padding:14px 16px}
.kpi .v{font-size:25px;font-weight:650;letter-spacing:-.5px}
.kpi .l{font-size:12.5px;color:var(--muted);margin-top:2px}
table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:9px;overflow:hidden;font-size:13.5px}
th,td{padding:8px 11px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f5f5f4;font-weight:600;font-size:12.5px;color:#44403c}
tr:last-child td{border-bottom:none}
code,.mono{font-family:"Cascadia Mono",Consolas,"Courier New",monospace;font-size:12.5px}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;
font-weight:600;color:#fff;white-space:nowrap}
details{background:var(--card);border:1px solid var(--line);border-radius:9px;
margin:10px 0;overflow:hidden}
details>summary{cursor:pointer;padding:12px 16px;font-weight:600;list-style:none;
display:flex;align-items:center;gap:10px;flex-wrap:wrap}
details>summary::-webkit-details-marker{display:none}
details>summary:hover{background:#fafaf9}
details[open]>summary{border-bottom:1px solid var(--line)}
.body{padding:14px 18px}
.finding{border:1px solid var(--line);border-left:4px solid #999;border-radius:7px;
padding:12px 15px;margin:11px 0;background:#fff}
.finding .hd{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:7px}
.finding .msg{font-size:14.5px;margin-bottom:9px}
.kv{display:grid;grid-template-columns:82px 1fr;gap:3px 12px;font-size:13px;margin-top:8px}
.kv dt{color:var(--muted)}
.kv dd{margin:0}
.proof{background:#1c1917;color:#e7e5e4;border-radius:7px;padding:11px 13px;
font-family:"Cascadia Mono",Consolas,monospace;font-size:12px;line-height:1.65;
white-space:pre;overflow-x:auto;margin-top:9px}
.proof .rule{color:#5eead4}
.proof .ev{color:#fbbf24}
.proof .meta{color:#a8a29e}
.matrix{font-size:11.5px}
.matrix td{text-align:center;padding:4px 3px}
.matrix td.s{text-align:left;white-space:nowrap;font-size:12px}
.hit{font-weight:700}
.ok{color:#15803d}
.note{background:var(--accent-soft);border:1px solid #99f6e4;border-radius:8px;
padding:11px 15px;font-size:13.5px;margin:12px 0}
.warnbox{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;
padding:11px 15px;font-size:13.5px;margin:10px 0}
.nabox{background:#f5f3ff;border:1px solid #ddd6fe;border-radius:8px;
padding:11px 15px;font-size:13.5px;margin:10px 0}
.muted{color:var(--muted)}
.pill{font-size:11.5px;color:var(--accent);background:var(--accent-soft);
border:1px solid #99f6e4;border-radius:999px;padding:1px 8px}
footer{margin-top:60px;padding-top:18px;border-top:1px solid var(--line);
font-size:12.5px;color:var(--muted)}
pre.dl{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px;
font-size:12px;line-height:1.6;overflow-x:auto;max-height:460px}
.tagc{display:inline-block;padding:0 6px;border-radius:4px;font-size:11px;
background:#f1f5f9;border:1px solid #cbd5e1;color:#334155;margin-left:4px;
font-family:"Cascadia Mono",Consolas,monospace}
.svgbox{background:#fff;border:1px solid var(--line);border-radius:9px;
padding:14px;margin:12px 0;overflow-x:auto}
ul.tight{margin:8px 0;padding-left:22px}
ul.tight li{margin:4px 0}
"""


_FMT_DESC = {
    "kg.ttl": "Turtle 三元组，可导入 GraphDB / Jena 做 SPARQL 查询",
    "kg.graphml": "GraphML，可用 Gephi / yEd 打开做人工探查",
    "kg.json": "节点边 JSON，供报告与前端直接消费",
}


def _esc(s) -> str:
    return html.escape(str(s))


def _sev_chip(sev: str) -> str:
    return (f'<span class="chip" style="background:{SEV_COLOR.get(sev, "#666")}">'
            f'{SEV_CN.get(sev, sev)}</span>')


def _proof_html(proof: list) -> str:
    lines = []
    for p in proof:
        pad = "  " * p["depth"]
        line = _esc(p["line"])
        if p["line"].startswith("⇐"):
            line = f'<span class="rule">{line}</span>'
        elif p["line"].startswith(("·", "（")):
            line = f'<span class="meta">{line}</span>'
        lines.append(pad + line)
        ev = p.get("evidence")
        if ev and ev.get("frame", -1) >= 0:
            # 跨会话结论的证据分布在多个 pcap 里，不标来源会让两行看起来是同一处
            src = f'{_esc(ev["session"])} ' if ev.get("session") else ""
            lines.append(pad + '  <span class="ev">└ 证据：' + src +
                         f'{_esc(ev["direction"])} 帧#{ev["frame"]} '
                         f'pcap偏移 0x{ev["file_offset"]:X} 长度 {ev["length"]}B '
                         f'[{_esc(ev["bytes"])}] {_esc(ev["label"])}</span>')
        elif ev:
            lines.append(pad + f'  <span class="meta">└ {_esc(ev["label"])}</span>')
    return '<div class="proof">' + "\n".join(lines) + "</div>"


def _finding_html(f: dict, siblings: list, weak: bool = False) -> str:
    """渲染一条告警。同一规则的多次命中折叠进同一张卡片，避免刷屏。

    `weak=True` 渲染的是 compliant-but-weak 类结论。刻意复用同一个函数：
    两类结论的字段结构完全相同，分叉成两份模板迟早会长歪。差异只在
    左边框颜色、类别标签，以及一条**必须出现**的横幅——没有那条横幅，
    读者会把一个合法配置读成违规。
    """
    color = "#7c3aed" if weak else SEV_COLOR.get(f["severity"], "#999")
    more = ""
    if siblings:
        items = "".join(f"<li class='mono'>{_esc(s['detail'])}"
                        f"<span class='muted'> ({_esc(s['subject'])})</span></li>"
                        for s in siblings)
        more = (f"<details><summary style='font-weight:500;font-size:13px;padding:8px 0'>"
                f"同一规则另有 {len(siblings)} 处命中</summary>"
                f"<ul class='tight'>{items}</ul></details>")
    caveat = (f"<dt>引用说明</dt><dd class='muted'>{_esc(f['citation_caveat'])}</dd>"
              if f.get("citation_caveat") else "")
    banner = ("" if not weak else
              '<div class="note" style="border-left:3px solid #7c3aed;margin:0 0 10px">'
              '<strong>这不是规范违规。</strong>该配置为 GB/T 38636-2020 表 2 '
              '明定的合法选项，本条结论断言的是它的一项安全属性。'
              '本类结论不计入检出率，与违规类分开统计。</div>')
    chip = ('<span class="chip" style="background:#7c3aed">合规但弱</span>'
            if weak else _sev_chip(f["severity"]))
    return f"""
<div class="finding" style="border-left-color:{color}">
  <div class="hd">{chip}
    <strong>{_esc(f['rule'])} · {_esc(f['title'])}</strong>
    <span class="pill">{_esc(f['sr'])}</span></div>
  {banner}
  <div class="msg">{_esc(f['message'])}</div>
  <dl class="kv">
    <dt>规范依据</dt><dd>{_esc(f['spec'])}
      {' '.join(f'<span class="tagc">{_esc(c)}</span>' for c in f.get('clauses', []))}</dd>
    <dt>风险影响</dt><dd>{_esc(f['impact'])}</dd>
    <dt>处置建议</dt><dd>{_esc(f['remediation'])}</dd>
    {caveat}
  </dl>
  {more}
  <details><summary style="font-weight:500;font-size:13px;padding:8px 0">
    展开证明树与字节级证据</summary>
  <div style="padding:0">{_proof_html(f['proof'])}</div></details>
</div>"""


def _state(r: dict) -> str:
    if r.get("error"):
        return "error"
    if r["findings"]:
        return "finding"
    if r["undetermined"]:
        return "partial"
    return "clean"


def _state_chip(r: dict) -> str:
    st = _state(r)
    # 合规但弱的计数挂在状态标签旁边，而不是并入告警计数。
    # 不挂出来的话，一个"未见异常"的会话可能其实全程无前向安全性，
    # 而读者从摘要行上完全看不出来。
    nw = len(r.get("weaknesses", []))
    wchip = (f'<span class="chip" style="background:#7c3aed">合规但弱 {nw}</span>'
             if nw else "")
    if st == "finding":
        counts = {}
        for f in r["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return " ".join(
            f'<span class="chip" style="background:{SEV_COLOR[k]}">{SEV_CN[k]} {v}</span>'
            for k, v in sorted(counts.items(),
                               key=lambda kv: list(SEV_COLOR).index(kv[0]))) + wchip
    text = {"partial": "部分不可判定", "clean": "未见异常（可观测范围内）",
            "error": "分析失败"}[st]
    return f'<span class="chip" style="background:{STATE_COLOR[st]}">{text}</span>{wchip}'


def _session_html(r: dict, gt: dict) -> str:
    s = r["summary"]
    certs = s.get("certs", [])
    cert_rows = "".join(
        f"<tr><td>{c['index']}（{'终端实体' if c['role'] == 'leaf' else '链上'}）</td>"
        f"<td class='mono'>{_esc(c['subject'])}</td>"
        f"<td>{_esc(c['sig_hash'])}</td>"
        f"<td>{_esc(c['key_type'])} {c['key_bits']}</td>"
        f"<td>{c['validity_days']} 天 / {_esc(c['time_status'])}</td>"
        f"<td class='mono'>{_esc('、'.join(c['sans']) or 'CN=' + c['cn'])}</td></tr>"
        for c in certs)
    cert_tbl = (f"<h3>证书链</h3><table><tr><th>位置</th><th>主体</th><th>签名摘要</th>"
                f"<th>公钥</th><th>有效期 / 状态</th><th>SAN</th></tr>{cert_rows}</table>"
                if certs else "")

    undet = "".join(
        f'<div class="warnbox">⚠ <strong>不可判定</strong>（{_esc(u["scope"])}）：'
        f'{_esc(u["reason"])}<br><span class="muted">该范围内的规则既不判阳性也不判阴性。'
        f'改善抓包完整性后可复评；握手密钥派生与 Finished 的核验属参与式判据 I（tools/msverify），本分析器不读 keylog。</span></div>'
        for u in r["undetermined"])
    na = "".join(
        f'<div class="nabox">◇ <strong>不适用</strong>（{_esc(u["scope"])}）：'
        f'{_esc(u["reason"])}<br><span class="muted">这与"不可判定"不同：'
        f'不是观测能力不足，而是该组规则在此场景下概念上不适用。</span></div>'
        for u in r.get("not_applicable", []))
    conf = "".join(
        f'<div class="nabox">✓ <strong>合规确认</strong>'
        f'（{_esc(c["rule"])}{"：" + _esc(c["title"]) if c.get("title") else ""}）：'
        f'{_esc(c["reason"])}<br><span class="muted">这是**阴性结论**，强于"未命中"：'
        f'规则前提链已走通、判据已求值并判为合规，而非因前提不成立而沉默。</span></div>'
        for c in r.get("confirmed", []))
    notes = ""
    if s.get("notes"):
        notes = ('<h3>抽取过程记录</h3><ul class="tight">' +
                 "".join(f"<li>{_esc(n)}</li>" for n in s["notes"]) + "</ul>")

    # 同规则命中折叠
    groups: dict = {}
    for f in r["findings"]:
        groups.setdefault(f["rule"], []).append(f)
    cards = "".join(_finding_html(v[0], v[1:]) for v in groups.values())

    # 合规但安全属性弱：独立成节，**排在检出结论之后**。
    # 位置是有意的：先说违规，再说风险属性，读者不会把两者混起来读。
    wgroups: dict = {}
    for f in r.get("weaknesses", []):
        wgroups.setdefault(f["rule"], []).append(f)
    wcards = "".join(_finding_html(v[0], v[1:], weak=True) for v in wgroups.values())
    weak_block = (f"<h3>合规但安全属性弱（{len(r.get('weaknesses', []))} 条）</h3>"
                  f"{wcards}" if wcards else "")

    st = r["stats"]
    cap = s.get("capture_meta", {})
    return f"""
<details {'open' if r['findings'] else ''}>
<summary><span class="mono">{_esc(r['session'])}</span> {_state_chip(r)}
  <span class="muted" style="font-weight:400;font-size:12.5px">
  {_esc(gt.get('description', ''))}</span></summary>
<div class="body">
  <table>
    <tr><th>协商版本</th><td>{_esc(s.get('negotiated_version', '—'))}</td>
        <th>客户端最高提供</th><td>{_esc(s.get('client_offered_max', '—'))}</td></tr>
    <tr><th>协商套件</th><td class="mono">{_esc(s.get('negotiated_suite', '—'))}</td>
        <th>SNI</th><td class="mono">{_esc(s.get('sni', '—'))}</td></tr>
    <tr><th>采集时刻</th><td>{_esc(str(s.get('capture_time', '—'))[:19])}
        <span class="muted">（{_esc(s.get('capture_time_source', ''))}）</span></td>
        <th>帧数 / 提供套件数</th>
        <td>{s.get('frames', 0)} 帧 / {s.get('offered_suites', 0)} 个</td></tr>
    <tr><th>抓包质量</th>
        <td>截断 {cap.get('snap_truncated_frames', 0)} 帧、重传 {cap.get('retransmits', 0)} 段、
            流数 {cap.get('flow_count', 1)}</td>
        <th>事实规模 / 耗时</th>
        <td>{st['base_facts']} 基事实 + {st['derived_facts']} 派生，
            抽取 {st['extract_ms']} ms + 推理 {st['reason_ms']} ms</td></tr>
  </table>
  {cert_tbl}
  <h3>检出结论（{len(r['findings'])} 条）</h3>
  {cards or
   '<div class="note">本会话未命中任何规则。请注意这只表示"在当前可观测范围内、'
   '在现有规则覆盖内未发现缺陷"，不等价于安全——未覆盖的检查项见文末能力边界一节。</div>'}
  {weak_block}
  {undet}{na}{conf}{notes}
</div></details>"""


def _gfinding_html(g: dict) -> str:
    color = SEV_COLOR.get(g["severity"], "#999")
    sess = "".join(f'<li class="mono">{_esc(s)}</li>' for s in g["sessions"])
    det = "、".join(str(d) for d in g["details"][:8])
    if len(g["details"]) > 8:
        det += f" …（共 {len(g['details'])} 项）"
    badge = ('<span class="chip" style="background:#7c3aed">研判提示</span>'
             if g.get("advisory") else "")
    return f"""
<div class="finding" style="border-left-color:{color}">
  <div class="hd">{_sev_chip(g['severity'])}
    <strong>{_esc(g['rule'])} · {_esc(g['title'])}</strong>
    <span class="pill">{_esc(g['sr'])}</span>
    <span class="chip" style="background:#0f766e">跨会话</span>{badge}
    <span class="muted" style="font-weight:400">涉及 {len(g['sessions'])} 个会话</span>
  </div>
  <div class="msg">{_esc(g['message'])}</div>
  <dl class="kv">
    <dt>关联主键</dt><dd class="mono">{_esc(g['key'])}</dd>
    <dt>关联取值</dt><dd class="mono">{_esc(det)}</dd>
    <dt>规范依据</dt><dd>{_esc(g['spec'])}
      {' '.join(f'<span class="tagc">{_esc(c)}</span>' for c in g.get('clauses', []))}</dd>
    <dt>风险影响</dt><dd>{_esc(g['impact'])}</dd>
    <dt>处置建议</dt><dd>{_esc(g['remediation'])}</dd>
  </dl>
  <details><summary style="font-weight:500;font-size:13px;padding:8px 0">
    展开涉及的会话与证明树</summary>
    <ul class="tight">{sess}</ul>
    {_proof_html(g['proof'])}
  </details>
</div>"""


def render(bundle: dict, scoreboard: dict, out_path: str,
           verify: dict | None = None, kg=None, kg_paths: dict | None = None,
           souffle: dict | None = None) -> str:
    results = bundle["results"]
    gt = bundle["ground_truth"]
    n_find = sum(len(r["findings"]) for r in results)
    n_hi = sum(1 for r in results for f in r["findings"]
               if f["severity"] in ("critical", "high"))
    # "未见异常"必须同时满足：无告警 **且** 无不可判定项。
    # 把不可判定算进"干净"，是报告层最容易犯的失真。
    n_clean = sum(1 for r in results if _state(r) == "clean")
    n_partial = sum(1 for r in results if _state(r) == "partial")
    total_ms = sum(r["stats"]["extract_ms"] + r["stats"]["reason_ms"] for r in results)
    total_facts = sum(r["stats"]["base_facts"] for r in results)

    rule_ids = [k for k in bundle["rule_meta"] if not k.startswith("_")]
    head = "".join(f"<th style='writing-mode:vertical-rl;padding:6px 2px'>{r}</th>"
                   for r in rule_ids)
    rows = []
    for r in results:
        got = {f["rule"] for f in r["findings"]}
        exp = set(gt.get(r["session"], {}).get("expected_rules", []))
        cells = ""
        for rid in rule_ids:
            if rid in got and rid in exp:
                cells += '<td class="hit ok">●</td>'
            elif rid in got:
                cells += '<td class="hit" style="color:#b45309">◐</td>'
            elif rid in exp:
                cells += '<td style="color:#b91c1c">✗</td>'
            else:
                cells += '<td class="muted">·</td>'
        rows.append(f"<tr><td class='s mono'>{_esc(r['session'])}</td>{cells}</tr>")

    sessions = "".join(_session_html(r, gt.get(r["session"], {})) for r in results)

    prov = bundle["params_provenance"]
    prov_rows = "".join(f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
                        for k, v in prov.items() if k != "llm_involved")
    # 派生字段的推导规则必须可见：aead/pfs/anonymous 与群的 bits 都不是
    # 任何机构登记过的内容，而是本系统自行推导的。把规则摆出来，读者才不会
    # 把"参数封闭集"误读成"IANA 这么说的"。
    deriv_rows = "".join(f"<tr><td class='mono s'>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
                         for k, v in bundle.get("params_derivations", {}).items())

    # 常驻能力声明：与样本无关，集中呈现一次
    const = []
    for r in results:
        for c in r.get("constant_limits", []):
            if c["reason"] not in const:
                const.append(c["reason"])
    const_html = "".join(f"<li>{_esc(c)}</li>" for c in const)

    vblock = ""
    if verify:
        vblock = f"""
<h2>七、自检门禁结果</h2>
<p>工具自身也要被检验。下列检查刻意制造"本该被发现却可能被漏掉"的情形，
断言系统给出正确反应——要么照样告警，要么明确判为不可判定。
运行 <code>python3 tools/verify.py</code> 可原地复现。</p>
<div class="kpis">
<div class="kpi"><div class="v" style="color:#15803d">{verify['passed']}</div>
  <div class="l">通过项</div></div>
<div class="kpi"><div class="v" style="color:{'#b91c1c' if verify['failed'] else '#78716c'}">
  {verify['failed']}</div><div class="l">失败项</div></div>
</div>
<table><tr><th>检查</th><th>验证手段</th></tr>
<tr><td>证书字段交叉验证</td><td>把从流量抠出的 DER 交给 <code>openssl x509</code> 独立解析，逐字段比对</td></tr>
<tr><td>抗规避（RFC 8446 §4.2.1）</td><td>注入 6 字节 supported_versions 伪装 TLS 1.3，断言高危告警未被抹掉且违规本身被报出</td></tr>
<tr><td>证书解析失败</td><td>破坏 DER 首字节，断言不输出"干净"结论而是判为不可判定</td></tr>
<tr><td>快照截断</td><td>模拟 <code>tcpdump -s 60</code>，断言判为不可判定</td></tr>
<tr><td>乱序重组</td><td>打乱服务端帧顺序，断言结论与基线完全一致（按序列号重组）</td></tr>
<tr><td>跨记录字节偏移</td><td>把 ServerHello 拆成两条记录，回读证据偏移处的字节并比对真实套件值</td></tr>
<tr><td>畸形输入</td><td>400 次随机变异，断言无未捕获异常</td></tr>
<tr><td>可复现性</td><td>同一输入两次分析，结论与证明树逐字节一致</td></tr>
</table>"""

    # ---------- 跨会话区块
    gfs = (bundle.get("global") or {}).get("findings", [])
    if gfs:
        try:
            from .kg import cross_session_svg
            svg = cross_session_svg(gfs)
        except Exception:
            svg = ""
        GLOBAL_BLOCK = (
            (f'<div class="svgbox">{svg}</div>' if svg else "") +
            "".join(_gfinding_html(g) for g in gfs))
    else:
        GLOBAL_BLOCK = ('<div class="note">本批样本未产生跨会话结论。'
                        '注意这同样是有信息量的：它说明各会话之间没有共享证书、'
                        '没有重复随机值、也没有同一身份换证书的情况。</div>')

    # ---------- 本体与 KG 区块
    onto = bundle.get("ontology")
    kgs = kg.stats() if kg is not None else {}
    try:
        from .kg import schema_svg
        sch = schema_svg(onto) if onto is not None else ""
    except Exception:
        sch = ""
    kind_count = {}
    if onto is not None:
        for pr in onto.predicates.values():
            kind_count[pr.kind] = kind_count.get(pr.kind, 0) + 1
    # 条款 → 规则 反查表（SpecClause 锚点的实际用途）
    clause_rows = ""
    if onto is not None:
        used = {}
        for r in results:
            for f in r["findings"]:
                for c in f.get("clauses", []):
                    used.setdefault(c, set()).add(f["rule"])
        for g in gfs:
            for c in g.get("clauses", []):
                used.setdefault(c, set()).add(g["rule"])
        for cid in sorted(used):
            c = onto.clauses.get(cid, {})
            clause_rows += (
                f"<tr><td class='mono'>{_esc(cid)}</td>"
                f"<td>{_esc(c.get('doc',''))} · {_esc(c.get('title',''))}</td>"
                f"<td>{_esc(c.get('level',''))}</td>"
                f"<td class='mono'>{_esc('、'.join(sorted(used[cid])))}</td></tr>")
    files = ""
    if kg_paths:
        for name, path in kg_paths.items():
            try:
                sz = os.path.getsize(path)
            except OSError:
                sz = 0
            files += (f"<tr><td class='mono'>{_esc(os.path.basename(path))}</td>"
                      f"<td>{sz/1024:.0f} KB</td><td>{_esc(_FMT_DESC.get(name,''))}"
                      f"</td></tr>")
    sf = ""
    if souffle:
        cmp_ = souffle.get("compare") or {}
        rows = ""
        for rel, d in (cmp_.get("relations") or {}).items():
            mark = ("<span class='ok'>逐条一致</span>" if d.get("identical")
                    else "<span style='color:#b91c1c'>存在差异</span>")
            rows += (f"<tr><td class='mono'>{_esc(rel)}</td><td>{d.get('ours', 0)}</td>"
                     f"<td>{d.get('souffle', 0)}</td><td>{mark}</td></tr>")
        v = cmp_.get("verified_on") or {}
        if rows:
            sf = f"""
<h3>双引擎一致性（已实机验证）</h3>
<p>自研求值器保证零依赖开箱即跑，生产版本的主引擎应当是 Soufflé；二者必须
<strong>语义等价</strong>，否则"演示里是对的，上生产就变了"。
同一份自动生成的 <code>cryptoimpl.dl</code>、同一批 <code>.facts</code>，
两个引擎各跑一遍，比对的是<strong>结论集合本身</strong>而不是数量——
数量相同而内容不同，是最容易蒙混过关的情形。</p>
<table><tr><th>输出关系</th><th>自研引擎</th><th>Soufflé</th><th>比对结果</th></tr>
{rows}</table>
<p class="muted" style="font-size:13px">验证环境：{_esc(v.get('engine', ''))} ｜
{_esc(v.get('host', ''))} ｜ {_esc(v.get('date', ''))}。
耗时对照：Soufflé 解释器 {v.get('souffle_interpreter_seconds', '—')} s，
自研引擎全流程（含 pcap 解析、图谱构建、报告生成）
{v.get('our_engine_full_pipeline_seconds', '—')} s。</p>
<p><strong>实跑才发现的两个问题。</strong>一是本体里有个参数名叫 <code>count</code>，
撞上 Soufflé 的聚合关键字，生成的 <code>.decl</code> 直接语法报错；
二是 Soufflé 的强类型暴露出四条规则把<strong>数字变量</strong>放进了声明为 symbol 的
结论字段——我们的求值器不做类型检查，所以一直相安无事。
后者已按 Datalog 标准做法修正（数值经 <code>num_label</code> 维度表显式转换），
代价是一次 join，收益是两个引擎跑逐字一致的规则文本，不需要任何引擎特化。
这两个问题纸面推演都发现不了，只有真的把另一个引擎跑起来才会暴露。</p>"""
        else:
            sf = (f"<p><strong>Soufflé 导出。</strong>"
                  f"{souffle.get('exported_relations', 0)} 个输入关系、"
                  f"{souffle.get('exported_facts', 0)} 条事实，"
                  f"<code>.decl</code> 的类型由本体推出而非手写；规则文本只做注释风格转换。"
                  f"本机未安装 souffle，已完成导出与自洽性校验；在装有 Soufflé 的机器上执行 "
                  f"<code>souffle -F facts -D . cryptoimpl.dl</code> 即可复现比对。</p>")
    ONTO_BLOCK = f"""
<p>本体不是文档，是 <strong>可执行的契约</strong>。抽取层发出的每条关系、
规则层引用的每个谓词，都必须在 <code>ontology/cryptoproto-onto.yaml</code> 中
声明且元数与值域一致；每条规则还必须绑定到 <code>spec_clauses.yaml</code> 中
真实存在的条款。三道门禁任一不过，系统在加载期直接报错——
关系名拼错、参数顺序写反这类问题，在没有本体时只会表现为"规则从此不再命中"，
是一种查不出来的静默失效。</p>
<div class="kpis">
<div class="kpi"><div class="v">{len(onto.classes) if onto else 0}</div><div class="l">实体类</div></div>
<div class="kpi"><div class="v">{len(onto.predicates) if onto else 0}</div><div class="l">谓词声明</div></div>
<div class="kpi"><div class="v">{len(onto.clauses) if onto else 0}</div><div class="l">规范条款</div></div>
<div class="kpi"><div class="v">{kgs.get('nodes', 0)}</div><div class="l">图谱节点</div></div>
<div class="kpi"><div class="v">{kgs.get('edges', 0)}</div><div class="l">图谱边</div></div>
</div>
<h3>本体 schema</h3>
<div class="svgbox">{sch}</div>
<h3>实例图谱构成</h3>
<table><tr><th>实体类</th><th>节点数</th><th>关系</th><th>边数</th></tr>
{''.join(f"<tr><td>{_esc(k)}</td><td>{v}</td><td class='mono'>{_esc(p)}</td><td>{n}</td></tr>"
         for (k, v), (p, n) in zip(list(kgs.get('by_class', {}).items())[:10],
                                   list(kgs.get('by_predicate', {}).items())[:10]))}
</table>
<h3>条款溯源反查</h3>
<p class="muted" style="font-size:13px">SpecClause 作为锚点的实际用途：
可以反向提问"这条规范支撑了哪些结论"。</p>
<table><tr><th>条款</th><th>出处</th><th>规范强度</th><th>支撑的规则</th></tr>
{clause_rows or '<tr><td colspan="4" class="muted">本批样本未触发任何带条款的结论</td></tr>'}
</table>
<h3>图谱导出</h3>
<table><tr><th>文件</th><th>大小</th><th>用途</th></tr>{files or
  '<tr><td colspan="3" class="muted">本次未导出</td></tr>'}</table>
{sf}
"""

    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # 样本出处取自标注文件里**采集当时**写下的记录。
    # 原先在这里现跑 `openssl version` 是错的：渲染完全可能发生在另一台机器
    # （比如 Windows 上根本没有 openssl），查到的版本与采集样本的那一个无关。
    sp = bundle.get("sample_provenance") or {}
    # 上电自检与判据库指纹：报告的"校准记录"。第三方拿同一版判据重算指纹即可核对
    # 本报告出自哪一版判据；未校准的报告带醒目标记，不得作为检查结论使用。
    st = bundle.get("selftest") or {}
    if st:
        cert = st.get("certificate") or {}
        uncal = st.get("state") != "operational"
        items = "".join(f"<li>{'✓' if i['ok'] else '✗'} {_esc(i['name'])}"
                        f"{(' — ' + _esc(i['detail'])) if i['detail'] else ''}</li>"
                        for i in st.get("items", []))
        stblock = f"""
<div class="note" style="border-left-color:{'#b91c1c' if uncal else '#15803d'}">
<strong>{'⚠ 未校准：本报告不得作为检查结论使用。' if uncal else '上电自检通过。'}</strong>
判据库指纹（SHA-256）<code class="mono">{_esc(st['criteria_fingerprint'])}</code>
{f"｜代码指纹 <code class='mono'>{_esc(st['code_fingerprint'])}</code>（{st.get('code_files', '?')} 个文件）"
 if st.get('code_fingerprint') else ''}
{f"｜基准指纹 <code class='mono'>{_esc(str(st.get('benchmark_fingerprint') or '')[:16])}…</code>"
 if st.get('benchmark_fingerprint') else ''}
{f"｜运行环境 Python {_esc(st['environment'].get('python', ''))}，{_esc(st['environment'].get('platform', ''))}"
 + (f"；实验室镜像表 {_esc(st['environment']['build_env_sha256'][:16])}…（{len(st['environment'].get('images', {}))} 个镜像）"
    if st['environment'].get('build_env_sha256') else '')
 if st.get('environment') else ''}
{f"｜自检凭证：{_esc(cert.get('issued_at', ''))}，全量门禁 {cert.get('gates_passed', '?')} 项通过"
 if cert and not uncal else ''}
<ul style="margin:6px 0 0 18px">{items}</ul>
</div>"""
    else:
        stblock = """
<div class="note" style="border-left-color:#b91c1c"><strong>⚠ 未经上电自检生成。</strong>
本报告不得作为检查结论使用。</div>"""
    doc = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>CryptoImpl-Bench 密码协议实现缺陷分析报告</title>
<style>{CSS}</style></head><body><div class="wrap">

<header class="top">
<h1>密码协议实现缺陷分析报告</h1>
<div class="sub">CryptoImpl-Bench 演示版 v0.2 ｜ 本体知识图谱 + Datalog 推理引擎 ｜
生成时间 {now}</div>
</header>
{stblock}

<div class="note">
<strong>分析范围界定。</strong>本系统检测的是「部署实例的行为是否偏离规范」——
即实现与配置缺陷，输入为纯流量（T0 层，<strong>不需要任何密钥</strong>）。
协议<em>设计</em>本身的安全性属于形式化验证工具（Tamarin / ProVerif）的领域，
侧信道与实现的时序特性亦不在本层射程之内。明确边界是为了让每一条结论都站得住。
</div>

<div class="kpis">
<div class="kpi"><div class="v">{len(results)}</div><div class="l">分析会话</div></div>
<div class="kpi"><div class="v">{n_find}</div><div class="l">检出缺陷</div></div>
<div class="kpi"><div class="v" style="color:#b91c1c">{n_hi}</div><div class="l">严重 / 高危</div></div>
<div class="kpi"><div class="v" style="color:#15803d">{n_clean}</div><div class="l">未见异常会话</div></div>
<div class="kpi"><div class="v" style="color:#a16207">{n_partial}</div><div class="l">部分不可判定</div></div>
<div class="kpi"><div class="v">{scoreboard['recall'] * 100:.0f}%</div><div class="l">对标注缺陷的检出率</div></div>
<div class="kpi"><div class="v">{scoreboard['extra']}</div><div class="l">标注外命中（待确认）</div></div>
<div class="kpi"><div class="v">{total_ms:.0f} ms</div><div class="l">全量分析耗时</div></div>
<div class="kpi"><div class="v">{total_facts}</div><div class="l">抽取基事实总数</div></div>
<div class="kpi"><div class="v" style="color:#0f766e">{len(gfs)}</div>
  <div class="l">跨会话结论（KG 独有）</div></div>
<div class="kpi"><div class="v">{kgs.get('nodes', 0)}/{kgs.get('edges', 0)}</div>
  <div class="l">图谱节点 / 边</div></div>
</div>

<div class="warnbox"><strong>指标口径。</strong>上表检出率是在
<em>与被测代码同源</em>的 {len(results)} 个自造样本上、按「注入缺陷」标注计算的，
因此它说明的是「规则按设计意图工作」，<strong>不能</strong>当作泛化性能指标。
样本里还存在非注入但确实成立的次生缺陷（例如强制 TLS 1.0 时必然协商到非 AEAD 套件），
这类命中单列为「标注外命中」逐条人工确认——算成误报会低估工具，算成命中会高估。
独立阴性语料上的精确率评测属于下一阶段工作。
</div>

<h2>一、规则命中矩阵</h2>
<p class="muted" style="font-size:13px">
<span class="ok">●</span> 命中且与标注一致 ·
<span style="color:#b45309">◐</span> 标注之外的命中（次生缺陷，需人工确认）·
<span style="color:#b91c1c">✗</span> 标注缺陷未检出 ·
<span class="muted">·</span> 未命中</p>
<table class="matrix"><tr><th>样本</th>{head}</tr>{''.join(rows)}</table>

<h2>二、逐会话分析</h2>
{sessions}

<h2>三、跨会话发现（知识图谱独有）</h2>
<p>下面这些结论，<strong>单会话规则在原理上得不出来</strong>。
D/C 组的每条规则都在一次握手的边界内闭合；而把多次会话的事实按实体对齐
（证书指纹、签发者 DN、随机值、服务身份）之后，出现了单会话视角下不存在的
可判定性。求值用的是同一个 Datalog 引擎、同样的证明树，
区别只在于事实集是全体会话的并集。</p>
{GLOBAL_BLOCK}

<h2>四、本体与知识图谱</h2>
{ONTO_BLOCK}

<h2>五、能力边界与知识来源</h2>
<p>判定链上的每一条知识都必须可溯源。本系统把知识分为三类严格分层处理：
<strong>参数封闭集</strong>（密码套件、命名群、扩展类型、签名方案）直接结构化导入，不经任何语言模型；
<strong>规范条款类</strong>用于结论溯源与报告引用，不参与快筛判定；
<strong>语义复核类</strong>（本演示未启用）只允许撤回结论、不允许新增结论，保证反馈回路单调收缩。
这一分层的目的很直接——让规则的可靠性等级稳定在 SR-1，
即判定只依赖可观测字节事实与确定性计算。</p>
<p class="muted" style="font-size:13px">这份参数表<strong>不是注册表</strong>：IANA 的 TLS Cipher Suites
注册表只有 Value / Description / DTLS-OK / Recommended / Reference / Comment 六列，
并不发布 Kx/Au/Enc/Mac 分解；而 <span class="mono">aead</span>、<span class="mono">pfs</span>、
<span class="mono">anonymous</span> 与命名群的 <span class="mono">bits</span> 更是由本系统推导得出。
因此逐字段区分三级来源——<strong>registered</strong>（IANA 登记）、
<strong>normative</strong>（标准规范表或实现侧镜像）、<strong>derived</strong>（确定性推导），
推导规则见下表。</p>
<table><tr><th>知识来源</th><th>获取方式</th></tr>{prov_rows}
<tr><td>判定链是否含 LLM 抽取</td><td><strong>否</strong></td></tr></table>

<h3>派生字段的推导规则</h3>
<p class="muted" style="font-size:13px">下列字段没有任何机构登记过，是由上面两级来源确定性推导而来。
它们是 D02/D03/D04/D06/D08/D12 的判定依据，因此推导规则本身也属于证据链的一部分。</p>
<table><tr><th>字段</th><th>推导规则</th></tr>{deriv_rows}</table>

<h3>基准样本的出处</h3>
<p class="muted" style="font-size:13px">以下记录由采集脚本在<strong>生成样本当时</strong>写入
<code>samples/ground_truth.json</code>，不是本报告渲染时现查的。</p>
<table><tr><th>项</th><th>内容</th></tr>
<tr><td>生成方式</td><td>{_esc(sp.get("method", "未记录"))}</td></tr>
<tr><td>OpenSSL</td><td class="mono">{_esc(sp.get("openssl", "未记录"))}</td></tr>
<tr><td>Python / cryptography</td>
    <td class="mono">{_esc(sp.get("python", "?"))} / {_esc(sp.get("cryptography", "?"))}</td></tr>
<tr><td>采集平台</td><td class="mono">{_esc(sp.get("platform", "未记录"))}</td></tr>
<tr><td>采集时间</td><td class="mono">{_esc(sp.get("generated_at", "未记录"))}</td></tr>
<tr><td>口径声明</td><td>{_esc(sp.get("note", ""))}</td></tr>
</table>

<h3>本版本明确<em>不</em>覆盖的检查项</h3>
<p class="muted" style="font-size:13.5px">不写出来，「未见异常」就会被读成「没问题」。</p>
<ul class="tight">{const_html}
<li>协议设计层面的安全性证明（属 Tamarin / ProVerif 的领域）</li>
<li>侧信道与时序特性</li>
<li>握手内数字签名算法的合规性（signature_algorithms / CertificateVerify）</li>
<li>随机数与 nonce 跨会话复用（R 组规则，下一阶段）</li>
<li>密钥派生与 Finished 校验（K 组规则，需 T1 层密钥日志）</li>
</ul>

<h2>六、规则程序全文</h2>
<p class="muted" style="font-size:13px">规则以 Datalog 表达，与引擎实现解耦；
引擎在加载期做元数一致性、安全性与分层性检查，规则写错即报错而非静默失效。
更换合规基线（等保 / 商密 / CA-B BR）只需替换文件顶部的策略事实。
当前共 {bundle['rule_count']} 个规则 ID / {bundle['clause_count']} 条子句。</p>
<pre class="dl">{_esc(bundle['program'])}</pre>
{vblock}

<footer>
CryptoImpl-Bench 演示版 v0.4 ｜ 样本采集环境：{_esc(sp.get("openssl", "未记录"))} ·
Python {_esc(sp.get("python", "?"))} · cryptography {_esc(sp.get("cryptography", "?"))} ·
采集于 {_esc(sp.get("generated_at", "未记录"))}<br>
本报告中每一条结论均可展开至规则、支撑事实与 pcap 字节偏移，供逐条复核。
</footer>
</div></body></html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    return out_path
