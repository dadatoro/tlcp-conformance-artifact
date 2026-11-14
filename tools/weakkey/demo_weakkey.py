#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""demo_weakkey — 同一份 pcap，冻结主流水线与弱私钥扩展判据并排对照。

  python tools/weakkey/demo_weakkey.py [pcap ...]      # 默认跑 tools/weakkey/samples/*.pcap
  python tools/weakkey/demo_weakkey.py --html out.html # 另出一份 HTML 报告

不改主程序：先原样调用 cryptoimpl.analyze.analyze_pcap（冻结规则、冻结指纹），
再对同一 pcap 链上每张证书跑 weakscalar，并把公钥点的字节位置换算到 TCP 流偏移，
与主流水线证据坐标同一口径。扩展判据的结论**单列**，不并入主流水线的 findings。
"""

from __future__ import annotations

import argparse
import glob
import html
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from cryptoimpl.analyze import analyze_pcap, load_rules       # noqa: E402
from cryptoimpl.facts import load_params                     # noqa: E402
from cryptoimpl import certder as CD                          # noqa: E402
import weakkey_scan as S                                      # noqa: E402
import weakscalar as W                                        # noqa: E402

LABEL = {W.WEAK: "不符合：私钥可由公开证书恢复", W.NOT_IN_RANGE: "未见小标量（仅排除 |d| ≤ 2³²）",
         W.UNDECIDABLE: "不可判定", "not_applicable": "不适用（非 EC 公钥）"}


def run(path, registry, bundle, bits):
    t = time.time()
    main = analyze_pcap(path, registry, bundle)
    main_ms = (time.time() - t) * 1000
    from cryptoimpl.pcapio import read_pcap
    cdir, sdir, _ = read_pcap(path)
    ext = []
    for who, idx, der, off in S.pcap_chains(path):
        r = S.scan_der(der, f"{who}_chain[{idx}]", bits)
        if "pubkey_point_off" in r:
            so = off + r["pubkey_point_off"]                  # 公钥点在 TCP 流内的偏移
            d = sdir if who == "server" else cdir
            assert d.data[so:so + r["pubkey_point_len"]] == der[r["pubkey_point_off"]:
                                                               r["pubkey_point_off"] + r["pubkey_point_len"]]
            r["stream_off"] = so
            r["frame"], r["file_offset"] = d.locate(so)         # 与主流水线 _ev 同一换算
        r["direction"], r["chain_idx"] = who, idx
        ext.append(r)
    return main, main_ms, ext


def print_one(path, main, main_ms, ext):
    sm = main["summary"]
    print("=" * 96)
    print(f"{os.path.basename(path)}   剖面 {sm.get('profile', '—')}   "
          f"版本 {sm.get('negotiated_version', '—')}   套件 {sm.get('negotiated_suite', '—')}")
    print(f"── 主流水线（冻结规则，未改动，{main_ms:.0f} ms）")
    for f in main["findings"]:
        print(f"   不符合  {f.get('rule'):<5} {f.get('title', '')[:60]}")
    for u in main["undetermined"]:
        print(f"   不可判定 {u.get('scope', ''):<12} {u.get('reason', '')[:56]}")
    print("   弱私钥：主流水线规则库没有这一判据，上面没有、也不可能有相关结论")
    print("── 扩展判据 WK1：证书公钥小标量私钥（tools/weakkey，未并入冻结流水线）")
    for r in ext:
        tag = LABEL.get(r["status"], r["status"])
        d = f"d = {r['d_small']}" if r["status"] == W.WEAK else ""
        print(f"   {r['direction']}_chain[{r['chain_idx']}]  {r.get('curve', ''):<10} {tag:<26} {d}")
        print(f"      主体  {r['subject'][:70]}")
        if "stream_off" in r:
            print(f"      证据  帧 {r['frame']} · pcap 文件偏移 {r['file_offset']} · "
                  f"{r['pubkey_point_len']} 字节（SPKI 公钥点；{r['direction']} 流偏移 {r['stream_off']}）")
        if r["status"] == W.WEAK:
            print(f"      复验  {r['independent_check']}：独立实现由 d 重算公钥与证书逐字节一致；"
                  f"耗时 {r.get('elapsed_s', 0)} s")


def html_report(rows, bits, out):
    def esc(s):
        return html.escape(str(s))
    parts = ["<!doctype html><meta charset='utf-8'><title>弱私钥扩展判据 · 演示</title><style>"
             ":root{color-scheme:light}body{font:14px/1.55 -apple-system,'Microsoft YaHei',sans-serif;"
             "margin:32px;color:#1d2733;background:#fff}h1{font-size:22px}h2{font-size:17px;margin:28px 0 8px}"
             "table{border-collapse:collapse;width:100%;margin:6px 0 4px}td,th{border:1px solid #d6dde5;"
             "padding:6px 9px;text-align:left;vertical-align:top}th{background:#f1f4f8}"
             ".bad{color:#b4232c;font-weight:600}.ok{color:#1a7f4b}.na{color:#6b7785}"
             ".box{border:1px solid #d6dde5;border-radius:8px;padding:10px 14px;margin:8px 0;background:#fafbfc}"
             "code{font-family:Consolas,monospace;font-size:13px}td.nw,th{white-space:nowrap}</style>",
             "<h1>同一份流量：冻结主流水线 vs 弱私钥扩展判据</h1>",
             f"<p class='na'>扩展判据 WK1 搜索区间 |d| ≤ 2^{bits}；命中即给出私钥 d 并经独立实现复验。"
             f"未命中只排除该区间，不构成私钥强度合规的结论。扩展判据未并入冻结流水线。</p>"]
    for path, main, main_ms, ext in rows:
        sm = main["summary"]
        parts.append(f"<h2>{esc(os.path.basename(path))}</h2><div class='na'>剖面 {esc(sm.get('profile', '—'))} · "
                     f"版本 {esc(sm.get('negotiated_version', '—'))} · 套件 {esc(sm.get('negotiated_suite', '—'))}</div>")
        mrows = "".join(f"<tr><td class='bad nw'>不符合</td><td>{esc(f.get('rule'))}</td><td>{esc(f.get('title', ''))}</td></tr>"
                        for f in main["findings"])
        mrows += "".join(f"<tr><td class='na nw'>不可判定</td><td>{esc(u.get('scope', ''))}</td><td>{esc(u.get('reason', ''))}</td></tr>"
                         for u in main["undetermined"])
        parts.append("<div class='box'><b>主流水线</b>（冻结规则，未改动）<table><tr><th>结论</th><th>规则/范围</th>"
                     f"<th>说明</th></tr>{mrows}</table>弱私钥：主流水线规则库没有这一判据，<b>不会给出任何结论</b></div>")
        erows = ""
        for r in ext:
            cls = "bad" if r["status"] == W.WEAK else ("ok" if r["status"] == W.NOT_IN_RANGE else "na")
            ev = (f"帧 {r['frame']}<br>文件偏移 <code>{r['file_offset']}</code><br>{r['pubkey_point_len']} 字节"
                  if "stream_off" in r else "")
            d = (f"<code>d = {r['d_small']}</code><br>独立复验 {esc(r['independent_check'])}"
                 if r["status"] == W.WEAK else "")
            erows += (f"<tr><td class='nw'>{esc(r['direction'])}_chain[{r['chain_idx']}]</td><td>{esc(r['subject'])}</td>"
                      f"<td>{esc(r.get('curve', ''))}</td><td class='{cls}'>{esc(LABEL.get(r['status'], r['status']))}</td>"
                      f"<td class='nw'>{d}</td><td class='nw'>{ev}</td></tr>")
        parts.append("<div class='box'><b>扩展判据 WK1</b>：证书公钥小标量私钥<table><tr><th>链位置</th><th>主体</th>"
                     f"<th>曲线</th><th>结论</th><th>私钥</th><th>证据</th></tr>{erows}</table></div>")
    with open(out, "w", encoding="utf-8") as f:
        f.write("".join(parts))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="*")
    ap.add_argument("--bits", type=int, default=W.DEFAULT_BITS)
    ap.add_argument("--html")
    a = ap.parse_args(argv)
    pcaps = a.pcaps or sorted(glob.glob(os.path.join(HERE, "samples", "*.pcap")))
    registry, bundle = load_params(), load_rules()
    rows = []
    for p in pcaps:
        main_r, ms, ext = run(p, registry, bundle, a.bits)
        print_one(p, main_r, ms, ext)
        rows.append((p, main_r, ms, ext))
    n = sum(r["status"] == W.WEAK for _, _, _, e in rows for r in e)
    print("=" * 96)
    print(f"{len(pcaps)} 份 pcap：主流水线无弱私钥判据；扩展判据检出 {n} 张证书私钥可由公开证书恢复")
    if a.html:
        html_report(rows, a.bits, a.html)
        print("HTML 报告：", a.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
