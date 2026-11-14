# -*- coding: utf-8 -*-
"""图谱布局 —— 纯函数，不依赖 Qt。

放在 cryptoimpl 包里而不是桌面端，是因为 **后端要算坐标**：
同一份坐标既喂给桌面端画布，也能喂给将来的 Web 前端或导出的 SVG。
后端一旦 import 了 Qt，就再也不能独立跑在无图形环境里了。

为什么不用力导向布局
--------------------
力导向（Fruchterman-Reingold 之类）有三个绕不开的毛病：

  1. **非确定性**：同一份数据每次跑出来的图都不一样，截图对不上，
     汇报材料里的图和现场演示的图不是一张；
  2. **会抖**：迭代过程中节点持续微动，冷却参数需要反复试，
     而"调到不抖"没有收敛标准，只能靠肉眼，debug 没有尽头；
  3. **不好看**：随机初始位置 + 弹簧力的结果是均匀散布的一团，
     既看不出层次，也看不出分组。

这里全部改成**算出来的坐标**：同样的输入永远同样的输出。
"""
from __future__ import annotations

import math

NODE_MAX_W = 210
NODE_H_GAP = 130        # 内外环之间至少留出的间距


def layout_radial(nodes: list, edges: list, center_id: str,
                  r1: float = 250.0, r2: float = 460.0) -> None:
    """以 center_id 为圆心的分层径向布局，**同类实体聚在相邻扇区**。

    按类分组而不是均匀散布，是因为读图的人真正关心的是
    "这个会话都牵扯到哪些类型的东西"，而不是某两个节点谁离谁近。
    就地修改 nodes，给每个节点补上 x / y。
    """
    by_id = {n["id"]: n for n in nodes}
    adj: dict = {}
    for e in edges:
        adj.setdefault(e["s"], set()).add(e["o"])
        adj.setdefault(e["o"], set()).add(e["s"])

    if center_id in by_id:
        by_id[center_id]["x"], by_id[center_id]["y"] = 0.0, 0.0

    def sort_key(i: str) -> tuple:
        n = by_id.get(i, {})
        return (n.get("cls", ""), str(n.get("label", "")))

    ring1 = sorted(adj.get(center_id, ()), key=sort_key)
    ring2 = sorted({j for i in ring1 for j in adj.get(i, ())}
                   - set(ring1) - {center_id}, key=sort_key)

    def place(ids: list, radius: float, start: float = -math.pi / 2) -> float:
        """摆一圈，返回实际用的半径。"""
        n = len(ids)
        if not n:
            return radius
        # 半径按**整张卡片的宽度**撑开。按 0.6 倍宽度估算会让十几个节点的
        # 环上卡片首尾相叠 —— 这正是最初那版图里两个结论节点糊在一起的原因。
        need = n * (NODE_MAX_W + 34) / (2 * math.pi)
        radius = max(radius, need)
        for k, i in enumerate(ids):
            a = start + 2 * math.pi * k / n
            if i in by_id:
                by_id[i]["x"] = radius * math.cos(a)
                by_id[i]["y"] = radius * math.sin(a)
        return radius

    used1 = place(ring1, r1)
    # 外环必须真的落在内环之外。内环节点多时它会被撑到比 r2 还大，
    # 此时若仍按 r2 摆外环，两圈就会互相穿插 —— 之前几个结论节点
    # 压在命名群上就是这么来的。
    r2 = max(r2, used1 + NODE_H_GAP)
    # 整体旋转半个步长，避免内外环节点连成一条直线
    place(ring2, r2, start=-math.pi / 2 + math.pi / max(len(ring2) or 1, 1))

    # 连不上中心的孤立节点排到底部，不让它们污染主环
    loose = [n for n in nodes if "x" not in n]
    for k, n in enumerate(loose):
        n["x"] = -((len(loose) - 1) / 2 - k) * (NODE_MAX_W + 24)
        n["y"] = r2 + 150


def layout_hub_rows(groups: list, row_gap: float = 190.0,
                    col_gap: float = 250.0) -> tuple:
    """跨会话布局：每组一行，左侧是被共享的实体，右侧是涉及的会话。

    groups: [{"hub": node, "spokes": [node, ...], "pred": str}, ...]
    返回 (nodes, edges)。
    """
    nodes, edges = [], []
    y = 0.0
    for g in groups:
        hub = dict(g["hub"])
        spokes = [dict(s) for s in g["spokes"]]
        per_row = 4
        rows = max(1, math.ceil(len(spokes) / per_row))
        hub["x"], hub["y"] = 0.0, y + (rows - 1) * 62 / 2
        nodes.append(hub)
        for k, s in enumerate(spokes):
            s["x"] = col_gap + (k % per_row) * col_gap
            s["y"] = y + (k // per_row) * 62
            nodes.append(s)
            edges.append({"s": hub["id"], "o": s["id"], "p": g.get("pred", "")})
        y += max(row_gap, rows * 62 + 90)
    return nodes, edges
