"""fd_assumptions —— 规则互斥性证明所依赖的函数依赖前提（单一事实源）。

z3_rules.py 用它们作公理；verify.py 的 T28 在全基准事实库上逐条核验它们真的成立。
两处共用本文件，保证"证明里假设的"与"门禁里检查的"是同一组约束。
"""

# (谓词, 元数, 键位, 值位, 依赖它的规则号, 抽取器保证方式)
FDS = [
    ("cke_layout", 3, [0], [1, 2], "G11", "facts.py：首条 ClientKeyExchange 后 break"),
    ("session_ticket_key", 4, [0], [1], "D15", "facts.py：首张非空票据后 break"),
    ("tlcp_ske_curve", 2, [0], [1], "G12", "facts.py：首条 ServerKeyExchange 后 break"),
    ("hs_sig", 3, [0, 1], [2], "G23", "facts.py：SKE / CV 各取首条消息、各发一次"),
    ("hs_sig", 3, [0, 1], [2], "G24", "facts.py：SKE / CV 各取首条消息、各发一次"),
    ("cke_sm2cipher", 3, [0], [1, 2], "G26", "facts.py：首条 ClientKeyExchange 后 break"),
    ("cke_sm2cipher", 3, [0], [1, 2], "G27", "facts.py：首条 ClientKeyExchange 后 break"),
]


def violations(facts, fds=FDS):
    """facts: [(rel, [args...]), ...]。返回 [(rel, key, {值组合...}), ...]。"""
    out = []
    for rel, k, key, val, _rid, _how in fds:
        seen = {}
        for r, tup in facts:
            if r != rel or len(tup) != k:
                continue
            kk = tuple(tup[i] for i in key)
            seen.setdefault(kk, set()).add(tuple(tup[i] for i in val))
        out += [(rel, kk, vs) for kk, vs in seen.items() if len(vs) > 1]
    return out


# 包含依赖（完备性证明 z3_complete.py 的 INCL 前提）：(谓词, 元数, 键位, 被包含谓词, 元数, 键位)
INCLS = [
    ("cert_sig_oracle", 6, [0, 1], "cert", 4, [0, 1],
     "facts.py：验签预言机只对 cert(S, Idx, …) 中存在的证书下标发起"),
]


def incl_violations(facts, incls=INCLS):
    out = []
    for rel, k, pos, rel2, k2, pos2, _how in incls:
        have = {tuple(t[i] for i in pos2) for r, t in facts if r == rel2 and len(t) == k2}
        out += [(rel, tuple(t[i] for i in pos)) for r, t in facts
                if r == rel and len(t) == k and tuple(t[i] for i in pos) not in have]
    return out
