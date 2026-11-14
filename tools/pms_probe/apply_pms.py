#!/usr/bin/env python3
"""apply_pms.py —— 给 **独立的** gotlcp 源码副本打畸形预主密钥探针所需的补丁（纪律同 apply_c1.py）。

    python3 apply_pms.py client     <gotlcp 副本根目录> <pmsinject.go>
        检查方客户端：ECC 分支生成 PMS 后、SM2 加密前经 pmsInjectHook 改写（CRYPTOIMPL_PMS_CASE 控制）。
        改写后的值同时进我方派生、keylog 与密文。只打在客户端副本上。
    python3 apply_pms.py vercheck   <gotlcp 副本根目录>
        匹配对一侧（服务端）：在原版"len(plain) != 48"之后**补上** §6.4.5.8 的版本比对。
        原版 gotlcp v1.5.0 不比对 client_version；本补丁是为了得到"同一源码、只差这一项"的对照。
    python3 apply_pms.py nolencheck <gotlcp 副本根目录>
        匹配对另一侧（服务端，阳性对照）：**去掉**原版的 48 字节长度检查，任意长度都拿去派生。

锚点必须恰好出现一次，否则拒绝；打完留标记，二次运行拒绝；按字节读写，保留原换行符。
"""
import pathlib
import shutil
import sys

MARK = "// CRYPTOIMPL-PMS-PATCHED:"
LEN_CHECK = "\tif len(plain) != 48 {\n\t\treturn nil, errClientKeyExchange\n\t}\n"


def patch(path: pathlib.Path, anchor: str, repl: str, mode: str):
    raw = path.read_bytes()
    crlf = b"\r\n" in raw
    enc = (lambda s: s.replace("\n", "\r\n").encode()) if crlf else (lambda s: s.encode())
    if enc(MARK) in raw:
        sys.exit(f"拒绝：{path} 已打过 PMS 补丁")
    n = raw.count(enc(anchor))
    if n != 1:
        sys.exit(f"拒绝：{path} 锚点出现 {n} 次（应为 1），上游可能已改动")
    path.write_bytes(raw.replace(enc(anchor), enc(repl)))
    print(f"已修改 {path}（{mode}，{'CRLF' if crlf else 'LF'}）")


def main():
    if len(sys.argv) < 3:
        sys.exit("用法见文件头")
    mode, root = sys.argv[1], pathlib.Path(sys.argv[2])
    ka = root / "tlcp" / "key_agreement.go"
    if mode == "client":
        shutil.copy(sys.argv[3], root / "tlcp" / "pmsinject.go")
        a = ("\t_, err := io.ReadFull(config.rand(), preMasterSecret[2:])\n"
             "\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n")
        patch(ka, a, a + f"\t{MARK} client 检查方客户端改写 PMS（SM2 加密前；派生与 keylog 用同一值）\n"
                         "\tpreMasterSecret = pmsInjectHook(preMasterSecret, hs.hello.random, config.rand())\n", mode)
    elif mode == "vercheck":
        patch(ka, LEN_CHECK, LEN_CHECK +
              f"\t{MARK} vercheck 补上 GB/T 38636 §6.4.5.8 的 client_version 比对\n"
              "\tif plain[0] != byte(hs.clientHello.vers>>8) || plain[1] != byte(hs.clientHello.vers) {\n"
              "\t\treturn nil, errClientKeyExchange\n\t}\n", mode)
    elif mode == "nolencheck":
        patch(ka, LEN_CHECK, f"\t{MARK} nolencheck 阳性对照——故意不检查 PMS 长度\n", mode)
    else:
        sys.exit("用法见文件头")


if __name__ == "__main__":
    main()
