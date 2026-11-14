#!/usr/bin/env python3
"""apply_hello.py —— 给检查方客户端的 gotlcp 副本加 ClientHello 剖面开关（纪律同 apply_c1.py）。

    python3 apply_hello.py <gotlcp 副本根目录> <helloprofile.go>

在 tlcp/handshake_client.go 的 makeClientHello 中、生成客户端随机数之前，插入一行
applyHelloProfile(hello)。默认剖面 gmt0024 不改任何字段，因此打补丁后默认行为与原版逐字节相同。
只打在检查方客户端的副本（keylog / c1 / pocraft）上；被测服务端副本不打。

锚点必须恰好出现一次，否则拒绝；打完留标记，二次运行拒绝；按字节读写，保留原换行符（上游为 CRLF）。
"""
import pathlib
import shutil
import sys

MARK = "// CRYPTOIMPL-HELLO-PATCHED"
ANCHOR = "\t// 生成客户端随机数\n\tvar err error\n"


def main():
    root, src = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    path = root / "tlcp" / "handshake_client.go"
    raw = path.read_bytes()
    crlf = b"\r\n" in raw
    enc = (lambda s: s.replace("\n", "\r\n").encode()) if crlf else (lambda s: s.encode())
    if enc(MARK) in raw:
        sys.exit(f"拒绝：{path} 已打过 hello 补丁")
    n = raw.count(enc(ANCHOR))
    if n != 1:
        sys.exit(f"拒绝：{path} 锚点出现 {n} 次（应为 1），上游可能已改动")
    repl = f"\t{MARK} 检查方客户端 ClientHello 剖面（CRYPTOIMPL_HELLO_PROFILE）\n\tapplyHelloProfile(hello)\n\n" + ANCHOR
    path.write_bytes(raw.replace(enc(ANCHOR), enc(repl)))
    shutil.copy(src, root / "tlcp" / "helloprofile.go")
    print(f"已修改 {path}，并拷入 helloprofile.go")


if __name__ == "__main__":
    main()
