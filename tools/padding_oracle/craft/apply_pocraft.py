#!/usr/bin/env python3
"""apply_pocraft.py —— 给 **独立的** gotlcp 源码副本打确定性填充用例所需的补丁（纪律同 apply_fault.py）。

    python3 apply_pocraft.py client <gotlcp 副本根目录> <pocraft.go>
        检查方客户端：CBC 加密前经 poCraftHook 改写明文尾部（CRYPTOIMPL_PO_CASE 控制，未设置则不改）。
    python3 apply_pocraft.py lax <gotlcp 副本根目录>
        阳性对照服务端（POODLE-TLS 类）：extractPadding 只检查最后一个字节（长度字节）本身，
        不检查其余填充字节的内容。故意违反 GB/T 38636—2020 §6.3.3.4.3"每个字节的内容是填充的字节数"。
        随机密文探测按构造查不出这一类（MAC 同时必错），确定性 padcontent 用例应判出违规。

锚点必须恰好出现一次，否则拒绝；打完留标记，二次运行拒绝；按字节读写，保留原换行符（gotlcp 源码是 CRLF）。
"""
import pathlib
import shutil
import sys

MARK = "// CRYPTOIMPL-POCRAFT-PATCHED:"


def patch(path: pathlib.Path, anchor: str, repl: str, mode: str):
    raw = path.read_bytes()
    crlf = b"\r\n" in raw
    enc = (lambda s: s.replace("\n", "\r\n").encode()) if crlf else (lambda s: s.encode())
    if enc(MARK + mode) in raw:
        sys.exit(f"拒绝：{path} 已打过 {mode} 补丁")
    n = raw.count(enc(anchor))
    if n != 1:
        sys.exit(f"拒绝：{path} 锚点出现 {n} 次（应为 1），上游可能已改动")
    path.write_bytes(raw.replace(enc(anchor), enc(repl)))
    print(f"已修改 {path}（{mode.strip()}，{'CRLF' if crlf else 'LF'}）")


def main():
    if len(sys.argv) < 3:
        sys.exit("用法见文件头")
    mode, root = sys.argv[1], pathlib.Path(sys.argv[2])
    conn = root / "tlcp" / "conn.go"
    if mode == "client":
        shutil.copy(sys.argv[3], root / "tlcp" / "pocraft.go")
        a = ("\t\tfor i := plaintextLen; i < len(dst); i++ {\n"
             "\t\t\tdst[i] = byte(paddingLen - 1)\n"
             "\t\t}\n")
        patch(conn, a, a + f"\t\t{MARK} client 检查方客户端按用例改写明文尾部（确定性填充用例）\n"
                           "\t\trecord, dst = poCraftHook(record, dst, len(mac), blockSize)\n", " client")
    elif mode == "lax":
        a = "\ttoCheck := 256\n"
        patch(conn, a, f"\t{MARK} lax 阳性对照——只检查长度字节本身，不检查其余填充字节内容\n"
                       "\ttoCheck := 1\n", " lax")
    else:
        sys.exit("用法见文件头")


if __name__ == "__main__":
    main()
