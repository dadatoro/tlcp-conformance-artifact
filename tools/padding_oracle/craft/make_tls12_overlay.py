#!/usr/bin/env python3
"""make_tls12_overlay.py —— 为标准库 crypto/tls 生成 `go build -overlay` 所需文件（计划 A：CVE-2016-2107 对照）。

    python3 make_tls12_overlay.py <GOROOT> <pocraft.go> <输出目录>

与 apply_pocraft.py client 模式插入的是同一行 hook、同一个锚点；区别只在目标：
  * apply_pocraft.py 改 gotlcp 源码副本（TLCP）；
  * 本脚本不改 GOROOT，只在输出目录生成改过的 conn.go 与 pocraft.go，外加 overlay.json，
    由 `go build -overlay overlay.json` 在编译时替换——系统 Go 安装保持原样。
已核对（2026-10-02）：Go 1.25.0 src/crypto/tls/conn.go 的 CBC 填充循环与 gotlcp 逐字相同；
pocraft.go 用到的 recordType / recordTypeApplicationData / alert 在 crypto/tls 中同名同义。
锚点必须恰好出现一次，否则拒绝。
"""
import json
import pathlib
import sys

ANCHOR = ("\t\tfor i := plaintextLen; i < len(dst); i++ {\n"
          "\t\t\tdst[i] = byte(paddingLen - 1)\n"
          "\t\t}\n")
HOOK = ("\t\t// CRYPTOIMPL-POCRAFT-PATCHED: tls12 检查方客户端按用例改写明文尾部（确定性填充用例）\n"
        "\t\trecord, dst = poCraftHook(record, dst, len(mac), blockSize)\n")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    goroot, pocraft, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    src_dir = goroot / "src" / "crypto" / "tls"
    conn = (src_dir / "conn.go").read_text()
    n = conn.count(ANCHOR)
    if n != 1:
        sys.exit(f"拒绝：{src_dir/'conn.go'} 锚点出现 {n} 次（应为 1），Go 版本可能已改动")
    out.mkdir(parents=True, exist_ok=True)
    (out / "conn.go").write_text(conn.replace(ANCHOR, ANCHOR + HOOK))
    # pocraft.go 原文 package 为 tlcp；crypto/tls 包名为 tls
    pc = pocraft.read_text()
    if pc.count("\npackage tlcp\n") != 1:
        sys.exit("拒绝：pocraft.go 的 package 声明不是预期的 `package tlcp`")
    (out / "pocraft.go").write_text(pc.replace("\npackage tlcp\n", "\npackage tls\n"))
    overlay = {"Replace": {str(src_dir / "conn.go"): str(out / "conn.go"),
                           str(src_dir / "pocraft.go"): str(out / "pocraft.go")}}
    (out / "overlay.json").write_text(json.dumps(overlay, indent=1))
    print(f"已生成 {out}/overlay.json（conn.go 打 hook；pocraft.go 改包名为 tls）")


if __name__ == "__main__":
    main()
