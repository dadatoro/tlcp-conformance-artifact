#!/usr/bin/env python3
"""apply_c1.py —— 给 **独立的** gotlcp 源码副本打 C₁ 核验所需的补丁（纪律同 apply_fault.py）。

    python3 apply_c1.py client  <gotlcp 副本根目录> <c1inject.go>
        检查方客户端：CKE 生成后经 c1InjectHook 改写 C₁（由 CRYPTOIMPL_C1_MODE 控制，未设置则不改）。
        模式 none/offcurve/infinity/order2/order2e，其中 order2、order2e 还需用 preMasterSecret
        按"假设的共享点"反算 C₂、C₃（见 c1inject.go 头注释）。
    python3 apply_c1.py nocheck <gotlcp 副本根目录>
        阳性对照服务端：去掉 vendor 里 gmsm 的 C₁ 曲线方程校验（amd64 汇编路径与纯 Go 路径各一处）。
        故意违反 GB/T 32918.4 解密第一步；标量乘公式不含曲线参数 b，曲线外的点会被当作
        另一条曲线上的点继续计算——这正是无效曲线攻击成立的前提。
    python3 apply_c1.py asn1len <gotlcp 副本根目录>
        对照补丁（只在做 C₁ 探针时必须）：修 tlcp/key_agreement.go 里硬编码的
            length := 3 + int(cipher[2])
        它假定 SEQUENCE 一定是长形式 30 81 LL，于是内容 <128 字节（DER 用短形式 30 79）时
        cipher[2] 变成 INTEGER 的 tag 0x02，密文被截成 5 字节、报 "sm2: ciphertext too short"。
        改成按 ASN.1 的最小长度编码解析。打这个补丁的副本必须先于探针说明——它只是为了
        **把探针送进去**，本身就是一条实现缺陷发现，不改变被测的 C₁ 校验行为。

锚点必须恰好出现一次，否则拒绝；打完留标记，二次运行拒绝；按字节读写，保留原换行符。
"""
import pathlib
import shutil
import sys

MARK = "// CRYPTOIMPL-C1-PATCHED:"


def patch(path: pathlib.Path, anchor: str, repl: str, mode: str = ""):
    raw = path.read_bytes()
    crlf = b"\r\n" in raw
    enc = (lambda s: s.replace("\n", "\r\n").encode()) if crlf else (lambda s: s.encode())
    if enc(MARK + mode) in raw:
        sys.exit(f"拒绝：{path} 已打过 {mode} 补丁")
    n = raw.count(enc(anchor))
    if n != 1:
        sys.exit(f"拒绝：{path} 锚点出现 {n} 次（应为 1），上游可能已改动")
    path.write_bytes(raw.replace(enc(anchor), enc(repl)))
    print(f"已修改 {path}")


def main():
    mode, root = sys.argv[1], pathlib.Path(sys.argv[2])
    if mode == "client":
        shutil.copy(sys.argv[3], root / "tlcp" / "c1inject.go")
        a = ("\tencrypted, err := sm2.Encrypt(config.rand(), pub, preMasterSecret, sm2.ASN1EncrypterOpts)\n"
             "\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n")
        patch(root / "tlcp" / "key_agreement.go", a,
              a + f"\t{MARK} client 检查方客户端改写 C₁（order2/order2e 还需用 preMasterSecret 反算 C₂、C₃）\n"
                  f"\tencrypted = c1InjectHook(encrypted, preMasterSecret)\n", " client")
    elif mode == "nocheck":
        g = root / "vendor/github.com/emmansun/gmsm/internal/sm2ec"
        for f, fn, args in [("sm2p256_asm.go", "p256CheckOnCurve", "&r.x, &r.y"),
                            ("sm2p256.go", "sm2p256CheckOnCurve", "x, y")]:
            a = f"\t\tif err := {fn}({args}); err != nil {{\n\t\t\treturn nil, err\n\t\t}}\n"
            patch(g / f, a, f"\t\t{MARK} nocheck 阳性对照——故意不校验点是否在曲线上\n"
                            f"\t\t_ = {fn}\n", " nocheck")
    elif mode == "asn1len":
        a = ("\tlength := 3 + int(cipher[2])\n"
             "\tif len(cipher) >= length {\n\t\tcipher = cipher[:length]\n\t}\n")
        r = (f"\t{MARK} asn1len 按 ASN.1 最小长度编码解析 SEQUENCE 头（原实现硬编码 3+cipher[2]）\n"
             "\tn := 0\n"
             "\thdr := 2\n"
             "\tif cipher[1]&0x80 != 0 {\n"
             "\t\tnb := int(cipher[1] & 0x7f)\n"
             "\t\tif nb == 0 || nb > 4 || len(cipher) < 2+nb {\n"
             "\t\t\treturn nil, errClientKeyExchange\n"
             "\t\t}\n"
             "\t\tfor i := 0; i < nb; i++ {\n"
             "\t\t\tn = n<<8 | int(cipher[2+i])\n"
             "\t\t}\n"
             "\t\thdr = 2 + nb\n"
             "\t} else {\n"
             "\t\tn = int(cipher[1])\n"
             "\t}\n"
             "\tlength := hdr + n\n"
             "\tif len(cipher) >= length {\n"
             "\t\tcipher = cipher[:length]\n"
             "\t}\n")
        patch(root / "tlcp" / "key_agreement.go", a, r, " asn1len")
    else:
        sys.exit("用法见文件头")


if __name__ == "__main__":
    main()
