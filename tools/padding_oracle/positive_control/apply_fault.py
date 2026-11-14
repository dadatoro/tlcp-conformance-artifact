#!/usr/bin/env python3
"""apply_fault.py —— 给一份 **独立的** gotlcp 副本打"故意泄露"补丁，构造阳性对照。

    python3 apply_fault.py <gotlcp 副本根目录>

补丁只改 tlcp/conn.go 的 CBC 解密分支一处：把"MAC 与填充联合校验、统一报
bad_record_mac"改成"先看填充，填充错报 decryption_failed(21)，填充对再看 MAC，
MAC 错报 bad_record_mac(20)"。这正是 GB/T 38636—2020 §6.3.3.4.3 所禁止的行为，
也是 Vaudenay 类攻击的入口条件。

纪律：
* 只打在副本上，**绝不打在** msverify / 阴性对照所用的 gotlcp 工作区；
* 打补丁前先核对锚点文本恰好出现一次，否则拒绝（上游改动时宁可失败也不静默错位）；
* 打完在文件头部留标记，二次运行检测到标记即拒绝，避免叠加。
"""
import sys
import pathlib

ANCHOR = """		macAndPaddingGood := subtle.ConstantTimeCompare(localMAC, remoteMAC) & int(paddingGood)
		if macAndPaddingGood != 1 {
			return nil, 0, alertBadRecordMAC
		}
"""

FAULTY = """		// [CRYPTOIMPL POSITIVE CONTROL] 故意违反 GB/T 38636 §6.3.3.4.3：
		// 填充错误与 MAC 错误报不同的 Alert，构成可区分的填充预言机。
		if paddingGood != 255 {
			return nil, 0, alertDecryptionFailed
		}
		if subtle.ConstantTimeCompare(localMAC, remoteMAC) != 1 {
			return nil, 0, alertBadRecordMAC
		}
"""

MARK = "// CRYPTOIMPL-FAULT-INJECTED: padding oracle positive control\n"


def main():
    root = pathlib.Path(sys.argv[1])
    conn = root / "tlcp" / "conn.go"
    # 按字节读写、保留原换行符：gotlcp 源码是 CRLF，用 read_text/write_text 会被
    # 静默改成 LF，于是"两个副本只差一处"的对照前提被整文件 diff 淹没（首轮实测踩到）。
    raw = conn.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    enc = lambda s: s.replace("\n", "\r\n").encode() if eol == b"\r\n" else s.encode()
    if enc(MARK.rstrip("\n")) in raw:
        sys.exit("拒绝：该副本已打过故障补丁")
    n = raw.count(enc(ANCHOR))
    if n != 1:
        sys.exit(f"拒绝：锚点出现 {n} 次（应为 1），上游可能已改动")
    raw = enc(MARK) + raw.replace(enc(ANCHOR), enc(FAULTY))
    conn.write_bytes(raw)
    eol_name = "CRLF" if eol == b"\r\n" else "LF"
    print(f"已注入故障：{conn}（换行符 {eol_name} 已保留）")


if __name__ == "__main__":
    main()
