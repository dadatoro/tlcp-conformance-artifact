#!/usr/bin/env python3
"""memcheck.py —— 粗粒度内存完整性压力自检（不替代 memtest86 / Windows 内存诊断）。

    python3 memcheck.py <每进程 MiB> <进程数> <轮数>

每个进程分配两大块内存：一块按"位置相关的确定性图样"写满，另一块**独立再生成**一份作参照
（不是拷贝，否则同一处错误会被复制过去），多轮读回比对；再比较写入时与读回时的全块摘要。
任何一位翻转都会报出偏移。图样轮换 4 种（全 0 / 全 1 / 棋盘 / 地址相关伪随机），
覆盖粘滞位与相邻位耦合两类常见故障。

局限：跑在虚拟机里，看到的是客户机物理页，宿主机可以把它们映射到任何物理地址；
一次跑通不能证明内存没问题，只能说明"这段时间、这些页"没出错。
2026-09-30 为排查"沙箱环境级堆损坏是否由宿主机内存超频导致"而写。
"""
import hashlib
import multiprocessing as mp
import os
import sys
import time

PATTERNS = ["zeros", "ones", "checker", "addr_prng"]


def fill(buf: bytearray, pat: str, seed: int) -> None:
    n = len(buf)
    if pat == "zeros":
        buf[:] = bytes(n)
    elif pat == "ones":
        buf[:] = b"\xff" * n
    elif pat == "checker":
        buf[:] = (b"\xaa\x55" * (n // 2 + 1))[:n]
    else:
        # 地址相关：每 64 KiB 一段，内容 = SHA-256(seed ‖ 段号) 平铺，相邻段互不相同
        step = 1 << 16
        for off in range(0, n, step):
            h = hashlib.sha256(seed.to_bytes(8, "little") + off.to_bytes(8, "little")).digest()
            seg = (h * (step // 32 + 1))[: min(step, n - off)]
            buf[off: off + len(seg)] = seg


def first_diff(a: bytearray, b: bytearray) -> int:
    step = 1 << 20
    for off in range(0, len(a), step):
        if a[off: off + step] != b[off: off + step]:
            for k in range(off, min(off + step, len(a))):
                if a[k] != b[k]:
                    return k
    return -1


def worker(idx: int, mib: int, rounds: int, q) -> None:
    n = mib << 20
    buf, ref = bytearray(n), bytearray(n)
    errors = []
    t0 = time.time()
    for r in range(rounds):
        pat = PATTERNS[r % len(PATTERNS)]
        seed = idx * 1000 + r
        fill(buf, pat, seed)
        fill(ref, pat, seed)
        h_write = hashlib.sha256(buf).digest()
        for _ in range(3):                       # 读回 3 遍，中间让出 CPU 制造压力窗口
            time.sleep(0.05)
            if buf != ref:
                k = first_diff(buf, ref)
                errors.append((r, pat, k, buf[k], ref[k]))
                break
        if hashlib.sha256(buf).digest() != h_write:
            errors.append((r, pat, -1, "hash-drift", ""))
    q.put((idx, mib, rounds, time.time() - t0, errors))


def main() -> int:
    mib = int(sys.argv[1]) if len(sys.argv) > 1 else 256
    procs = int(sys.argv[2]) if len(sys.argv) > 2 else max(1, (os.cpu_count() or 2) // 2)
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    q = mp.Queue()
    ps = [mp.Process(target=worker, args=(i, mib, rounds, q)) for i in range(procs)]
    t0 = time.time()
    for p in ps:
        p.start()
    res = [q.get() for _ in ps]
    for p in ps:
        p.join()
    tot = sum(len(r[4]) for r in res)
    gib = procs * mib * rounds * 2 * 5 / 1024     # 两块 ×（写 + 哈希 + 3 次读）
    print(f"进程 {procs} × 每进程 {2 * mib} MiB × {rounds} 轮，用时 {time.time() - t0:.1f}s，"
          f"约扫过 {gib:.1f} GiB")
    for idx, _, _, dt, errs in sorted(res):
        print(f"  进程 {idx}: {dt:.1f}s  错误 {len(errs)}" + (f"  首条 {errs[0]}" if errs else ""))
    print("MEMCHECK_OK" if tot == 0 else f"MEMCHECK_FAIL 共 {tot} 处")
    return 0 if tot == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
