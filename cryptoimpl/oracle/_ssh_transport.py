"""_ssh_transport — 三个 SSH 后端（tongsuo_ssh/gmssl_ssh/openhitls_ssh）共用的传输层。

从 `tongsuo_ssh.py` 里抽出来，原因很直接：写第二个后端时如果照抄一遍
`_ssh_cmd`/`_run_remote_bash`/`_pem`，以后改一处（比如 SSH 参数、PEM 换行宽度）
就要记得改三处——`tools/remote_souffle.py` 里那条"没人用又悄悄过期的清单"
注释写的就是这类重复的下场。传输层只此一份，各后端只管自己的 CLI 语义
和输出解析。
"""
from __future__ import annotations

import base64
import subprocess


def pem(der: bytes, label: str = "CERTIFICATE") -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


LOCAL_HOSTS = {"local", "localhost-exec"}


class SSHTransport:
    """执行后端 CLI 的传输层。

    `host` 取 `local` 时**不走 SSH**，在本机直接执行同一段 bash——2026-09-30 论文口径统一到
    tlcp-lab docker（Kali 退役）后，三个密码库的 CLI 就拷在 harness 容器本地（/opt/tongsuo、
    /opt/gmssl、/opt/openhitls）。三个后端只调 `run_bash()`，所以它们的 CLI 语义、输出解析、
    判定逻辑一行都不用改；换的只有"脚本在哪里执行"。
    """

    def __init__(self, host: str, *, user: str = "tester", key: str = "",
                 connect_timeout: int = 10) -> None:
        self.host = host
        self.user = user
        self.key = key
        self.connect_timeout = connect_timeout
        self.local = host in LOCAL_HOSTS

    def _ssh_cmd(self) -> list[str]:
        cmd = [
            "ssh", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"ConnectTimeout={self.connect_timeout}",
        ]
        if self.key:
            cmd += ["-i", self.key]
        return cmd + [f"{self.user}@{self.host}"]

    def run_bash(self, script: str, timeout: int) -> tuple[int, str]:
        """把 `script` base64 编码后交给远端 bash 执行，返回 (returncode, 合并输出)。

        base64 一次性绕开换行符翻译、引号转义、ssh 参数拼接三类坑
        （原因见 `tools/remote_souffle.py` 的 `_b64_bash` 注释，这里是同一个理由）。
        ssh 传输层本身失败（连不上、鉴权失败）固定返回 255——这是 OpenSSH 的
        约定退出码，调用方据此与"远端命令自己返回非零"区分开。
        """
        if self.local:
            # 本机执行：脚本经 stdin 交给 bash，同样绕开引号与参数拼接。
            # 超时沿用 255 的约定，调用方分不出也不需要分出是本机还是远端。
            try:
                p = subprocess.run(["bash", "-s"], input=script,
                                   capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return 255, "[本机执行超时]"
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        b = base64.b64encode(script.encode("utf-8")).decode("ascii")
        remote_cmd = f"echo {b} | base64 -d | bash"
        try:
            p = subprocess.run(
                self._ssh_cmd() + [remote_cmd],
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return 255, "[ssh 调用超时]"
        return p.returncode, (p.stdout or "") + (p.stderr or "")
