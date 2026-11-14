"""cryptoimpl.pki —— 证书路径验证、签名验签、吊销查询（2026-09-29 新增）。

  sigverify   签名验签：多后端异构（本模块纯实现 / cryptography / 外部库验签后端），逐后端给出三态
  pathval     证书路径构建与 RFC 5280 §6.1 子集校验，到检查方提供的信任锚
  revocation  吊销状态：CRL（本地目录或按 CRL 分发点联网抓取）、OCSP（按 AIA 联网查询）、
              OCSP stapling（TLS 握手里被动可见）

联网纪律：只访问证书里写明的 CA 端点（CDP / AIA），不访问被测业务系统；
超时有上限；每次访问（URL、时刻、结果）都记入事实，报告中列出，可复核。
"""
