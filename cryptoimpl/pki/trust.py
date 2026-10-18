"""trust —— 路径验证与吊销查询的运行配置（信任锚、CRL 目录、URL 映射、是否联网）。

来源（后者覆盖前者）：
  1. 基准：analyze_dir(sample_dir) 若发现 sample_dir/pki_trust/，自动取其中
       anchors/     信任锚证书
       crl/         本地 CRL
       url_map.json 把证书里的 CDP / AIA 地址映射到本地文件（基准可复现、不依赖网络）
     并**关闭联网**——基准回归的结果不能随外网状态漂移。
  2. 环境变量（现场）：CRYPTOIMPL_TRUST_ANCHORS / CRYPTOIMPL_CRL_DIR / CRYPTOIMPL_NO_NETWORK=1
  现场默认**允许联网**：只访问证书里写明的 CA 端点（CDP / AIA），不访问被测业务系统，
  访问记录随事实进报告（revocation_access）。
"""
from __future__ import annotations

import json
import os

from . import pathval as PV
from . import revocation as RV

CONFIG = {"anchors": [], "anchors_dir": None, "configured": False}


def configure(anchors_dir=None, crl_dir=None, url_map=None, network=None):
    CONFIG["anchors_dir"] = anchors_dir
    CONFIG["anchors"] = PV.load_anchors(anchors_dir) if anchors_dir else []
    CONFIG["configured"] = True
    RV.CONFIG["crl_dir"] = crl_dir
    RV.CONFIG["url_map"] = url_map or {}
    if network is not None:
        RV.CONFIG["network"] = network


def configure_for_samples(sample_dir: str) -> bool:
    base = os.path.join(sample_dir, "pki_trust")
    if not os.path.isdir(base):
        return False
    um_path = os.path.join(base, "url_map.json")
    um = {}
    if os.path.exists(um_path):
        raw = json.load(open(um_path, encoding="utf-8"))
        um = {u: os.path.join(base, p) for u, p in raw.items()}
    configure(os.path.join(base, "anchors"), os.path.join(base, "crl"), um, network=False)
    return True


def configure_from_env():
    if CONFIG["configured"]:
        return
    configure(os.environ.get("CRYPTOIMPL_TRUST_ANCHORS"), os.environ.get("CRYPTOIMPL_CRL_DIR"),
              None, network=os.environ.get("CRYPTOIMPL_NO_NETWORK") != "1")
