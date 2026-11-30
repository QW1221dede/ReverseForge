#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReverseForge · 逆锻台
=====================
桌面端逆向工作台核心包。

    import rf
    rf.registry()                      # 工具注册表
    rf.config.load_settings()          # 用户配置
    rf.tools.runner.run([...])         # 统一执行器

外部脚本一般不需要 import 这个包 —— 脚本运行时会把门面对象 `rf` 直接注进
脚本全局命名空间，写法见 scripts/ 下的示例。
"""

from __future__ import annotations

__version__ = "1.1.0"
__all__ = ["config", "tools", "registry", "runner"]

from . import config                       # noqa: E402
from .tools import runner                  # noqa: E402
from .tools.registry import registry, REGISTRY   # noqa: E402


def bootstrap() -> None:
    """进程启动时调用一次：建目录、注入隔离库路径、探工具。"""
    config.ensure_dirs()
    # 隔离库目录必须最先插进 sys.path —— 否则 keystone-engine 这类
    # 与系统包抢名字的库会被同名包顶掉，import 成功但功能是空的。
    config.ensure_site_paths()
    REGISTRY.build()
