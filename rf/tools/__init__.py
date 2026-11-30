#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rf.tools · 工具层（注册表 + 统一执行器 + 能力矩阵）。"""

from __future__ import annotations

from . import runner                                    # noqa: F401
from . import catalog                                  # noqa: F401
from . import capabilities                             # noqa: F401
from .registry import REGISTRY, Registry, Tool, registry  # noqa: F401

__all__ = ["runner", "registry", "Registry", "Tool", "REGISTRY",
           "catalog", "capabilities"]
