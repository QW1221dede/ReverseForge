#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.tools.capabilities · 能力桥接层
============================================================================

【作用】
    catalog.py 是知识层（有哪些方案），registry.py 是运行层（装了什么）。
    本模块把两者连起来，并回答工作台真正要问的问题：

      · 这项能力我能用吗？          → capability_ready()
      · 这项能力有哪几套方案？        → plans_for()
      · 这条链路缺哪一环？            → missing_links()
      · 我该用哪个方案跑？            → pick()
      · 这台机器的逆向栈覆盖度如何？   → coverage_report()

【为什么不直接塞进 registry】
    registry 的 Tool 是「一个可执行文件」，一个能力往往有多套实现
    （反编译可以是 Ghidra / RetDec / Rizin）。能力层表达的是
    「方案集合 + 覆盖情况」，粒度不同，混在一起会让两边都变形。
============================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .. import config
from . import catalog
from .catalog import Capability, Solution

# 缓存：探测一次就够，工具装完手动刷新
_PROBE_CACHE: dict[str, str | None] = {}
_CAPS_CACHE: list[dict] | None = None


def _probe_sol(sol: Solution) -> str | None:
    """探测一个方案是否可用。返回版本串或 None。"""
    key = sol.id
    if key in _PROBE_CACHE:
        return _PROBE_CACHE[key]

    res: str | None = None
    try:
        if sol.probe == "internal":
            res = "builtin"
        elif sol.probe == "pymod":
            res = config.find_tool_by_pymod(sol.pymod)
        elif sol.probe == "external":
            p = config.find_tool_by_cmd(sol.cmd)
            if p:
                res = p.name
                # rizin 家族记住路径，方便兄弟工具复用
                if sol.cmd == "rizin":
                    fam = config.find_rizin_family()
                    _PROBE_CACHE.update({k: v.name for k, v in fam.items()})
    except Exception:                            # noqa: BLE001
        res = None

    _PROBE_CACHE[key] = res
    return res


def refresh() -> None:
    """清缓存，重新探测（用户刚装完工具时调用）。"""
    global _CAPS_CACHE
    _PROBE_CACHE.clear()
    _CAPS_CACHE = None


def available_solutions(cap_id: str) -> list[tuple[Solution, str]]:
    """某能力下已可用的方案 + 版本。"""
    out: list[tuple[Solution, str]] = []
    for sol in catalog.solutions_for(cap_id):
        v = _probe_sol(sol)
        if v:
            out.append((sol, v))
    return out


def capability_ready(cap_id: str) -> bool:
    """这项能力是否至少有一套可用方案。"""
    return bool(available_solutions(cap_id))


def plans_for(cap_id: str) -> list[dict]:
    """某能力的所有方案及可用状态。"""
    out = []
    for sol in catalog.solutions_for(cap_id):
        v = _probe_sol(sol)
        out.append({
            "id": sol.id,
            "name": sol.name,
            "note": sol.note,
            "origin": sol.origin,
            "license": sol.license,
            "install": sol.install,
            "probe": sol.probe,
            "cmd": sol.cmd,
            "pymod": sol.pymod,
            "available": v is not None,
            "version": v or "",
            "win": sol.win,
        })
    return out


def pick(cap_id: str, prefer: str | None = None) -> Solution | None:
    """
    给这项能力选一个方案。

    prefer 指定 id 时优先用它（不可用则回退到别的）；
    否则按「内置 > Python 包 > 外部程序」的优先级选——
    Python 包最稳（不依赖 PATH），外部程序次之。
    """
    sols = available_solutions(cap_id)
    if not sols:
        return None
    if prefer:
        for sol, _ in sols:
            if sol.id == prefer:
                return sol
    order = {"internal": 0, "pymod": 1, "external": 2}
    sols.sort(key=lambda x: order.get(x[0].probe, 9))
    return sols[0][0]


def missing_links(cap_id: str) -> list[dict]:
    """
    这条链路上缺的核心工具。

    核心工具缺失 = 这条链路不完整，其它工具再全也白搭。
    """
    cap = catalog.capability(cap_id)
    if not cap:
        return []
    out = []
    for cid in cap.core:
        sol = catalog.SOL_BY_ID.get(cid)
        if not sol:
            out.append({"id": cid, "name": cid, "reason": "方案未登记"})
            continue
        if _probe_sol(sol) is None:
            out.append({
                "id": sol.id,
                "name": sol.name,
                "reason": "未安装",
                "install": sol.install,
                "origin": sol.origin,
                "license": sol.license,
                "core": True,
            })
    return out


def coverage_report() -> dict:
    """
    全栈覆盖度报告。

    分级：
      ready   核心齐备，可以用
      partial 核心缺，但有替代方案可用
      empty  没有任何可用方案
    """
    rows: list[dict] = []
    ready = partial = empty = 0
    for cap in catalog.CAPABILITIES:
        avail = available_solutions(cap.id)
        missing = missing_links(cap.id)
        if not avail:
            state = "empty"
            empty += 1
        elif missing:
            state = "partial"
            partial += 1
        else:
            state = "ready"
            ready += 1
        rows.append({
            "cap": cap.id,
            "name": cap.name,
            "desc": cap.desc,
            "stage": cap.stage,
            "state": state,
            "total": len(catalog.solutions_for(cap.id)),
            "available": len(avail),
            "available_ids": [s.id for s, _ in avail],
            "missing": missing,
            "core": list(cap.core),
        })
    total = len(catalog.CAPABILITIES)
    return {
        "rows": rows,
        "summary": {
            "total": total,
            "ready": ready,
            "partial": partial,
            "empty": empty,
            "score": round((ready + partial * 0.5) / total * 100, 1) if total else 0.0,
        },
    }


def stage_coverage() -> dict[str, dict]:
    """按分析阶段汇总（static / dynamic / write / recon）。"""
    out: dict[str, dict] = {}
    for cap in catalog.CAPABILITIES:
        st = out.setdefault(cap.stage, {"caps": [], "ready": 0, "total": 0})
        st["caps"].append(cap.id)
        st["total"] += 1
        if capability_ready(cap.id):
            st["ready"] += 1
    return out


def full_matrix() -> list[dict]:
    """
    完整矩阵（能力 × 方案 × 可用状态），给界面用。
    带缓存，避免每次重探。
    """
    global _CAPS_CACHE
    if _CAPS_CACHE is not None:
        return _CAPS_CACHE
    rows: list[dict] = []
    for cap in catalog.CAPABILITIES:
        for sol in catalog.solutions_for(cap.id):
            v = _probe_sol(sol)
            rows.append({
                "cap": cap.id,
                "cap_name": cap.name,
                "cap_desc": cap.desc,
                "stage": cap.stage,
                "sol": sol.id,
                "name": sol.name,
                "note": sol.note,
                "origin": sol.origin,
                "license": sol.license,
                "install": sol.install,
                "probe": sol.probe,
                "cmd": sol.cmd,
                "pymod": sol.pymod,
                "available": v is not None,
                "version": v or "",
                "win": sol.win,
                "core": sol.id in cap.core,
            })
    _CAPS_CACHE = rows
    return rows
