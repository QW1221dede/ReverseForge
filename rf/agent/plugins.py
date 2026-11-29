# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.plugins · 插件工具（人类可自行扩展）
============================================================================

【做什么】
    内置工具不够用时，往目录里丢一个 .py 就多一组能力，
    人和 Agent 同时能用 —— 因为两边走的是同一份工具表。

【放哪】
    %LOCALAPPDATA%\\ReverseForge\\plugins\\*.py

【怎么写】
    # my_tools.py
    TOOLS = [
        {
            "name": "my_grep",
            "desc": "在目录里搜关键字（示例插件）",
            "params": {"target": "目录", "kw": "关键字"},
            "types": {"kw": "string"},      # 可选：integer/boolean/object/array
            "write": False,
        },
    ]

    def call(name, args):
        if name == "my_grep":
            import pathlib
            root = pathlib.Path(args["target"])
            kw = args["kw"]
            hit = [str(p) for p in root.rglob("*")
                   if p.is_file() and kw in p.name]
            return {"ok": True, "count": len(hit), "files": hit[:50]}
        raise KeyError(name)

【约定】
    · call() 抛 KeyError 表示"没有这个工具"
    · 返回值随便什么，分发层会转成 JSON 并压成摘要
    · write=True 的工具在 Agent 关掉写权限时不会被调用
    · 加载失败不影响主程序，会在 list_plugins() 里显示原因
============================================================================
"""
from __future__ import annotations

import importlib.util
import traceback
from pathlib import Path
from typing import Any

_REG: dict[str, dict] = {}
_LOADED: list[dict] = []          # 每个插件文件的加载结果
_LOADED_ONCE = False


def plugin_dir() -> Path:
    # 同 memory：config.APP_DIR 不存在，except 兜底把插件甩到
    # Path.home()/"ReverseForge"。统一到 DATA_ROOT。
    from .. import config
    return config.DATA_ROOT / "plugins"


def ensure_loaded() -> None:
    global _LOADED_ONCE
    if not _LOADED_ONCE:
        load()
        _LOADED_ONCE = True


def load() -> list[dict]:
    """扫描并加载插件目录。重复调用会先清空再重载。"""
    global _LOADED
    _REG.clear()
    _LOADED = []

    d = plugin_dir()
    if not d.is_dir():
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            return _LOADED

    for py in sorted(d.glob("*.py")):
        if py.name.startswith("_"):
            continue
        rec = {"file": py.name, "ok": False, "tools": [], "error": ""}
        try:
            spec = importlib.util.spec_from_file_location(
                "rf_plugin_" + py.stem, py)
            if not spec or not spec.loader:
                rec["error"] = "无法创建模块"
                _LOADED.append(rec)
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            tools = getattr(mod, "TOOLS", None) or []
            fn = getattr(mod, "call", None)
            if not isinstance(tools, list) or not callable(fn):
                rec["error"] = "缺少 TOOLS 列表或 call() 函数"
                _LOADED.append(rec)
                continue

            for t in tools:
                name = str((t or {}).get("name") or "").strip()
                if not name:
                    continue
                if name in _REG:
                    rec["error"] = f"工具名重复：{name}"
                    continue
                _REG[name] = {"spec": t, "call": fn, "file": py.name}
                rec["tools"].append(name)
            rec["ok"] = bool(rec["tools"])
            if not rec["ok"] and not rec["error"]:
                rec["error"] = "TOOLS 为空"
        except Exception as e:                           # noqa: BLE001
            rec["error"] = f"{type(e).__name__}: {e}"
            rec["trace"] = traceback.format_exc()[-800:]
        _LOADED.append(rec)
    return _LOADED


def reload() -> list[dict]:
    global _LOADED_ONCE
    _LOADED_ONCE = True
    return load()


def all_tools() -> list[dict]:
    """插件工具的 schema（和内置工具同格式），给 tool_schema 合并用。"""
    ensure_loaded()
    out = []
    for name, v in _REG.items():
        t = v["spec"]
        out.append({
            "name": name,
            "description": str(t.get("desc") or "（插件工具）"),
            "parameters": {
                "type": "object",
                "properties": {
                    k: {"type": (t.get("types") or {}).get(k, "string"),
                        "description": str(d)}
                    for k, d in (t.get("params") or {}).items()
                },
                "required": [k for k in (t.get("params") or {})
                             if k not in (t.get("types") or {}).get("_optional", [])],
            },
        })
    return out


def call(name: str, args: dict | None = None) -> Any:
    """分发到插件。没有这个工具抛 KeyError。"""
    ensure_loaded()
    v = _REG.get(name)
    if not v:
        raise KeyError(name)
    return v["call"](name, dict(args or {}))


def has(name: str) -> bool:
    ensure_loaded()
    return name in _REG


def write_tools() -> list[str]:
    ensure_loaded()
    return [n for n, v in _REG.items() if v["spec"].get("write")]


def list_plugins() -> dict:
    ensure_loaded()
    return {
        "dir": str(plugin_dir()),
        "count": len(_REG),
        "tools": sorted(_REG.keys()),
        "plugins": _LOADED,
    }


def write_template(name: str = "my_tools") -> Path:
    """生成一个可直接改的示例插件。"""
    d = plugin_dir()
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{name}.py"
    if p.exists():
        return p
    p.write_text('''# -*- coding: utf-8 -*-
"""自定义插件示例。改完保存，在工具箱点「重载插件」即可生效。"""

TOOLS = [
    {
        "name": "my_grep",
        "desc": "在目录里按文件名关键字搜索",
        "params": {"target": "目录路径", "kw": "关键字"},
        "write": False,
    },
]


def call(name, args):
    if name != "my_grep":
        raise KeyError(name)
    import pathlib
    root = pathlib.Path(args["target"])
    kw = str(args.get("kw") or "")
    hits = [str(p) for p in root.rglob("*")
            if p.is_file() and kw and kw.lower() in p.name.lower()]
    return {"ok": True, "count": len(hits), "files": hits[:50]}
''', encoding="utf-8")
    return p
