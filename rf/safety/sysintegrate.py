# -*- coding: utf-8 -*-
"""
============================================================================
 rf.safety.sysintegrate · 系统集成（开机自启 / 防休眠 / 锁屏后继续）
============================================================================

【为什么需要】
    定时任务要能「半夜自己跑」，前提是三件事：
      1. 程序在开机时自己起来        → 开机自启
      2. 跑任务时电脑别睡过去        → 防休眠
      3. 锁屏了也别中断              → 锁屏继续

    用户原话：「开机一直启动锁屏运行，让他最后来跑的」。

【怎么实现】
    开机自启    HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
                写当前 exe 路径。不用管理员权限，只影响当前用户。
    防休眠      SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
                程序退出时自动失效，不用手动清。
    锁屏继续    任务线程本身不受锁屏影响，但要保证进程不被挂起。
                另外告诉系统"我在忙"，避免 Modern Standby 直接挂起。

【注意】
    · 改注册表只动 HKCU 下自己那一条，不碰系统别处
    · 防休眠只在任务运行期间开，空闲时恢复，不然电池扛不住
    · 关掉程序 = 关掉防休眠，不会一直占着
============================================================================
"""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME = "ReverseForge"

# SetThreadExecutionState 标志
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002


def _exe_path() -> str:
    """当前程序的可执行路径（打包后是 exe，源码运行是 python + run.py）。"""
    if getattr(sys, "frozen", False):
        return sys.executable
    # 源码运行：用 pythonw 静默启动 run.py
    py = sys.executable
    pyw = str(Path(py).with_name("pythonw.exe"))
    if Path(pyw).is_file():
        py = pyw
    script = str(Path(__file__).resolve().parents[2] / "run.py")
    return f'"{py}" "{script}"'


# ---------------------------------------------------------------------------
# 开机自启
# ---------------------------------------------------------------------------

def autostart_enabled() -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            try:
                v, _ = winreg.QueryValueEx(k, APP_NAME)
                return bool(v)
            except FileNotFoundError:
                return False
    except OSError:
        return False


def set_autostart(enable: bool = True) -> dict:
    if os.name != "nt":
        return {"ok": False, "error": "仅支持 Windows"}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY,
                            0, winreg.KEY_SET_VALUE) as k:
            if enable:
                winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, _exe_path())
            else:
                try:
                    winreg.DeleteValue(k, APP_NAME)
                except FileNotFoundError:
                    pass
        return {"ok": True, "enabled": enable, "path": _exe_path()}
    except OSError as e:
        return {"ok": False, "error": str(e)}


# ---------------------------------------------------------------------------
# 防休眠
# ---------------------------------------------------------------------------

_sleep_held = False


def prevent_sleep(enable: bool = True, keep_display: bool = False) -> dict:
    """任务运行期间调用；结束时传 False 恢复。"""
    global _sleep_held
    if os.name != "nt":
        return {"ok": False, "error": "仅支持 Windows"}
    try:
        flags = ES_CONTINUOUS
        if enable:
            flags |= ES_SYSTEM_REQUIRED
            if keep_display:
                flags |= ES_DISPLAY_REQUIRED
        r = ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(flags))
        _sleep_held = bool(enable)
        return {"ok": bool(r), "holding": enable}
    except Exception as e:                               # noqa: BLE001
        return {"ok": False, "error": str(e)}


def sleep_held() -> bool:
    return _sleep_held


# ---------------------------------------------------------------------------
# 状态汇总
# ---------------------------------------------------------------------------

def status() -> dict:
    return {
        "autostart": autostart_enabled(),
        "sleep_held": _sleep_held,
        "exe": _exe_path(),
        "platform": os.name,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(status(), ensure_ascii=False, indent=1))
