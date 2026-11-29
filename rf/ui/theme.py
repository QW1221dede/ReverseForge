#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.ui.theme · 视觉层（双主题）
============================================================================

    两套调色板，模块级变量随主题切换而重绑；app.py 用 `T.BG` 这种属性访问，
    所以 set_theme() 之后新建的控件自动拿到新颜色。

    浅色（默认）：白底 + 浅灰面板 + 深灰字 + 蓝色主操作
                 布局留白、细边框、低饱和，参照 Open ReverseLab 的克制风
    深色：        近黑底 + 橙强调，长时间盯代码不刺眼

    刻意不用第三方主题库 —— 打包后任何额外依赖都会变成事故源。
============================================================================
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import ttk

# ---------------- 深色 ----------------
_DARK = {
    "BG":        "#0e1014",   # 窗口底
    "PANEL":     "#151821",   # 面板
    "PANEL2":    "#1b1f2a",   # 次级面板 / 输入框
    "BORDER":    "#262c39",   # 分隔线
    "TEXT":      "#d6dbe6",   # 主文字
    "MUTED":     "#79839a",   # 次要文字
    "ACCENT":    "#ff8a3d",   # 强调（橙）
    "ACCENT_D":  "#cc6a26",
    "ACCENT_H":  "#ffa15f",   # 悬停
    "ON_ACCENT": "#141414",   # 强调底上的字
    "OK":        "#3ddc84",
    "WARN":      "#f2c14e",
    "ERR":       "#ff5f5f",
    "SEL":       "#232a38",   # 选中行
    "TERM_BG":   "#0b0d11",
    "TERM_FG":   "#c8d0de",
    "TERM_OK":   "#4ade80",
    "TERM_WARN": "#fbbf24",
    "TERM_ERR":  "#f87171",
    "TERM_CMD":  "#7dd3fc",
    "TRACK":     "#2b3243",   # 进度槽
    "SCROLL_BG": "#3c4658",
    "SCROLL_TR": "#12161d",
    "SCROLL_HV": "#55617a",
    "SCROLL_LT": "#4a5568",
    "DISABLED":  "#5a4029",
    "DISABLED_FG": "#9a8775",
}

# ---------------- 浅色 ----------------
_LIGHT = {
    "BG":        "#ffffff",
    "PANEL":     "#f7f8fa",
    "PANEL2":    "#f0f1f3",
    "BORDER":    "#e4e6eb",
    "TEXT":      "#1f2328",
    "MUTED":     "#6b7280",
    "ACCENT":    "#2563eb",   # 蓝：主操作 / 选中 / 进度
    "ACCENT_D":  "#1d4ed8",
    "ACCENT_H":  "#3b82f6",
    "ON_ACCENT": "#ffffff",
    "OK":        "#15803d",
    "WARN":      "#b45309",
    "ERR":       "#dc2626",
    "SEL":       "#e9ebef",
    "TERM_BG":   "#fbfbfc",
    "TERM_FG":   "#24292f",
    "TERM_OK":   "#15803d",
    "TERM_WARN": "#b45309",
    "TERM_ERR":  "#b91c1c",
    "TERM_CMD":  "#0550ae",
    "TRACK":     "#e9ebef",
    "SCROLL_BG": "#ced2d9",
    "SCROLL_TR": "#f2f3f5",
    "SCROLL_HV": "#aab0ba",
    "SCROLL_LT": "#d8dce2",
    "DISABLED":  "#e5e7eb",
    "DISABLED_FG": "#9ca3af",
}

_PALETTES = {"dark": _DARK, "light": _LIGHT}
_current = "light"


def _bind(name: str) -> None:
    """把调色板写进模块全局，供 T.BG 这类属性访问拿到新值。"""
    global _current, BG, PANEL, PANEL2, BORDER, TEXT, MUTED
    global ACCENT, ACCENT_D, ACCENT_H, ON_ACCENT, OK, WARN, ERR, SEL
    global TERM_BG, TERM_FG, TERM_OK, TERM_WARN, TERM_ERR, TERM_CMD
    global TRACK, SCROLL_BG, SCROLL_TR, SCROLL_HV, SCROLL_LT, DISABLED, DISABLED_FG
    p = _PALETTES[name]
    _current = name
    g = globals()
    for k, v in p.items():
        g[k] = v


def set_theme(name: str) -> str:
    """切换主题。返回实际生效的名字（未知值回落到 light）。"""
    name = (name or "").strip().lower()
    if name not in _PALETTES:
        name = "light"
    _bind(name)
    return name


def current_theme() -> str:
    return _current


def default_theme() -> str:
    """环境变量 RF_UI_THEME 可覆盖；默认浅色。"""
    return os.environ.get("RF_UI_THEME", "light")


# 先绑定默认主题，模块导入后 T.BG 等立即可用
_bind("light")

# ---------------- 字体 ----------------
def _pick(cands: list[str], fallback: str) -> str:
    """在当前系统已安装字体里挑第一个可用的。"""
    try:
        from tkinter import font as tkfont
        avail = {f.lower() for f in tkfont.families()}
        for c in cands:
            if c.lower() in avail:
                return c
    except Exception:
        pass
    return fallback


_UI_CANDS = ["Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "Segoe UI", "Arial"]
_MONO_CANDS = ["Cascadia Mono", "Consolas", "JetBrains Mono", "Courier New", "Courier"]

UI_FONT = ""       # 由 apply() 填充
UI_FONT_S = ""
UI_FONT_B = ""
MONO_FONT = ""


def apply(root: tk.Misc, scale: float = 1.0, theme: str = "") -> ttk.Style:
    """给整个应用套样式。返回 Style 以便局部微调。"""
    global UI_FONT, UI_FONT_S, UI_FONT_B, MONO_FONT

    set_theme(theme or default_theme())

    ui = _pick(_UI_CANDS, "TkDefaultFont")
    mono = _pick(_MONO_CANDS, "Courier New")
    UI_FONT = (ui, max(9, int(10 * scale)))
    UI_FONT_S = (ui, max(8, int(9 * scale)))
    UI_FONT_B = (ui, max(10, int(11 * scale)), "bold")
    MONO_FONT = (mono, max(9, int(10 * scale)))

    st = ttk.Style(root)
    try:
        st.theme_use("clam")     # clam 是唯一能被完整配色的内置主题
    except tk.TclError:
        pass

    root.configure(bg=BG)

    st.configure(".", background=PANEL, foreground=TEXT, font=UI_FONT,
                 bordercolor=BORDER, darkcolor=PANEL, lightcolor=PANEL,
                 troughcolor=PANEL2, focuscolor=ACCENT)
    st.configure("TFrame", background=PANEL)
    st.configure("Bg.TFrame", background=BG)
    st.configure("Panel.TFrame", background=PANEL)
    st.configure("Card.TFrame", background=PANEL2)
    st.configure("TLabel", background=PANEL, foreground=TEXT, font=UI_FONT)
    st.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=UI_FONT_S)
    st.configure("Head.TLabel", background=BG, foreground=TEXT, font=UI_FONT_B)
    st.configure("H1.TLabel", background=BG, foreground=TEXT,
                 font=(UI_FONT[0], int(15 * scale), "bold"))
    st.configure("Accent.TLabel", background=PANEL, foreground=ACCENT, font=UI_FONT_S)
    st.configure("TCheckbutton", background=PANEL, foreground=TEXT, font=UI_FONT)
    st.map("TCheckbutton", background=[("active", PANEL)],
           foreground=[("disabled", MUTED)])

    # 按钮：默认扁平，强调按钮实心
    st.configure("TButton", background=PANEL2, foreground=TEXT, font=UI_FONT,
                 borderwidth=0, padding=(10, 6), relief="flat")
    st.map("TButton",
           background=[("active", SEL), ("pressed", BORDER), ("disabled", PANEL)],
           foreground=[("disabled", MUTED)])
    st.configure("Accent.TButton", background=ACCENT, foreground=ON_ACCENT,
                 font=(UI_FONT[0], UI_FONT[1], "bold"), borderwidth=0,
                 padding=(14, 7))
    st.map("Accent.TButton",
           background=[("active", ACCENT_H), ("pressed", ACCENT_D),
                       ("disabled", DISABLED)],
           foreground=[("disabled", DISABLED_FG)])
    st.configure("Ghost.TButton", background=PANEL, foreground=MUTED,
                 borderwidth=0, padding=(8, 4))
    st.map("Ghost.TButton", background=[("active", PANEL2)],
           foreground=[("active", TEXT)])

    # 输入框
    st.configure("TEntry", fieldbackground=PANEL2, background=PANEL2,
                 foreground=TEXT, insertcolor=ACCENT, borderwidth=0,
                 padding=(8, 6))
    st.map("TEntry", fieldbackground=[("disabled", PANEL)],
           foreground=[("disabled", MUTED)])
    st.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2,
                 foreground=TEXT, arrowcolor=MUTED, borderwidth=0, padding=(6, 4))
    st.map("TCombobox", fieldbackground=[("readonly", PANEL2)],
           foreground=[("readonly", TEXT)])

    # 数字微调框：ttk 没有内建 TSpinbox 样式，不显式配就会退回系统主题
    _sb_opts = dict(fieldbackground=PANEL2, background=PANEL2, foreground=TEXT,
                    arrowcolor=MUTED, insertcolor=ACCENT, borderwidth=0,
                    padding=(6, 5))
    try:
        st.configure("TSpinbox", **_sb_opts)
        st.map("TSpinbox",
               fieldbackground=[("disabled", PANEL), ("readonly", PANEL2)],
               foreground=[("disabled", MUTED)],
               arrowcolor=[("active", TEXT)])
    except Exception:                                    # noqa: BLE001
        pass

    # 进度条
    st.configure("TProgressbar", background=ACCENT, troughcolor=TRACK,
                 borderwidth=0, thickness=6, lightcolor=ACCENT, darkcolor=ACCENT)
    st.configure("Thin.Horizontal.TProgressbar", background=ACCENT,
                 troughcolor=TRACK, borderwidth=0, thickness=6,
                 lightcolor=ACCENT, darkcolor=ACCENT)

    # Notebook
    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", background=BG, foreground=MUTED,
                 padding=(16, 8), borderwidth=0, font=UI_FONT)
    st.map("TNotebook.Tab",
           background=[("selected", PANEL), ("active", PANEL2)],
           foreground=[("selected", ACCENT), ("active", TEXT)])

    # 分隔条
    st.configure("TPanedwindow", background=BG)
    st.configure("Sash", sashthickness=6, gripcount=0, background=BG)

    # 滚动条：滑块要比槽亮/深一档，否则看不出来
    st.configure("TScrollbar", background=SCROLL_BG, troughcolor=SCROLL_TR,
                 bordercolor=SCROLL_TR, lightcolor=SCROLL_LT, darkcolor=SCROLL_LT,
                 borderwidth=0, arrowcolor=MUTED, arrowsize=14, width=11)
    st.map("TScrollbar",
           background=[("active", SCROLL_HV), ("pressed", ACCENT)],
           arrowcolor=[("active", TEXT)])

    # 树
    st.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                 foreground=TEXT, borderwidth=0, rowheight=max(22, int(24 * scale)),
                 font=UI_FONT_S)
    st.configure("Treeview.Heading", background=PANEL2, foreground=MUTED,
                 font=UI_FONT_S, borderwidth=0, padding=(6, 4))
    st.map("Treeview", background=[("selected", SEL)],
           foreground=[("selected", TEXT)])

    # 标签页内的容器
    st.configure("Tab.TFrame", background=PANEL)

    return st


def make_text(parent, mono: bool = True, bg: str | None = None,
              fg: str | None = None, size: int | None = None, **kw) -> tk.Text:
    """
    统一风格的 Text 控件（带基本配色与边距）。

    height 默认 8 行而不是 tk 默认的 24 行：24 行约 400px，一个页面叠两个
    就超过窗口高度，而 pack 在空间不足时会把最后排控件压成 0 高度 ——
    表现就是「按钮/输入框莫名消失」。布局靠 expand 撑开，不靠请求高度。
    """
    font = (MONO_FONT[0], size or MONO_FONT[1]) if mono else (UI_FONT[0], size or UI_FONT[1])
    # width=1：tk 默认 80 字符宽 ≈ 620px，会让整页的「请求宽度」虚高，
    # 窗口一窄就把右边裁掉。实际宽度由 fill/expand 决定，不需要请求值。
    t = tk.Text(
        parent,
        width=kw.pop("width", 1),
        bg=bg or TERM_BG, fg=fg or TERM_FG,
        insertbackground=ACCENT if mono else TEXT,
        selectbackground=SEL, selectforeground=TEXT,
        font=font, borderwidth=0, highlightthickness=0,
        padx=10, pady=8, wrap=kw.pop("wrap", "none"),
        undo=kw.pop("undo", False), height=kw.pop("height", 8), **kw,
    )
    t.configure(state="disabled")
    return t
