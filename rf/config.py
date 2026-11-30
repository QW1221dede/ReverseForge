#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.config · 全局配置与工具链路径探测
============================================================================

【职责】
    1. 定位本机已安装的逆向工具（jadx / apktool / rizin / Ghidra / 7zr / nmap ...）
    2. 决定 JDK 用哪一个（jadx 要 JDK17+，Ghidra 12 要 JDK21）
    3. 维护工作区目录（每个分析目标一个独立子目录，产物不互相污染）
    4. 读写用户配置 JSON

【设计原则】
    * 探测顺序：显式配置 > 环境变量 > 候选路径 > PATH 查找。
    * 版本目录名带版本号（如 ghidra_12.2_PUBLIC），一律用通配匹配，不硬编码。
    * 任何一项探测失败都不抛异常，只返回 None —— 让上层决定降级策略。
============================================================================
"""

from __future__ import annotations

import functools
import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# 基础目录
# ---------------------------------------------------------------------------

APP_NAME = "ReverseForge"
APP_CN = "逆锻台"
APP_VERSION = "1.0.6"


def _user_root() -> Path:
    """用户级数据目录，不放在程序目录里，避免打包成 exe 后写不进去。"""
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
    if base:
        return Path(base) / APP_NAME
    return Path.home() / ("." + APP_NAME.lower())


USER_ROOT: Path = _user_root()
WORKSPACE_ROOT: Path = USER_ROOT / "workspace"      # 每次分析一个子目录
LOG_ROOT: Path = USER_ROOT / "logs"                 # 运行日志
SCRIPT_ROOT: Path = USER_ROOT / "scripts"           # 用户自定义脚本
CONFIG_FILE: Path = USER_ROOT / "settings.json"     # 用户配置

# ---------------------------------------------------------------------------
# 隔离库目录（vendored site-packages）
#
# 有些逆向库会和已有包抢名字，最典型的是 keystone-engine：
# OpenStack 的 keystone（身份认证）先占了 site-packages/keystone/，
# pip 再装 keystone-engine 时核心文件 keystone.dll 写不进去，
# __init__.py 变成 0 字节 —— import 成功但啥都没有。
#
# 解法：把这类库装到独立目录，运行时把这个目录插到 sys.path 最前面，
# 不动用户环境里的任何包，也不需要卸载谁。
# ---------------------------------------------------------------------------
_VENDOR_SITE_DIRS: tuple[Path, ...] = (
    Path(r"E:\Tools\Python312\site-rf"),
    USER_ROOT / "site-rf",
)


def vendor_site_dirs() -> list[Path]:
    """返回存在的隔离库目录（按优先级排列）。"""
    out: list[Path] = []
    for d in _VENDOR_SITE_DIRS:
        try:
            if d.is_dir() and d not in out:
                out.append(d)
        except OSError:
            pass
    return out


def ensure_site_paths() -> list[str]:
    """
    把隔离库目录插到 sys.path 最前面，返回实际插入的路径。

    必须在任何逆向库被 import 之前调用。
    """
    import sys as _sys
    added: list[str] = []
    for d in vendor_site_dirs():
        s = str(d)
        if s not in _sys.path:
            _sys.path.insert(0, s)
            added.append(s)
    return added


# 用户级「应用数据」根目录：长期记忆、会话、审计、备份、插件、自动化、
# 模型 profile、类型插件都放这儿。
#
# 历史 bug：这些模块原先引用 config.APP_DIR —— 而 config 里从来没有这个
# 属性，AttributeError 被各自 except 吞掉，全部落到 Path.home()/"ReverseForge"。
# 结果数据和配置/settings.json 分居两个根目录（AppData\...\ReverseForge 与
# C:\Users\<用户>\ReverseForge），备份与记忆看着像"丢了"。
#
# 现在统一到 USER_ROOT，与 settings.json 同根。
DATA_ROOT: Path = USER_ROOT

# 程序自带资源（打包后指向 sys._MEIPASS）
def _app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent


APP_ROOT: Path = _app_root()
BUILTIN_SCRIPT_ROOT: Path = APP_ROOT / "scripts"


def ensure_dirs() -> None:
    """确保所有运行期目录存在。启动时调用一次。"""
    for d in (USER_ROOT, WORKSPACE_ROOT, LOG_ROOT, SCRIPT_ROOT):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass


def reply_lang() -> str:
    """用户在设置页选的回复语言（ui.lang）：'zh' 或 'en'。

    设置页「语言」下拉保存到这里。以前这里存了却没人读，AgentLoop 的
    force_chinese 默认值写死 True，选了 English 照样被系统提示强制中文。
    现在所有 Agent 入口都 through 这个函数取默认值。
    """
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        lang = str((raw.get("ui") or {}).get("lang") or "zh").lower()
        return "en" if lang.startswith("en") else "zh"
    except Exception:                                # noqa: BLE001
        return "zh"


def want_chinese(explicit: bool | None = None) -> bool:
    """Agent 是否强制中文回复。

    explicit 是调用方显式传入的值（桌面端的中文勾选框 / API 的 chinese 字段），
    优先于设置页；没传才跟随设置页的 ui.lang。
    """
    if explicit is not None:
        return bool(explicit)
    return reply_lang() == "zh"


# ---------------------------------------------------------------------------
# 工具链根目录候选
# ---------------------------------------------------------------------------

# 这台机器上的实际布局，同时兼顾别人的机器
TOOLCHAIN_ROOTS: list[Path] = [
    Path(r"D:\android_tools\tools"),
    Path(r"D:\android_tools"),
    Path(r"E:\Tools"),
    Path(r"C:\Tools"),
    Path(r"D:\Tools"),
]

# ---------------------------------------------------------------------------
# 内置工具目录（vendor）
#
# "开箱即用"的落地方式：安装脚本把 jdk/apktool/adb/aapt2/apksigner/7zr
# 装到这里，程序优先用它，完全不依赖系统里装了什么。
#
# 三个位置都要认：
#   1. RF_VENDOR 环境变量（调试/便携版用）
#   2. 程序目录/vendor         （绿色版：整目录拷走就能用）
#   3. %LOCALAPPDATA%/ReverseForge/vendor （安装版：install.ps1 装到这里）
# ---------------------------------------------------------------------------

def vendor_dirs() -> list[Path]:
    ds: list[Path] = []
    env = os.environ.get("RF_VENDOR", "").strip()
    if env:
        ds.append(Path(env))
    exe_dir = Path(sys.executable).parent
    ds.append(exe_dir / "vendor")
    ds.append(APP_ROOT / "vendor")
    ds.append(USER_ROOT / "vendor")
    seen: set[str] = set()
    out: list[Path] = []
    for d in ds:
        try:
            key = str(d.resolve()).lower()
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        if d.is_dir():
            out.append(d)
    return out


def _vendor_sub(*parts: str) -> list[Path]:
    """在 vendor 下按相对路径展开成候选（存在才返回）。"""
    out: list[Path] = []
    for v in vendor_dirs():
        p = v.joinpath(*parts)
        if p.exists():
            out.append(p)
    return out


# 把 vendor 塞到搜索列表最前面 —— 内置的优先于系统装的，
# 版本可控，也不会因为用户机器上有个旧 JDK 就跑不起来。
_VENDOR0 = vendor_dirs()
if _VENDOR0:
    TOOLCHAIN_ROOTS = _VENDOR0 + TOOLCHAIN_ROOTS

JDK_CANDIDATES: list[Path] = [
    *[v / "jdk" for v in _VENDOR0],
    *[p for v in _VENDOR0 for p in sorted(v.glob("jdk*")) if p.is_dir()],
    Path(r"D:\android_tools\jdk21"),
    Path(r"D:\android_tools\jdk17"),
    Path(r"C:\Program Files\Eclipse Adoptium"),
    Path(r"C:\Program Files\Java"),
    Path(r"C:\Program Files\Microsoft"),
]


def _glob_dir(root: Path, pattern: str) -> Path | None:
    """
    在 root 下按通配找目录，取"版本号最大"的那个。

    版本号排序用朴素的分段数字比较，不做完整 semver 解析 —— 够用。
    """
    if not root.is_dir():
        return None
    hits = [p for p in root.glob(pattern) if p.is_dir()]
    if not hits:
        return None

    def _key(p: Path):
        parts = []
        for seg in p.name.replace("-", ".").replace("_", ".").split("."):
            parts.append((0, int(seg), "") if seg.isdigit() else (1, 0, seg))
        return parts

    try:
        hits.sort(key=_key)
    except Exception:
        pass
    return hits[-1]


def find_jdk(major: int) -> Path | None:
    """
    找一个指定大版本的 JDK 根目录（含 bin/java.exe）。

    major=17 给 jadx/apktool；major=21 给 Ghidra 12。
    """
    env_key = f"JAVA_HOME_{major}"
    if os.environ.get(env_key):
        p = Path(os.environ[env_key])
        if (p / "bin" / "java.exe").exists():
            return p

    patterns = [
        f"jdk{major}*", f"jdk-{major}*", f"*jdk*{major}*",
        f"jdk-{major}.0*", f"jdk{major}.0*",
    ]
    for root in JDK_CANDIDATES:
        for pat in patterns:
            hit = _glob_dir(root, pat)
            if hit and (hit / "bin" / "java.exe").exists():
                return hit
            # 有的目录是 jdk-21.0.13+9 这种，再下钻一层
            if hit:
                for sub in hit.iterdir() if hit.is_dir() else []:
                    if sub.is_dir() and (sub / "bin" / "java.exe").exists():
                        return sub

    # 最后看 PATH 里的 java
    java = shutil.which("java")
    if java:
        home = Path(java).resolve().parent.parent
        try:
            out = run_quiet([str(Path(java)), "-version"])
            if f'version "{major}.' in out or f"version {major}." in out:
                return home
        except Exception:
            pass
    return None


def find_java() -> Path | None:
    """通用 java（优先 17，其次任意在 PATH 里的）。"""
    return find_jdk(17) or find_jdk(21)


def run_quiet(cmd: list[str], timeout: int = 8) -> str:
    """跑一条命令，只取输出文本；失败返回空串。用于版本探测。"""
    import subprocess

    flags = 0
    if sys.platform == "win32":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        p = subprocess.run(
            cmd, capture_output=True, timeout=timeout, creationflags=flags,
        )
        raw = (p.stdout or b"") + (p.stderr or b"")
        for enc in ("utf-8", "gbk", "cp936"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# 工具路径探测
# ---------------------------------------------------------------------------

def _first_existing(paths: list[Path]) -> Path | None:
    for p in paths:
        if p.exists():
            return p
    return None


def find_jadx_bin() -> Path | None:
    """jadx 命令行入口（.bat / .exe / 无扩展的 shell 脚本）。"""
    roots = list(TOOLCHAIN_ROOTS)
    cands: list[Path] = list(_vendor_sub("jadx", "bin", "jadx.bat"))
    cands += _vendor_sub("jadx", "bin", "jadx.exe")
    for r in roots:
        for sub in ("jadx/bin", "tools/jadx/bin", "jadx"):
            cands.append(r / sub / "jadx.bat")
            cands.append(r / sub / "jadx.exe")
            cands.append(r / sub / "jadx")
    # 通配一层（jadx-1.5.6 之类）
    for r in roots:
        for pat in ("jadx*/bin/jadx.bat", "tools/jadx*/bin/jadx.bat"):
            cands.extend(sorted(r.glob(pat)))
    hit = _first_existing(cands)
    if hit:
        return hit
    w = shutil.which("jadx") or shutil.which("jadx.bat")
    return Path(w) if w else None


def find_apktool_jar() -> Path | None:
    roots = list(TOOLCHAIN_ROOTS)
    cands: list[Path] = list(_vendor_sub("apktool.jar"))
    cands += _vendor_sub("apktool", "apktool.jar")
    for r in roots:
        cands += [r / "apktool.jar", r / "tools/apktool.jar"]
        cands += sorted(r.glob("apktool*.jar"))
        cands += sorted(r.glob("tools/apktool*.jar"))
    return _first_existing(cands)


# 全盘找工具时必须跳过的目录：SDK / 语言运行时 / 依赖缓存，
# 这些里面绝不会有我们要的逆向工具，但文件数占九成以上。
_SKIP_DIRS = {
    "sdk", "cmdline-tools", "rustup", "node_modules", ".git", ".svn",
    "platforms", "build-tools", "system-images", "emulator", "sources",
    "jdk17", "jdk21", "__pycache__", "site-packages", "system32",
}


def _find_by_name(root: Path, filename: str, max_depth: int = 5,
                  limit: int = 8) -> list[Path]:
    """
    按文件名查找，带深度上限 + 跳过无关大目录。

    比 Path.glob("**/x") 快几十倍 —— 后者会把整个 Android SDK
    的几万个文件都遍历一遍（实测单个 glob 19 秒）。
    """
    if not root.is_dir():
        return []
    want = filename.lower()
    out: list[Path] = []
    base = len(root.parts)
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            d = Path(dirpath)
            if len(d.parts) - base >= max_depth:
                dirnames[:] = []
            else:
                dirnames[:] = [x for x in dirnames if x.lower() not in _SKIP_DIRS]
            if want in {f.lower() for f in filenames}:
                out.append(d / filename)
                if len(out) >= limit:
                    break
    except OSError:
        pass
    return out


def find_rizin_bin() -> Path | None:
    cands: list[Path] = []
    for r in TOOLCHAIN_ROOTS:
        cands += [r / "rizin" / "bin" / "rizin.exe", r / "tools/rizin/bin/rizin.exe"]
        cands += _find_by_name(r, "rizin.exe")
        if len(cands) >= 8:
            break
    hit = _first_existing(cands)
    if hit:
        return hit
    w = shutil.which("rizin")
    return Path(w) if w else None


def find_rz_bin() -> Path | None:
    rz = find_rizin_bin()
    if rz:
        sib = rz.with_name("rz-bin.exe")
        if sib.exists():
            return sib
    w = shutil.which("rz-bin")
    return Path(w) if w else None


def find_ghidra_headless() -> Path | None:
    cands: list[Path] = []
    for r in TOOLCHAIN_ROOTS:
        cands += [r / "ghidra/support/analyzeHeadless.bat"]
        cands += _find_by_name(r, "analyzeHeadless.bat", max_depth=6)
        if len(cands) >= 8:
            break
    return _first_existing(cands)


def find_7zr() -> Path | None:
    roots = list(TOOLCHAIN_ROOTS)
    cands: list[Path] = _vendor_sub("7zr.exe") + _vendor_sub("7z.exe")
    for r in roots:
        cands += [r / "7zr.exe", r / "tools/7zr.exe", r / "7z.exe", r / "tools/7z.exe"]
    hit = _first_existing(cands)
    if hit:
        return hit
    for name in ("7zr", "7z"):
        w = shutil.which(name)
        if w:
            return Path(w)
    for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if Path(p).exists():
            return Path(p)
    return None


def find_apksigner() -> Path | None:
    cands: list[Path] = []
    for v in vendor_dirs():
        cands += sorted(v.glob("build-tools/*/apksigner.bat"), reverse=True)
        cands += sorted(v.glob("build-tools/*/lib/apksigner.jar"), reverse=True)
        cands += [v / "apksigner.bat", v / "bin/apksigner.bat"]
    for sdk in (r"D:\android_tools\sdk", r"C:\Android\Sdk", r"E:\Tools\AndroidBuild"):
        cands += sorted(Path(sdk).glob("build-tools/*/apksigner.bat"), reverse=True)
        cands += sorted(Path(sdk).glob("build-tools/*/lib/apksigner.jar"), reverse=True)
    return _first_existing(cands)


# ---------------------------------------------------------------------------
# 通用多源探测器 —— 逆向生态的工具散落在各种地方：
#   vendor 目录 / 工具链根 / PATH / Python 包 / 程序安装目录 / 用户工具目录。
# 与其给每个工具写一个 find_xxx（三十多个必然漏），不如用统一策略。
# ---------------------------------------------------------------------------

# 已知的程序安装位置（Windows）
_PROGRAM_DIRS: tuple[Path, ...] = (
    Path(r"C:\Program Files"),
    Path(r"C:\Program Files (x86)"),
    Path(r"C:\ProgramData\chocolatey\bin"),
    Path(r"C:\ProgramData\chocolatey\lib"),
)

# 用户自装工具的常见落点
_USER_TOOL_DIRS: tuple[Path, ...] = (
    Path.home() / "scoop" / "shims",
    Path.home() / ".local" / "bin",
    Path.home() / "AppData" / "Local" / "Programs",
    Path.home() / "AppData" / "Roaming" / "npm",
)


def _iter_program_dirs() -> "list[Path]":
    out: list[Path] = []
    for base in _PROGRAM_DIRS:
        if not base.is_dir():
            continue
        try:
            for child in base.iterdir():
                if child.is_dir():
                    out.append(child)
        except OSError:
            pass
    return out


def find_tool_by_cmd(cmd: str,
                     extra_names: tuple[str, ...] = (),
                     search_dirs: bool = True) -> Path | None:
    """
    按命令名找一个可执行文件，多源探测：

      1. vendor / 工具链根下的同名文件（含 .exe/.bat/.cmd/无扩展）
      2. PATH
      3. 常见程序安装目录（Program Files 等）下的同名文件
      4. 用户工具目录（scoop / pipx / npm）
      5. 额外别名（extra_names）

    cmd 形如 "frida" 时会依次尝试 frida.exe / frida.bat / frida.cmd / frida。
    """
    if not cmd:
        return None
    names: list[str] = []
    for base in (cmd,) + extra_names:
        base = base.strip()
        if not base:
            continue
        if Path(base).suffix:                 # 已经带扩展名（analyzeHeadless.bat）
            names.append(base)
        else:
            names += [base + ".exe", base + ".bat", base + ".cmd", base]

    # 1) vendor / 工具链根
    cands: list[Path] = []
    for n in names:
        cands += _vendor_sub(n)
        for r in TOOLCHAIN_ROOTS:
            cands.append(r / n)
            cands.append(r / "bin" / n)
            cands.append(r / "tools" / n)
            # 版本目录形态：ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat
            cands.append(r / "support" / n)
            cands.append(r / "bin" / "support" / n)
    hit = _first_existing(cands)
    if hit:
        return hit

    # 1b) 工具链根下的嵌套版本目录形态：
    #     ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat
    #     rizin/rizin-win-installer-vs2019_static-64/bin/rz-bin.exe
    for r in TOOLCHAIN_ROOTS:
        try:
            subdirs = [d for d in r.iterdir() if d.is_dir()]
        except OSError:
            continue
        # 一层子目录（如 ghidra/）
        for d in subdirs:
            for n in names:
                for rel in ((n,), ("support", n), ("bin", n), ("bin", "support", n),
                            ("libexec", n), ("cmd", n)):
                    cands.append(d.joinpath(*rel))
        # 两层子目录（如 ghidra/ghidra_12.2_PUBLIC/）
        for d in subdirs:
            try:
                subs2 = [x for x in d.iterdir() if x.is_dir()]
            except OSError:
                continue
            for d2 in subs2:
                for n in names:
                    for rel in ((n,), ("support", n), ("bin", n), ("bin", "support", n),
                                ("libexec", n), ("cmd", n)):
                        cands.append(d2.joinpath(*rel))
        hit = _first_existing(cands)
        if hit:
            return hit

    # 2) PATH
    for n in names:
        w = shutil.which(n)
        if w:
            return Path(w)
    for n in names:
        w = shutil.which(n.replace(".exe", "").replace(".bat", "").replace(".cmd", ""))
        if w:
            return Path(w)

    if not search_dirs:
        return None

    # 3) 程序安装目录（只看一层，避免全盘扫）
    cands = []
    for d in _iter_program_dirs():
        for n in names:
            cands.append(d / n)
            cands.append(d / "bin" / n)
            cands.append(d / "support" / n)
    hit = _first_existing(cands)
    if hit:
        return hit

    # 4) 用户工具目录
    cands = []
    for d in _USER_TOOL_DIRS:
        for n in names:
            cands.append(d / n)
    return _first_existing(cands)


def find_tool_by_pymod(mod: str) -> str | None:
    """
    探测一个 Python 模块是否可用，返回版本串（拿不到就返回 "present"）。

    只用 importlib.util.find_spec —— 不真正 import。
    真正 import 一次 angr / lief 要好几秒，探测阶段不能这么干。
    """
    if not mod:
        return None
    try:
        import importlib.util as _u
        spec = _u.find_spec(mod)
    except (ImportError, ValueError, ModuleNotFoundError):
        return None
    except Exception:                            # noqa: BLE001
        return None
    if spec is None:
        return None
    # 能拿到版本就拿，拿不到也不影响判断
    try:
        import importlib.metadata as _md
        dist = {"capstone": "capstone", "unicorn": "unicorn",
                "keystone": "keystone-engine", "lief": "lief",
                "pefile": "pefile", "angr": "angr", "yara": "yara-python",
                "androguard": "androguard", "qiling": "qiling",
                "scapy": "scapy", "miasm": "miasm", "apkid": "apkid",
                "ssdeep": "ssdeep", "ghidriff": "ghidriff"}.get(mod, mod)
        return _md.version(dist) or "present"
    except Exception:                            # noqa: BLE001
        return "present"


def find_rizin_family() -> dict[str, Path]:
    """
    一次定位 rizin 全家桶（rizin / rz-bin / rz-asm / rz-hash / rz-diff ...）。

    这些是同一套安装里的兄弟程序，找到一个就能推出其余的位置。
    """
    out: dict[str, Path] = {}
    main = find_tool_by_cmd("rizin")
    if main:
        sib = main.parent
        for tool in ("rizin", "rz-bin", "rz-asm", "rz-ax", "rz-hash",
                     "rz-diff", "rz-find", "rz-run", "rz-sign", "rz-gg"):
            for ext in (".exe", ".bat", ".cmd", ""):
                p = sib / (tool + ext)
                if p.exists():
                    out[tool] = p
                    break
    # 兜底：单独再找一遍缺失的
    for tool in ("rz-bin", "rz-asm", "rz-ax", "rz-hash", "rz-diff", "rz-find"):
        if tool not in out:
            p = find_tool_by_cmd(tool)
            if p:
                out[tool] = p
    return out


def python_exe() -> str:
    """当前解释器路径 —— 脚本里要起 Python 子进程时用。"""
    return sys.executable or "python"


# ---------------------------------------------------------------------------
# 用户配置
# ---------------------------------------------------------------------------

DEFAULT_SETTINGS: dict = {
    "tool_overrides": {},          # {"jadx": "D:/xx/jadx.bat"}
    "last_target": "",
    "auto_open_output": True,
    "term_font_size": 10,
    "code_font_size": 11,
    "annotate": {
        "enable": True,
        "max_methods_per_file": 200,
        "infer_from_api": True,
        "mark_obfuscated": True,
    },
    "llm": {
        "enable": False,
        "base_url": "",
        "api_key": "",
        "model": "",
    },
}


@dataclass
class Settings:
    data: dict = field(default_factory=dict)

    def __post_init__(self):
        merged = json.loads(json.dumps(DEFAULT_SETTINGS))
        _deep_merge(merged, self.data or {})
        self.data = merged

    def get(self, key: str, default=None):
        cur = self.data
        for seg in key.split("."):
            if not isinstance(cur, dict) or seg not in cur:
                return default
            cur = cur[seg]
        return cur

    def set(self, key: str, value) -> None:
        segs = key.split(".")
        cur = self.data
        for seg in segs[:-1]:
            cur = cur.setdefault(seg, {})
        cur[segs[-1]] = value

    def save(self) -> None:
        ensure_dirs()
        try:
            CONFIG_FILE.write_text(
                json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            pass


def _deep_merge(dst: dict, src: dict) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


def load_settings() -> Settings:
    if CONFIG_FILE.exists():
        try:
            return Settings(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except Exception:
            pass
    return Settings()


# ---------------------------------------------------------------------------
# 进程内缓存
#   工具路径探测要遍历磁盘，一次几十毫秒到几百毫秒。同一进程里重复调用
#   （注册表构建、每个工具取 JDK、脚本里反复 tool()）没必要重复扫。
# ---------------------------------------------------------------------------
for _fn in (
    find_jdk, find_java, find_jadx_bin, find_apktool_jar,
    find_rizin_bin, find_rz_bin, find_ghidra_headless, find_7zr, find_apksigner,
):
    globals()[_fn.__name__] = functools.lru_cache(maxsize=None)(_fn)
del _fn
