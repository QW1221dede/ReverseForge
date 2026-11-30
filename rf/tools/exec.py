#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.tools.exec · 能力执行器
============================================================================

【它解决什么】
    有了能力矩阵还不够 —— 用户要的是「把这个 so 反编译出来」，
    不是「Ghidra 在 12.2 版本」。

    这一层把「能力」变成「一次真实的调用」：
        cap_exec("decompile", target="libfoo.so")
        → 自动挑可用的方案（ghidra / rizin / retdec）
        → 按该方案拼出正确的命令行
        → 走 runner 执行（超时、编码回退、留痕）
        → 返回结果与用了哪套方案

【设计原则】
    1. 能力与方案解耦：调用方只说能力，不绑定具体工具。
    2. 缺工具就明说：返回缺失清单，而不是静默失败或假装成功。
    3. Python 方案走内联 API（angr/capstone/lief…），不绕子进程。
    4. 全部写操作落到 out_dir，不动用户原文件。
============================================================================
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .. import config
from . import capabilities as caps
from . import runner


@dataclass
class CapResult:
    """一次能力执行的结果。"""
    cap: str
    ok: bool
    tool: str = ""                 # 实际用了哪个方案
    tool_note: str = ""
    data: Any = None
    out: str = ""                  # 文本输出（命令类）
    out_path: str = ""             # 产物路径（文件类）
    rc: int = 0
    error: str = ""
    missing: list[dict] = field(default_factory=list)
    log: list[str] = field(default_factory=list)

    def brief(self) -> str:
        if self.ok:
            head = f"[{self.cap}] 用 {self.tool}"
            if self.out_path:
                return f"{head} → {self.out_path}"
            return head
        return f"[{self.cap}] 失败：{self.error or '未知错误'}"


# ---------------------------------------------------------------------------
# Python 方案：内联 API 执行（不绕子进程）
# ---------------------------------------------------------------------------

def _elf_code_regions(path: Path) -> list[tuple[int, int, int]]:
    """
    从 ELF 里找出可执行段，返回 [(文件偏移, 虚拟地址, 长度), ...]。

    直接从文件偏移 0 反汇编是错的 —— 那是 ELF 头，不是代码。
    必须先拿到 .text / .init / .fini 这类可执行段。
    """
    import struct                                   # noqa: PLC0415

    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return []
    is64 = data[4] == 2
    little = data[5] == 1
    end = "<" if little else ">"

    try:
        if is64:
            e_shoff = struct.unpack_from(end + "Q", data, 0x28)[0]
            e_shentsize = struct.unpack_from(end + "H", data, 0x3A)[0]
            e_shnum = struct.unpack_from(end + "H", data, 0x3C)[0]
            e_shstrndx = struct.unpack_from(end + "H", data, 0x3E)[0]
        else:
            e_shoff = struct.unpack_from(end + "I", data, 0x20)[0]
            e_shentsize = struct.unpack_from(end + "H", data, 0x2E)[0]
            e_shnum = struct.unpack_from(end + "H", data, 0x30)[0]
            e_shstrndx = struct.unpack_from(end + "H", data, 0x32)[0]

        # 节名表
        shstr_off = struct.unpack_from(
            end + ("Q" if is64 else "I"),
            data, e_shoff + e_shstrndx * e_shentsize +
            (0x18 if is64 else 0x10))[0]

        regions: list[tuple[int, int, int]] = []
        for i in range(e_shnum):
            base = e_shoff + i * e_shentsize
            name_off = struct.unpack_from(end + "I", data, base)[0]
            if is64:
                sh_type = struct.unpack_from(end + "I", data, base + 4)[0]
                sh_flags = struct.unpack_from(end + "Q", data, base + 8)[0]
                sh_addr = struct.unpack_from(end + "Q", data, base + 0x10)[0]
                sh_offset = struct.unpack_from(end + "Q", data, base + 0x18)[0]
                sh_size = struct.unpack_from(end + "Q", data, base + 0x20)[0]
            else:
                sh_type = struct.unpack_from(end + "I", data, base + 4)[0]
                sh_flags = struct.unpack_from(end + "I", data, base + 8)[0]
                sh_addr = struct.unpack_from(end + "I", data, base + 0x0C)[0]
                sh_offset = struct.unpack_from(end + "I", data, base + 0x10)[0]
                sh_size = struct.unpack_from(end + "I", data, base + 0x14)[0]

            # SHT_PROGBITS(1) 且带 SHF_EXECINSTR(4)
            if sh_type != 1 or not (sh_flags & 0x4) or sh_size == 0:
                continue
            regions.append((sh_offset, sh_addr, sh_size))
        if regions:
            return regions

        # 退化：按程序头找可加载可执行段
        if is64:
            e_phoff = struct.unpack_from(end + "Q", data, 0x20)[0]
            e_phentsize = struct.unpack_from(end + "H", data, 0x36)[0]
            e_phnum = struct.unpack_from(end + "H", data, 0x38)[0]
        else:
            e_phoff = struct.unpack_from(end + "I", data, 0x1C)[0]
            e_phentsize = struct.unpack_from(end + "H", data, 0x2A)[0]
            e_phnum = struct.unpack_from(end + "H", data, 0x2C)[0]
        for i in range(e_phnum):
            base = e_phoff + i * e_phentsize
            p_type = struct.unpack_from(end + "I", data, base)[0]
            if p_type != 1:      # PT_LOAD
                continue
            if is64:
                p_flags = struct.unpack_from(end + "I", data, base + 4)[0]
                p_offset = struct.unpack_from(end + "Q", data, base + 8)[0]
                p_vaddr = struct.unpack_from(end + "Q", data, base + 0x10)[0]
                p_filesz = struct.unpack_from(end + "Q", data, base + 0x20)[0]
            else:
                p_flags = struct.unpack_from(end + "I", data, base + 24)[0]
                p_offset = struct.unpack_from(end + "I", data, base + 4)[0]
                p_vaddr = struct.unpack_from(end + "I", data, base + 8)[0]
                p_filesz = struct.unpack_from(end + "I", data, base + 16)[0]
            if (p_flags & 0x1) and p_filesz:       # PF_X
                regions.append((p_offset, p_vaddr, p_filesz))
        return regions
    except (struct.error, IndexError):
        return []


def _py_capstone(path: Path, limit: int = 200) -> dict:
    """Capstone 反汇编：按可执行段解，而不是从文件头硬解。"""
    import capstone                                   # noqa: PLC0415

    data = path.read_bytes()
    is_elf = data[:4] == b"\x7fELF"

    if is_elf:
        regions = _elf_code_regions(path)
        if not regions:
            return {"count": 0, "insns": [], "arch": "arm64",
                    "note": "未找到可执行段"}
        # 取第一个可执行段
        off, vaddr, size = regions[0]
        chunk = data[off:off + min(size, 0x4000)]
        base = vaddr
    else:
        # 非 ELF：按 PE 入口或直接线性解
        chunk = data[:4096]
        base = 0x0
        regions = [(0, 0, len(chunk))]

    # 架构判断：ELF 头 e_machine（0xB7 = AArch64, 0x3E = x86-64）
    arch = "arm64"
    md = None
    if is_elf and len(data) >= 20:
        e_machine = int.from_bytes(data[0x12:0x14], "little")
        if e_machine == 0x3E:
            arch = "x86_64"
        elif e_machine == 0x28:
            arch = "arm"

    if arch == "x86_64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif arch == "arm":
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    else:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True

    insns = []
    for ins in md.disasm(chunk, base):
        insns.append({"addr": hex(ins.address), "size": ins.size,
                      "mnemonic": ins.mnemonic, "op_str": ins.op_str})
        if len(insns) >= limit:
            break
    return {"count": len(insns), "insns": insns, "arch": arch,
            "regions": [{"offset": hex(o), "vaddr": hex(v), "size": s}
                        for o, v, s in regions[:8]],
            "note": "按 ELF 可执行段反汇编，地址为真实虚拟地址"}


def _py_keystone(text: str, arch: str = "arm64") -> dict:
    """Keystone 汇编：文本 → 机器码。"""
    import keystone                                  # noqa: PLC0415

    ks = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
    enc, count = ks.asm(text, 0)
    return {"bytes": bytes(enc).hex(), "size": count, "arch": arch,
            "text": text}


def _py_unicorn(path: Path, addr: int = 0x1000, count: int = 64) -> dict:
    """Unicorn 仿真：把文件当代码跑一小段，看是否崩。"""
    import unicorn                                  # noqa: PLC0415
    from unicorn.arm64_const import UC_ARM64_REG_PC   # noqa: PLC0415

    data = path.read_bytes()[:4096]
    mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    BASE = 0x100000
    mu.mem_map(BASE, 0x100000)
    mu.mem_write(BASE, data)
    steps = {"count": 0}
    try:
        mu.emu_start(BASE + addr, BASE + addr + min(len(data), 0x400), count=count)
        steps["count"] = count
        steps["stopped"] = "normal"
    except unicorn.UcError as e:
        steps["stopped"] = "error"
        steps["error"] = str(e)
    steps["pc"] = hex(mu.reg_read(UC_ARM64_REG_PC))
    return steps


def _py_angr(path: Path) -> dict:
    """angr：加载二进制并恢复 CFG（静态分析，不做符号执行）。"""
    import angr                                     # noqa: PLC0415

    proj = angr.Project(str(path), auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True)
    # angr 新版是 cfg.kb.functions；老版是 cfg.kfunctions。两边都认。
    fm = getattr(cfg, "kfunctions", None)
    if fm is None:
        fm = getattr(getattr(cfg, "kb", None), "functions", {})
    try:
        funcs = sorted(f.name for f in fm.values())
    except AttributeError:
        funcs = sorted(str(f) for f in fm)
    return {
        "functions": len(funcs),
        "sample": funcs[:40],
        "arch": proj.arch.name,
        "entry": hex(proj.entry),
        "note": "CFGFast 快速恢复控制流与函数边界",
    }


def _py_lief(path: Path) -> dict:
    """LIEF：结构化解析 ELF/PE/Mach-O。"""
    import lief                                     # noqa: PLC0415

    binary = lief.parse(str(path))
    if binary is None:
        raise ValueError("LIEF 无法解析该文件")

    # LIEF 1.0 用 format 枚举；0.x 用类型名。两种都认。
    fmt_enum = getattr(binary, "format", None)
    fmt = str(fmt_enum) if fmt_enum is not None else type(binary).__name__.upper()
    fmt = fmt.split(".")[-1].upper()

    out: dict[str, Any] = {"format": fmt}
    if fmt == "ELF":
        out["sections"] = len(binary.sections)
        out["segments"] = len(binary.segments)
        out["symbols"] = len(binary.symbols)
        out["libraries"] = list(binary.libraries)[:40]
        out["entrypoint"] = hex(binary.entrypoint)
        out["has_nx"] = binary.has_nx
        out["interpreter"] = getattr(binary, "interpreter", "")
    elif fmt == "PE":
        out["sections"] = len(binary.sections)
        out["imports"] = len(binary.imports)
        out["exports"] = len(binary.exports)
        out["entrypoint"] = hex(binary.optional_header.addressof_entrypoint)
    elif fmt == "MACHO":
        out["segments"] = len(binary.segments)
        out["libraries"] = list(binary.libraries)[:40]
    return out


def _py_yara(path: Path, rule: str | None = None) -> dict:
    """YARA：按规则匹配（没给规则就用内置的壳特征集）。"""
    import yara                                     # noqa: PLC0415

    rules_src = rule or _BUILTIN_YARA_RULES
    compiled = yara.compile(source=rules_src)
    hits = compiled.match(str(path))
    return {"hits": [{"rule": h.rule, "tags": list(h.tags),
                      "strings": [str(s) for s in h.strings]} for h in hits]}


# 内置 YARA 规则：常见加固壳与保护特征
_BUILTIN_YARA_RULES = r"""
rule ReverseForge_PackerSignature {
    meta:
        description = "常见加固/壳/保护特征"
        author = "ReverseForge"
    strings:
        $bangbang = { 21 21 ?? ?? 21 21 }
        $upx = "UPX!" ascii
        $ijiami = "ijiami" ascii nocase
        $bangcle = "libsecexe.so" ascii nocase
        $qihoo = "libexec.so" ascii
        $tencent = "libshella.so" ascii
        $ali = "libmobisec.so" ascii
        $baidu = "libbaiduprotect.so" ascii
        $secneo = "libDexHelper.so" ascii
        $kiwi = "libkwscmm.so" ascii
        $360 = "libjiagu.so" ascii
    condition:
        any of them
}
"""


# ---------------------------------------------------------------------------
# 命令方案：拼命令行 → 交给 runner
# ---------------------------------------------------------------------------

def _cmd_capa(path: Path, extra: list[str]) -> list[str]:
    return ["capa", "-j", str(path)] + extra


def _cmd_floss(path: Path, extra: list[str]) -> list[str]:
    return ["floss", "--json", str(path)] + extra


def _cmd_diec(path: Path, extra: list[str]) -> list[str]:
    return ["diec", "-j", str(path)] + extra


def _cmd_ghidra(path: Path, extra: list[str], out_dir: Path) -> list[str]:
    proj = out_dir / "ghidra_proj"
    proj.mkdir(parents=True, exist_ok=True)
    return [str(config.find_ghidra_headless() or "analyzeHeadless"),
            proj, "rf_decompile",
            "-import", str(path),
            "-postScript", "DecompileAll.java",
            "-deleteProject"] + extra


def _cmd_rz_diff(a: Path, b: Path, extra: list[str]) -> list[str]:
    return ["rz-diff", "-g", str(a), str(b)] + extra


def _cmd_frida_ps(extra: list[str]) -> list[str]:
    return ["frida-ps", "-U"] + extra


def _py_rf_caps(path: Path) -> dict:
    """
    自研能力识别：抽字符串 + 导入表，套内置规则集。

    这是 capa 的零依赖替代：规则结构相同（特征 + 命名空间 + ATT&CK），
    但规则是我们自己写的，覆盖逆向分析最常打交道的那些能力。
    """
    from ..analysis import capability as capmod     # noqa: PLC0415
    from ..analysis import strings as strmod        # noqa: PLC0415

    res = strmod.scan_file(path, min_len=4)
    all_str = [s for v in res.by_kind.values() for s in v]

    apis: list[str] = []
    sections: list[str] = []
    try:
        head = path.read_bytes()[:4]
        if head == b"\x7fELF":
            import lief                         # noqa: PLC0415
            b = lief.parse(str(path))
            if b is not None:
                apis = [s.name for s in getattr(b, "symbols", []) if getattr(s, "name", "")]
                apis += [s.name for s in getattr(b, "exported_functions", [])]
                sections = [s.name for s in getattr(b, "sections", [])]
        elif head[:2] == b"MZ":
            import pefile                       # noqa: PLC0415
            pe = pefile.PE(str(path), fast_load=False)
            apis = [e.name.decode(errors="ignore")
                    for e in (pe.DIRECTORY_ENTRY_IMPORT or [])
                    for e in e.imports]
            sections = [s.Name.decode(errors="ignore").rstrip("\x00")
                        for s in pe.sections]
    except Exception:                            # noqa: BLE001
        pass

    matches = capmod.match_capabilities(strings=all_str, apis=apis,
                                        sections=sections, source=str(path))
    return {
        "strings_scanned": len(all_str),
        "apis_scanned": len(apis),
        "matches": [m.to_dict() for m in matches],
        "count": len(matches),
        "tactics": capmod.tactics_summary(matches),
        "engine": "ReverseForge 自研规则集",
    }


def _py_rf_stackstrings(path: Path) -> dict:
    """
    自研栈字符串还原：FLOSS 思路的零依赖实现。

    反汇编可执行段 → 找连续压立即数 → 拼回明文。
    """
    from ..analysis import capability as capmod   # noqa: PLC0415
    from ..tools import exec as _self            # noqa: PLC0415

    # 借 capstone 拿反汇编文本
    import capstone                               # noqa: PLC0415

    data = path.read_bytes()
    lines: list[str] = []
    if data[:4] == b"\x7fELF":
        regions = _elf_code_regions(path)
        arch_md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        e_machine = int.from_bytes(data[0x12:0x14], "little")
        if e_machine == 0x3E:
            arch_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for off, vaddr, size in regions[:3]:
            chunk = data[off:off + min(size, 0x4000)]
            for ins in arch_md.disasm(chunk, vaddr):
                lines.append(f"{ins.address:#x}  {ins.mnemonic}  {ins.op_str}")
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for ins in md.disasm(data[:8192], 0):
            lines.append(f"{ins.address:#x}  {ins.mnemonic}  {ins.op_str}")

    found = capmod.recover_stack_strings(lines)
    return {
        "count": len(found),
        "strings": [s.to_dict() for s in found],
        "method": "arm64 movk 栈拼接 + push 立即数",
    }


def _py_rf_unpack(path: Path) -> dict:
    """
    自研壳检测：识别加固壳类型并给出脱壳路径。

    这是 unpack 能力的零依赖兜底：静态层面先定性什么壳，
    再告诉用户该走哪条动态脱壳路线（Frida / BlackDex / 内存 dump）。
    """
    from ..analysis import capability as capmod     # noqa: PLC0415
    from ..analysis import strings as strmod        # noqa: PLC0415

    res = strmod.scan_file(path, min_len=4)
    all_str = [s for v in res.by_kind.values() for s in v]
    matches = capmod.match_capabilities(strings=all_str, source=str(path))
    shells = [m for m in matches if m.rule.namespace.startswith("packer/")]

    routes: dict[str, str] = {
        "packer/ijiami": "Frida hook libart！dex load + dump；或 BlackDex 免 Root 方案",
        "packer/360": "Frida dump DEX；若带 VMP 需先还原 native 指令",
        "packer/bangcle": "内存 dump DEX + 修复 ClassLoader；部分版本需 hook Native 层",
        "packer/tencent": "Frida hook OpenCommon / dex load；或 BlackDex",
        "packer/ali": "frida-dexdump 直接 dump；注意多 dex 分片",
        "packer/baidu": "frida-dexdump；部分版本需先过反调试",
        "packer/kiwi": "Frida dump + 处理指令抽取（dump 后函数体可能仍为空）",
        "packer/qihoo": "内存 dump DEX；壳特征较老，通常一次 dump 即可",
        "packer/secneo": "frida-dexdump；需配合 hook 反调试",
    }

    detected = [{
        "shell": m.rule.name,
        "namespace": m.rule.namespace,
        "evidence": m.evidence[:5],
        "route": routes.get(m.rule.namespace, "Frida 动态 dump DEX + 人工校验"),
    } for m in shells]

    return {
        "is_packed": bool(detected),
        "shells": detected,
        "shell_count": len(detected),
        "strings_scanned": len(all_str),
        "capabilities": [m.to_dict() for m in matches],
        "next_step": (detected[0]["route"] if detected else
                      "未识别到已知壳，可能未加固或用了未知壳；"
                      "先跑 disasm/caps 看代码与能力特征"),
    }


# Python 方案：函数名映射（不绕子进程，直接调内联 API）
_PY_FUNCS: dict[str, Callable] = {
    "capstone": _py_capstone,
    "keystone": _py_keystone,
    "unicorn": _py_unicorn,
    "angr": _py_angr,
    "lief": _py_lief,
    "yara": _py_yara,
    "rf-caps": _py_rf_caps,
    "rf-stackstrings": _py_rf_stackstrings,
    "rf-shell-detect": _py_rf_unpack,
}


# ---------------------------------------------------------------------------
# 能力执行入口
# ---------------------------------------------------------------------------

# 每项能力：怎么挑方案、怎么拼命令
_CMD_HANDLERS: dict[str, dict[str, Callable]] = {
    "disasm": {
        "rizin": lambda p, x, o: [str(config.find_tool_by_cmd("rizin")), "-q", "-c", "aa;pd 200", str(p)],
    },
    "decompile": {
        "ghidra": lambda p, x, o: _cmd_ghidra(p, x, o),
        "rizin": lambda p, x, o: [str(config.find_tool_by_cmd("rizin")), "-q", "-c", "aa;pdc", str(p)],
    },
    "assemble": {
        "rz-asm": lambda p, x, o: [str(config.find_tool_by_cmd("rz-asm")), "-a", "arm", "-b", "64"],
    },
    "emulate": {},
    "symexec": {},
    "patchfmt": {},
    "caps": {
        "capa": lambda p, x, o: _cmd_capa(p, x),
    },
    "fmtid": {
        "diec": lambda p, x, o: _cmd_diec(p, x),
    },
    "secrets": {
        "floss": lambda p, x, o: _cmd_floss(p, x),
    },    "diff": {
        "rz-diff": lambda p, x, o: _cmd_rz_diff(p, x),
    },
    "hash": {
        "rz-hash": lambda p, x, o: [str(config.find_tool_by_cmd("rz-hash")), "-a", "all", "-b", "512", str(p)],
    },
}


def cap_exec(cap: str, target: str | Path | None = None,
             prefer: str = "", out_dir: str | Path | None = None,
             args: list[str] | None = None,
             timeout: float = 900,
             echo: bool = True) -> CapResult:
    """
    按能力执行一次分析。

    target  目标文件（部分能力需要两个文件，如 diff）
    prefer  指定方案 id；不给就自动挑
    args    额外命令行参数
    """
    from . import catalog                            # noqa: PLC0415

    capdef = catalog.capability(cap)
    if not capdef:
        return CapResult(cap=cap, ok=False, error=f"未知能力：{cap}")

    sol = caps.pick(cap, prefer or None)
    if not sol:
        miss = caps.missing_links(cap)
        return CapResult(cap=cap, ok=False,
                         error="没有可用方案",
                         missing=miss)

    handlers = _CMD_HANDLERS.get(cap, {})
    builder = handlers.get(sol.id)

    extra = list(args or [])

    # Python 方案：内联执行（不绕子进程）
    if sol.id in _PY_FUNCS:
        fn = _PY_FUNCS[sol.id]
        p = Path(target) if target else None
        if p is not None and not p.exists():
            return CapResult(cap=cap, ok=False, tool=sol.id,
                             error=f"目标不存在：{p}")
        try:
            if sol.id == "keystone":
                data = fn(extra[0] if extra else "nop",
                          extra[1] if len(extra) > 1 else "arm64")
            elif sol.id == "yara":
                data = fn(p, extra[0] if extra else None) if p else {}
            elif sol.id == "unicorn":
                data = fn(p, *[int(a) for a in extra[:1]]) if p else {}
            elif p is not None:
                data = fn(p)
            else:
                data = fn(extra[0] if extra else "")
            return CapResult(cap=cap, ok=True, tool=sol.id,
                             tool_note=sol.note, data=data)
        except Exception as e:                        # noqa: BLE001
            return CapResult(cap=cap, ok=False, tool=sol.id,
                             error=f"{type(e).__name__}: {e}")

    # 命令方案：没有对应构造器就说清楚
    if builder is None:
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error=f"能力 {cap} 尚未接入方案 {sol.id} 的执行逻辑")

    # 命令方案：走 runner
    p = Path(target) if target else None
    if p is not None and not p.exists():
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error=f"目标不存在：{p}")

    outdir = Path(out_dir) if out_dir else config.USER_ROOT / "out"
    outdir.mkdir(parents=True, exist_ok=True)

    try:
        cmd = builder(p, extra, outdir)
    except Exception as e:                            # noqa: BLE001
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error=f"命令构造失败：{e}")

    if not cmd or cmd[0].startswith("__py__"):
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error="命令方案构造异常")

    exe = shutil.which(cmd[0]) or cmd[0]
    if not Path(exe).exists() and not shutil.which(cmd[0]):
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error=f"找不到可执行文件：{cmd[0]}",
                         missing=caps.missing_links(cap))

    full = [exe] + cmd[1:]
    if echo:
        print("$ " + " ".join(full[:6]) + ("..." if len(full) > 6 else ""))

    try:
        res = runner.run(full, timeout=timeout, log_name=sol.id)
    except Exception as e:                            # noqa: BLE001
        return CapResult(cap=cap, ok=False, tool=sol.id,
                         error=f"执行失败：{type(e).__name__}: {e}")

    data = None
    # 工具输出 JSON 就解析出来，方便上层直接用
    if res.ok and res.out.strip().startswith(("{", "[")):
        try:
            data = json.loads(res.out)
        except ValueError:
            data = None

    return CapResult(cap=cap, ok=res.ok, tool=sol.id, tool_note=sol.note,
                     data=data, out=res.out, rc=res.rc,
                     error=res.error or ("" if res.ok else res.tail(8)))
