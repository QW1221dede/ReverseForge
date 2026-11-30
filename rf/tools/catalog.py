#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.tools.catalog · 逆向能力矩阵（百家之长的目录）
============================================================================

【为什么有这张表】
    逆向生态的工具是「同一个问题有五六个方案」的典型：
      反汇编 —— rizin / radare2 / Ghidra / IDA / Capstone
      二进制 diff —— Diaphora / BinDiff / rz-diff / ghidriff
      能力识别 —— capa / Detect-It-Easy / YARA
      动态插桩 —— Frida / Objection / r2frida
      符号执行 —— angr / Triton / Miasm
    光把工具名字堆进注册表没有意义 —— 用户不知道该用哪个，
    也不知道缺了哪个环节还能不能闭环。

    这张表把「工具」换算成「能力」：
      · CAPABILITY 定义「要干什么」（每个能力声明需要哪些工具）
      · ECOSYSTEM  定义「有哪些方案可换」（同名能力的多家实现）
      · 每个方案标注来源、许可、安装方式、探测方式

【与 registry 的关系】
    registry.py  管的是「这台机器上装了什么、怎么调」——运行时事实。
    catalog.py  管的是「这个领域有哪些方案、怎么搭」——知识地图。
    本模块不执行任何工具，只做知识层；执行仍走 registry + runner。

【许可提醒】
    每个方案都标了许可。集成进商业产品前必须核对：
      GPL-2.0/3.0（LIEF 是 Apache-2.0，但部分绑定是 GPL）、
      AGPL、以及带「非商业」条款的，商用前要单独确认。
============================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# 能力（Cap）：平台无关的「要干什么」
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Capability:
    """一项逆向能力。"""
    id: str
    name: str
    desc: str
    # 该能力的关键工具：没有它们这条链路就不完整
    core: tuple[str, ...] = ()
    # 可选增强：锦上添花
    optional: tuple[str, ...] = ()
    # 该能力覆盖分析流程的哪个阶段
    stage: str = "static"


# ---------------------------------------------------------------------------
# 方案（Solution）：某个能力的具体实现
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Solution:
    """某个能力的一个具体实现。"""
    id: str
    name: str
    cap: str                       # 归属哪个能力
    origin: str                    # 项目主页 / 仓库
    license: str = "unknown"
    install: str = ""              # 怎么装
    note: str = ""                 # 一句话说明它擅长什么
    # 探测方式：external=找可执行文件 / pymod=找 Python 包 / npm=找 node 包
    probe: str = "external"
    # Windows 可用性：True=原生可用 False=需 WSL/容器/换机
    win: bool = True
    # 命令名（external 时用于 PATH 探测）
    cmd: str = ""
    # Python 模块名（pymod 时用于 importlib 探测）
    pymod: str = ""


# ---------------------------------------------------------------------------
# 能力矩阵
# ---------------------------------------------------------------------------

CAPABILITIES: tuple[Capability, ...] = (
    # ===== 静态分析 / 反汇编 =====
    Capability(
        id="disasm", name="反汇编",
        desc="把机器码还原成汇编指令，识别函数边界与控制流",
        core=("rizin", "capstone"), optional=("ghidra", "radare2", "objdump"),
        stage="static"),
    Capability(
        id="decompile", name="反编译",
        desc="机器码 → 伪代码（C / Java），做语义级理解",
        core=("ghidra",), optional=("rizin", "jadx", "retdec", "cutter"),
        stage="static"),
    Capability(
        id="deobf", name="去混淆",
        desc="还原被混淆的类名/方法名/字符串/控制流",
        core=("jadx",), optional=("smali", "apktool", "dex2jar", "enjarify"),
        stage="static"),
    Capability(
        id="unpack", name="脱壳",
        desc="识别加固壳并在运行时或静态提取真实代码",
        core=("rf-shell-detect",),
        optional=("frida-unpack", "frida-dump", "objection", "blackdex", "fdump"),
        stage="dynamic"),
    Capability(
        id="fmtid", name="文件类型识别",
        desc="判断文件真实格式、编译器、壳类型",
        core=("diec",), optional=("trid", "file", "pefile", "pyelftools"),
        stage="static"),
    Capability(
        id="caps", name="能力识别",
        desc="从二进制里识别它「能做什么」（ATT&CK 映射）",
        core=("capa",), optional=("yara", "floss"),
        stage="static"),

    # ===== 格式解析 =====
    Capability(
        id="elfparse", name="ELF 深度解析",
        desc="段表、节表、重定位、动态符号、构建 ID",
        core=("pyelftools", "rz-bin"), optional=("readelf", "lief"),
        stage="static"),
    Capability(
        id="peparse", name="PE 深度解析",
        desc="导入导出、资源、异常表、TLS、CLR 头",
        core=("pefile",), optional=("rz-bin", "lief", "objdump"),
        stage="static"),
    Capability(
        id="dexparse", name="DEX 深度解析",
        desc="DEX 结构、类定义、方法表、注解、调用关系",
        core=("dex", "androguard"), optional=("baksmali", "dexdump"),
        stage="static"),
    Capability(
        id="apkparse", name="APK 深度解析",
        desc="Manifest、签名、组件导出、权限、渠道信息",
        core=("apktool", "aapt2"), optional=("androguard", "apkid"),
        stage="static"),
    Capability(
        id="patchfmt", name="二进制修改",
        desc="结构化改写 PE/ELF/Mach-O，不破坏原有结构",
        core=("lief",), optional=("rizin", "imhex"),
        stage="write"),

    # ===== 动态分析 =====
    Capability(
        id="hook", name="运行时 Hook",
        desc="拦截函数调用、改返回值与参数、追踪调用链",
        core=("frida",), optional=("objection", "r2frida", "frida-gadget"),
        stage="dynamic"),
    Capability(
        id="runtime", name="运行时探索",
        desc="免写脚本地查看运行时对象、文件系统、内存",
        core=("objection",), optional=("frida", "r2frida"),
        stage="dynamic"),
    Capability(
        id="memdump", name="内存转储",
        desc="运行时 dump DEX / SO，拿脱壳后的真实代码",
        core=("frida-dump",), optional=("blackdex", "fdump", "frida-dexdump"),
        stage="dynamic"),
    Capability(
        id="emulate", name="CPU 仿真",
        desc="在沙箱里执行指令，用于验证补丁与求值算法",
        core=("unicorn",), optional=("qiling"),
        stage="dynamic"),
    Capability(
        id="symexec", name="符号执行",
        desc="符号化输入，自动求解满足校验的输入值",
        core=("angr",), optional=("triton", "miasm"),
        stage="dynamic"),

    # ===== 网络 / 流量 =====
    Capability(
        id="traffic", name="流量捕获",
        desc="抓取并解码 HTTP/HTTPS 流量",
        core=("mitmproxy",), optional=("wireshark", "tshark"),
        stage="dynamic"),
    Capability(
        id="protocol", name="协议重建",
        desc="从抓包还原协议结构，重放与伪造",
        core=(), optional=("burp", "mitmproxy", "scapy"),
        stage="dynamic"),

    # ===== 差分 / 补丁 =====
    Capability(
        id="diff", name="二进制差分",
        desc="对比两个版本，定位改动的函数并迁移命名",
        core=("rz-diff",), optional=("bindiff", "diaphora", "ghidriff"),
        stage="static"),
    Capability(
        id="patch", name="补丁与验证",
        desc="改字节、改 smali，改完自动验证能跑",
        core=(), optional=("rizin", "apktool", "smali", "frida"),
        stage="write"),
    Capability(
        id="verify", name="结果验证",
        desc="跑起来看结果对不对，而不是靠猜",
        core=("adb",), optional=("frida", "rizin"),
        stage="write"),

    # ===== 辅助 =====
    Capability(
        id="assemble", name="汇编/编码",
        desc="汇编、编码、签名计算",
        core=("rz-asm", "keystone"), optional=("rz-hash",),
        stage="write"),
    Capability(
        id="hash", name="哈希与指纹",
        desc="文件哈希、块哈希、相似度比对",
        core=("rz-hash",), optional=("ssdeep", "tlsh"),
        stage="static"),
    Capability(
        id="secrets", name="敏感信息发现",
        desc="扫出硬编码的密钥、Token、URL、证书",
        core=("floss",), optional=("trufflehog", "gitleaks", "strings"),
        stage="static"),
    Capability(
        id="portscan", name="网络探测",
        desc="端口扫描、服务识别",
        core=("nmap",), optional=("naabu", "httpx"),
        stage="recon"),
    Capability(
        id="recon", name="资产侦察",
        desc="域名/IP 关联、子域收集、指纹识别",
        core=(), optional=("amass", "subfinder", "httpx"),
        stage="recon"),
)


# ---------------------------------------------------------------------------
# 生态方案表 —— 每家都说清「擅长什么」
# ---------------------------------------------------------------------------

SOLUTIONS: tuple[Solution, ...] = (
    # ---------- 反汇编引擎 ----------
    Solution(
        id="rizin", name="Rizin", cap="disasm",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="官网安装包 / 源码",
        note="radare2 的社区分支，架构更现代，插件体系更干净",
        cmd="rizin"),
    Solution(
        id="radare2", name="radare2", cap="disasm",
        origin="https://github.com/radareorg/radare2",
        license="LGPL-3.0", install="源码 / 包管理",
        note="历史最久的 Unix 风格逆向框架，脚本生态庞大",
        cmd="radare2"),
    Solution(
        id="capstone", name="Capstone", cap="disasm",
        origin="https://github.com/capstone-engine/capstone",
        license="BSD-3-Clause", install="pip install capstone",
        note="纯反汇编库，架构中立，细节标注最全，适合自建分析管道",
        probe="pymod", pymod="capstone"),
    Solution(
        id="ghidra", name="Ghidra Headless", cap="decompile",
        origin="https://github.com/NationalSecurityAgency/ghidra",
        license="Apache-2.0", install="官方 zip",
        note="NSA 出品，伪代码质量最高，支持批量脚本化分析",
        cmd="analyzeHeadless"),
    Solution(
        id="retdec", name="RetDec", cap="decompile",
        origin="https://github.com/avast/retdec",
        license="GPL-2.0", install="官方 release",
        note="多语言反编译到 C/C++，基于 LLVM",
        cmd="retdec-decompiler"),
    Solution(
        id="cutter", name="Cutter", cap="decompile",
        origin="https://github.com/rizinorg/cutter",
        license="GPL-2.0", install="官方包",
        note="Rizin 的图形前端，比 IDA 轻",
        cmd="cutter"),

    # ---------- Android ----------
    Solution(
        id="jadx", name="jadx", cap="deobf",
        origin="https://github.com/skylot/jadx",
        license="Apache-2.0", install="官方 zip",
        note="DEX→Java 反编译的事实标准，资源也能解",
        cmd="jadx"),
    Solution(
        id="apktool", name="Apktool", cap="apkparse",
        origin="https://github.com/iBotPeaches/Apktool",
        license="Apache-2.0", install="apktool.jar",
        note="资源解码 + smali 反汇编 + 重打包，逆向 Android 的主力",
        cmd="apktool"),
    Solution(
        id="smali", name="smali/baksmali", cap="patch",
        origin="https://github.com/JesusFreke/smali",
        license="Apache-2.0", install="jar / brew",
        note="Dalvik 汇编器，精确改字节码",
        cmd="baksmali"),
    Solution(
        id="dex2jar", name="dex2jar", cap="deobf",
        origin="https://github.com/pxb1988/dex2jar",
        license="Apache-2.0", install="官方包",
        note="DEX→JAR，再用 JD-GUI 看 Java 源码",
        cmd="d2j-dex2jar"),
    Solution(
        id="androguard", name="Androguard", cap="dexparse",
        origin="https://github.com/androguard/androguard",
        license="Apache-2.0", install="pip install androguard",
        note="纯 Python 的 DEX/APK 分析库，可直接脚本化查询",
        probe="pymod", pymod="androguard"),
    Solution(
        id="apkid", name="APKiD", cap="apkparse",
        origin="https://github.com/rednaga/APKiD",
        license="GPL-3.0", install="pip install apkid",
        note="识别加固/壳/编译器指纹，业内常用",
        probe="pymod", pymod="apkid"),
    Solution(
        id="dex", name="DEX 解析器（自研）", cap="dexparse",
        origin="内置", license="本项目",
        note="自研 DEX 结构解析，不依赖外部工具", probe="internal"),

    # ---------- 动态分析 ----------
    Solution(
        id="frida", name="Frida", cap="hook",
        origin="https://github.com/frida/frida",
        license="wxWindows/LGPL", install="pip install frida-tools",
        note="跨平台动态插桩的事实标准，脚本生态极强",
        cmd="frida"),
    Solution(
        id="objection", name="Objection", cap="runtime",
        origin="https://github.com/sensepost/objection",
        license="GPL-3.0", install="pip install objection",
        note="Frida 之上的免脚本运行时探索，绕过常见检测一键搞定",
        cmd="objection"),
    Solution(
        id="r2frida", name="r2frida", cap="runtime",
        origin="https://github.com/nowsecure/r2frida",
        license="GPL-3.0", install="pip install r2frida",
        note="把 radare2 命令与 Frida 串起来，静态动态同屏",
        cmd="r2frida"),
    Solution(
        id="frida-gadget", name="Frida Gadget", cap="hook",
        origin="https://github.com/frida/frida-gum",
        license="wxWindows/LGPL", install="随 frida 分发",
        note="把 Frida 塞进 APK，免 Root 也能 Hook", cmd="frida-gadget"),
    Solution(
        id="frida-dump", name="frida-dump", cap="memdump",
        origin="https://github.com/akabe1/frida-dump",
        license="GPL-3.0", install="pip install frida-dump",
        note="直接 dump 内存里的 DEX，脱壳常用",
        cmd="frida-dump"),
    Solution(
        id="frida-unpack", name="Frida 动态脱壳", cap="unpack",
        origin="https://github.com/frida/frida",
        license="wxWindows/LGPL", install="pip install frida-tools",
        note="用 Frida 在运行时拦 libart 的 dex load，拿脱壳后的 DEX",
        cmd="frida"),
    Solution(
        id="rf-shell-detect", name="壳检测与脱壳路径（自研）", cap="unpack",
        origin="内置 rf/analysis/capability.py", license="本项目",
        note="静态识别加固壳并给出对应脱壳路径，零依赖永远可用",
        probe="internal"),
    Solution(
        id="blackdex", name="BlackDex", cap="memdump",
        origin="https://github.com/ColdEase/BlackDex",
        license="Apache-2.0", install="APK",
        note="无 Root 的 DEX dump 工具，虚拟容器方案",
        cmd="blackdex"),
    Solution(
        id="unicorn", name="Unicorn", cap="emulate",
        origin="https://github.com/unicorn-engine/unicorn",
        license="GPL-2.0", install="pip install unicorn",
        note="多架构 CPU 仿真器，可控寄存器/内存/插桩",
        probe="pymod", pymod="unicorn"),
    Solution(
        id="qiling", name="Qiling", cap="emulate",
        origin="https://github.com/qilingframework/qiling",
        license="MIT", install="pip install qiling",
        note="带 OS 服务的仿真框架，能直接跑二进制",
        probe="pymod", pymod="qiling"),
    Solution(
        id="angr", name="angr", cap="symexec",
        origin="https://github.com/angr/angr",
        license="BSD-2-Clause", install="pip install angr",
        note="Python 符号执行平台，CFG 恢复 + 约束求解 + 自动 ROP",
        probe="pymod", pymod="angr"),
    Solution(
        id="triton", name="Triton", cap="symexec",
        origin="https://github.com/JonathanSalwan/Triton",
        license="BSD-3-Clause", install="源码 / brew",
        note="指令语义精确的动态分析库，适合自研检测规则",
        cmd="triton"),
    Solution(
        id="miasm", name="Miasm", cap="symexec",
        origin="https://github.com/cea-sec/miasm",
        license="Apache-2.0", install="pip install miasm",
        note="中间表示 + 模拟执行，多架构汇编反汇编",
        probe="pymod", pymod="miasm"),

    # ---------- 格式解析 ----------
    Solution(
        id="lief", name="LIEF", cap="patchfmt",
        origin="https://github.com/lief-project/LIEF",
        license="Apache-2.0", install="pip install lief",
        note="ELF/PE/Mach-O 通用解析与结构化修改，签名字段齐全",
        probe="pymod", pymod="lief"),
    Solution(
        id="pefile", name="pefile", cap="peparse",
        origin="https://github.com/erocarrera/pefile",
        license="MIT", install="pip install pefile",
        note="纯 Python PE 解析，导入表与资源解析细致",
        probe="pymod", pymod="pefile"),
    Solution(
        id="pyelftools", name="pyelftools", cap="elfparse",
        origin="https://github.com/eliben/pyelftools",
        license="Public Domain", install="pip install pyelftools",
        note="纯 Python ELF 解析，调试信息与重定位支持好",
        probe="pymod", pymod="elftools"),
    Solution(
        id="rz-bin", name="rz-bin", cap="elfparse",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="随 rizin",
        note="命令行二进制元信息工具，跨格式统一输出",
        cmd="rz-bin"),
    Solution(
        id="aapt2", name="aapt2", cap="apkparse",
        origin="https://developer.android.com",
        license="Apache-2.0", install="Android SDK build-tools",
        note="读包名、版本、SDK、权限、资源表，最快",
        cmd="aapt2"),
    Solution(
        id="apksigner", name="apksigner", cap="apkparse",
        origin="https://developer.android.com",
        license="Apache-2.0", install="Android SDK build-tools",
        note="v1/v2/v3 签名与校验",
        cmd="apksigner"),

    # ---------- 识别 / 检测 ----------
    Solution(
        id="diec", name="Detect It Easy (CLI)", cap="fmtid",
        origin="https://github.com/horsicq/Detect-It-Easy",
        license="MIT", install="官方包 / AppImage",
        note="40+ 文件类型 + 编译器 + 壳的指纹库，签名库可自定义",
        cmd="diec"),
    Solution(
        id="capa", name="capa", cap="caps",
        origin="https://github.com/mandiant/capa",
        license="Apache-2.0", install="pip install flare-capa / 独立 exe",
        note="FLARE 出品，890+ 规则识别程序能力并映射 ATT&CK",
        cmd="capa"),
    Solution(
        id="rf-caps", name="能力识别引擎（自研）", cap="caps",
        origin="内置 rf/analysis/capability.py", license="本项目",
        note="capa 风格的自研规则引擎，30+ 条规则，零依赖，永远可用",
        probe="internal"),
    Solution(
        id="yara", name="YARA", cap="caps",
        origin="https://github.com/VirusTotal/yara",
        license="BSD-3-Clause", install="pip install yara-python",
        note="通用字节模式匹配，规则生态庞大",
        probe="pymod", pymod="yara"),
    Solution(
        id="floss", name="FLOSS", cap="secrets",
        origin="https://github.com/mandiant/flare-floss",
        license="Apache-2.0", install="pip install flare-floss",
        note="提取混淆栈上的字符串，还能还原解密调用",
        cmd="floss"),
    Solution(
        id="rf-stackstrings", name="栈字符串还原（自研）", cap="secrets",
        origin="内置 rf/analysis/capability.py", license="本项目",
        note="FLOSS 思路的自研实现：还原压栈拼装的明文，零依赖永远可用",
        probe="internal"),

    # ---------- 差分 / 辅助 ----------
    Solution(
        id="rz-diff", name="rz-diff", cap="diff",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="随 rizin",
        note="Rizin 自带的函数级二进制差分",
        cmd="rz-diff"),
    Solution(
        id="bindiff", name="BinDiff", cap="diff",
        origin="https://github.com/bindiff/bindiff",
        license="GPL-2.0", install="需 IDA",
        note="IDA 生态的函数匹配与命名迁移",
        cmd="bindiff"),
    Solution(
        id="ghidriff", name="ghidriff", cap="diff",
        origin="https://github.com/androguard/ghidriff",
        license="Apache-2.0", install="pip install ghidriff",
        note="Ghidra 引擎的函数级差分，输出 JSON/Markdown 报告",
        probe="pymod", pymod="ghidriff"),
    Solution(
        id="rz-asm", name="rz-asm", cap="assemble",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="随 rizin",
        note="汇编/反汇编，跨架构",
        cmd="rz-asm"),
    Solution(
        id="keystone", name="Keystone", cap="assemble",
        origin="https://github.com/keystone-engine/keystone",
        license="MIT", install="pip install keystone-engine",
        note="多架构汇编器，可与 Unicorn 组成仿真回路",
        probe="pymod", pymod="keystone"),
    Solution(
        id="rz-hash", name="rz-hash", cap="hash",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="随 rizin",
        note="多种哈希算法 + 块哈希（fuzzhash/ssdeep 风格）",
        cmd="rz-hash"),
    Solution(
        id="ssdeep", name="ssdeep", cap="hash",
        origin="https://github.com/ssdeep/ssdeep",
        license="GPL-2.0", install="pip install ssdeep",
        note="模糊哈希，样本相似度比对",
        probe="pymod", pymod="ssdeep"),

    # ---------- 网络 ----------
    Solution(
        id="mitmproxy", name="mitmproxy", cap="traffic",
        origin="https://github.com/mitmproxy/mitmproxy",
        license="MIT", install="pip install mitmproxy",
        note="脚本化 TLS 中间人代理，可写 Python 插件改包",
        cmd="mitmproxy"),
    Solution(
        id="tshark", name="TShark", cap="traffic",
        origin="https://github.com/wireshark/wireshark",
        license="GPL-2.0", install="官方包",
        note="命令行版 Wireshark，协议解码最全",
        cmd="tshark"),
    Solution(
        id="scapy", name="Scapy", cap="protocol",
        origin="https://github.com/secdev/scapy",
        license="GPL-2.0", install="pip install scapy",
        note="纯 Python 报文构造与嗅探，自定义协议重建",
        probe="pymod", pymod="scapy"),
    Solution(
        id="nmap", name="nmap", cap="portscan",
        origin="https://github.com/nmap/nmap",
        license="Nmap License", install="官方包",
        note="端口与服务指纹识别",
        cmd="nmap"),
    Solution(
        id="httpx", name="httpx", cap="recon",
        origin="https://github.com/projectdiscovery/httpx",
        license="MIT", install="官方包",
        note="HTTP 探活 + Web 指纹 + 标题提取",
        cmd="httpx"),
    Solution(
        id="subfinder", name="subfinder", cap="recon",
        origin="https://github.com/projectdiscovery/subfinder",
        license="MIT", install="官方包",
        note="被动子域名收集",
        cmd="subfinder"),
    Solution(
        id="amass", name="Amass", cap="recon",
        origin="https://github.com/owfriend/Amass",
        license="Apache-2.0", install="官方包",
        note="主动 + 被动资产测绘",
        cmd="amass"),

    # ---------- 写回 / 验证 ----------
    Solution(
        id="rizin-write", name="Rizin 写回", cap="patch",
        origin="https://github.com/rizinorg/rizin",
        license="LGPL-3.0", install="随 rizin",
        note="改字节 + 重打包，支持 ELF/PE/Mach-O", cmd="rizin"),
    Solution(
        id="adb", name="adb", cap="verify",
        origin="https://developer.android.com",
        license="Apache-2.0", install="Android SDK platform-tools",
        note="装包、跑包、看日志，验证补丁是否生效", cmd="adb"),
    Solution(
        id="7z", name="7-Zip", cap="patch",
        origin="https://github.com/ip7z/7zip",
        license="LGPL-2.1", install="官方包",
        note="通用解包，处理各种封装", cmd="7z"),
)


# ---------------------------------------------------------------------------
# 索引
# ---------------------------------------------------------------------------

CAP_BY_ID: dict[str, Capability] = {c.id: c for c in CAPABILITIES}
SOL_BY_ID: dict[str, Solution] = {s.id: s for s in SOLUTIONS}
SOL_BY_CAP: dict[str, list[Solution]] = {}
for _s in SOLUTIONS:
    SOL_BY_CAP.setdefault(_s.cap, []).append(_s)


def capability(name: str) -> Capability | None:
    return CAP_BY_ID.get(name)


def solutions_for(cap_id: str) -> list[Solution]:
    """某项能力的所有可替换方案。"""
    return list(SOL_BY_CAP.get(cap_id, []))


def coverage() -> dict[str, list[str]]:
    """
    覆盖度报告：每项能力 → 方案 id 列表。

    上层可以据此回答「这条链路缺哪一环」。
    """
    return {c.id: [s.id for s in SOL_BY_CAP.get(c.id, [])] for c in CAPABILITIES}


def gap_report() -> list[tuple[str, str, str]]:
    """
    缺口报告：哪些能力只有「内置」方案（无外部可选），
    哪些能力完全没有方案。

    返回 (能力 id, 状态, 说明)。
    """
    out: list[tuple[str, str, str]] = []
    for c in CAPABILITIES:
        sols = SOL_BY_CAP.get(c.id, [])
        if not sols:
            out.append((c.id, "empty", "没有任何实现方案"))
            continue
        ext = [s for s in sols if s.probe != "internal"]
        if not ext:
            out.append((c.id, "internal-only", "只有内置实现，缺少外部方案交叉验证"))
    return out


def matrix_rows() -> list[dict]:
    """给界面用的完整矩阵行。"""
    rows: list[dict] = []
    for c in CAPABILITIES:
        for s in SOL_BY_CAP.get(c.id, []):
            rows.append({
                "cap": c.id,
                "cap_name": c.name,
                "cap_desc": c.desc,
                "stage": c.stage,
                "sol": s.id,
                "name": s.name,
                "origin": s.origin,
                "license": s.license,
                "install": s.install,
                "note": s.note,
                "probe": s.probe,
                "win": s.win,
                "core": s.id in c.core,
            })
    return rows
