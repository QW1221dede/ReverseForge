#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 rf.analysis.capability · 能力识别与栈字符串还原（自研内核）
============================================================================

【自研了什么】
    这一块融合了两家开源项目的核心思路，但用纯 Python 重写，
    不引入外部二进制依赖，任何机器上都能跑：

    ① 栈字符串还原（借鉴 FLOSS 的思路）
       很多加固不加密字符串，而是拆成一片 push 立即数，
       运行时在栈上拼出来。静态只看 .rodata 看不到明文。

       本模块识别 arm64 / x86-64 的「连续压栈 → 拼成字符串」模式，
       把还原出来的明文捞出来。

    ② 能力识别规则引擎（借鉴 capa 的思路）
       capa 用 YAML 规则描述「这个程序能干什么」，
       匹配特征后映射到 MITRE ATT&CK 战术。
       本模块用同样的「规则 + 特征 + 作用域」结构，
       但特征是自研的：API 名、字符串、导入表、节名、魔数。

    与外部工具（capa / floss / yara）的关系：
      它们是「更权威的第三方实现」，本模块是「零依赖的兜底 + 补充」，
      两者结果可以互相印证。

============================================================================
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# ① 栈字符串还原
# ---------------------------------------------------------------------------

# arm64: MOV/MOVK 组合立即数；x86: push imm
_ARM64_MOVK = re.compile(
    r"^(?P<mnem>movk|mov|movz)\s+(?P<reg>[wx]\d+),\s*(?:#)?(?P<imm>0x[0-9a-f]+|\d+)\s*(?:,\s*lsl\s*(?P<shift>\d+))?",
    re.I,
)

# 能构成字符串的字符范围：可打印 ASCII + 常见中文
_PRINTABLE = set(range(0x20, 0x7F)) | set(range(0x4E00, 0xA000))


@dataclass
class StackString:
    """还原出来的一条栈字符串。"""
    text: str
    addr: int
    region: str = "text"
    method: str = "arm64-movk"

    def to_dict(self) -> dict:
        return {"text": self.text, "addr": hex(self.addr),
                "region": self.region, "method": self.method}


def _imm_value(tok: str) -> int | None:
    try:
        return int(tok, 16) if tok.lower().startswith("0x") else int(tok)
    except ValueError:
        return None


def _arm64_imm_to_bytes(value: int) -> bytes:
    """arm64 立即数按小端 4 字节存。"""
    try:
        return struct.pack("<I", value & 0xFFFFFFFF)
    except struct.error:
        return b""


def _looks_textual(b: bytes) -> bool:
    if not b:
        return False
    printable = sum(1 for x in b if x in _PRINTABLE or x == 0)
    return printable / len(b) >= 0.85


def _extract_from_pushes(pushes: list[tuple[int, int]],
                         method: str) -> list[StackString]:
    """
    从 [(地址, 立即数)] 序列里还原字符串。

    arm64 小端栈字符串：每个立即数按 4 字节小端写入栈，
    按指令（地址）顺序直接拼就是原文，不能反转。

    同一段里可能藏着多条字符串，所以每个起点都要尝试，
    找到后记录并继续往后扫，不能一条就退出。
    """
    out: list[StackString] = []
    n = len(pushes)
    seen: set[tuple[int, str]] = set()

    def add(addr: int, text: str) -> None:
        k = (addr, text)
        if k not in seen:
            seen.add(k)
            out.append(StackString(text=text, addr=addr, method=method))

    i = 0
    while i < n:
        # 从 i 起，试所有长度（1..8 个立即数，即最多 32 字节）
        best_len = 0
        best_text = ""
        for size in range(1, min(8, n - i) + 1):
            part = pushes[i:i + size]
            # 关键：按地址顺序直接拼，不 reversed
            data = b"".join(_arm64_imm_to_bytes(v) for _, v in part)
            if not _looks_textual(data):
                break                     # 再长只会更不像文本
            text = data.rstrip(b"\x00").decode("utf-8", "replace")
            if len(text) < 3 or not any(c.isalpha() for c in text):
                break
            best_len = size
            best_text = text
        if best_len:
            add(pushes[i][0], best_text)
            i += best_len                 # 跳过已消费的这段
        else:
            i += 1

    # 长串优先输出，便于界面看
    out.sort(key=lambda s: (-len(s.text), s.addr))
    return out


def recover_stack_strings(disasm_lines: Iterable[str],
                          base_addr: int = 0) -> list[StackString]:
    """
    从反汇编文本里还原栈字符串。

    disasm_lines 形如 ["0x1e80  bti  j", "0x1e84  mov  w0, #0x48", ...]
    """
    pushes: list[tuple[int, int]] = []
    out: list[StackString] = []
    for line in disasm_lines:
        m = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(.*)", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        body = m.group(2).strip()
        parts = body.split(None, 1)
        if len(parts) < 2:
            continue
        mnem, rest = parts[0].lower(), parts[1]

        if mnem in ("movk", "movz"):
            mm = _ARM64_MOVK.match(body)
            if mm:
                val = _imm_value(mm.group("imm"))
                if val is not None:
                    shift = int(mm.group("shift") or 0)
                    if mm.group("mnem").lower() == "movk":
                        # MOVK 是往高位插，前一条的 MOVZ 给低位
                        pushes.append((addr, val << (16 * (shift // 16))))
                    else:
                        pushes.append((addr, val))
        elif mnem == "push" and re.match(r"^#?0x[0-9a-f]+$", rest.strip(), re.I):
            val = _imm_value(rest.strip().lstrip("#"))
            if val is not None:
                pushes.append((addr, val))

    out.extend(_extract_from_pushes(pushes, "arm64-movk"))
    return out


# ---------------------------------------------------------------------------
# ② 能力识别规则引擎（capa 风格）
# ---------------------------------------------------------------------------

@dataclass
class CapRule:
    """一条能力规则。"""
    id: str
    name: str
    namespace: str = "misc"
    tactic: str = ""                  # MITRE ATT&CK 战术
    technique: str = ""
    # 特征：任一命中即触发（大小写不敏感）
    apis: tuple[str, ...] = ()
    strings: tuple[str, ...] = ()
    sections: tuple[str, ...] = ()
    magic: tuple[bytes, ...] = ()
    desc: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "namespace": self.namespace,
                "tactic": self.tactic, "technique": self.technique,
                "desc": self.desc}


# 内置规则集：覆盖逆向分析最常打交道的那些能力
CAP_RULES: tuple[CapRule, ...] = (
    # --- 加固 / 壳 ---
    CapRule(id="packer_ijiami", name="爱加密加固", namespace="packer/ijiami",
            strings=("ijiami", "libexecmain.so", "ijm_lib"),
            desc="检测到爱加密（Ijiami）加固特征"),
    CapRule(id="packer_360", name="360 加固", namespace="packer/360",
            strings=("libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so"),
            desc="检测到 360 加固（几维/奇虎）特征"),
    CapRule(id="packer_bangcle", name="梆梆加固", namespace="packer/bangcle",
            strings=("libsecexe.so", "libSecShell.so", "libDexHelper.so"),
            desc="检测到梆梆安全（Bangcle）加固特征"),
    CapRule(id="packer_tencent", name="腾讯加固", namespace="packer/tencent",
            strings=("libshella.so", "libshellx.so", "libtup.so", "libtersafe.so"),
            desc="检测到腾讯 Legu / 乐固加固特征"),
    CapRule(id="packer_ali", name="阿里加固", namespace="packer/ali",
            strings=("libmobisec.so", "libpreverify1.so"),
            desc="检测到阿里聚安全加固特征"),
    CapRule(id="packer_baidu", name="百度加固", namespace="packer/baidu",
            strings=("libbaiduprotect.so", "libbaiduprotect_x86.so"),
            desc="检测到百度加固特征"),
    CapRule(id="packer_kiwi", name="几维加固", namespace="packer/kiwi",
            strings=("libkwscmm.so", "libkwscr.so", "libkwsm.so"),
            desc="检测到几维安全加固特征"),
    CapRule(id="packer_qihoo", name="奇虎加固", namespace="packer/qihoo",
            strings=("libexec.so", "libexecmain.so"),
            desc="检测到奇虎 360 / 腾讯通用加固壳特征"),
    CapRule(id="packer_secneo", name="通付盾", namespace="packer/secneo",
            strings=("libDexHelper.so", "libDexHelper-x86.so"),
            desc="检测到通付盾（SecNeo）加固特征"),

    # --- 动态注入 / 提权 ---
    CapRule(id="root_ksu", name="KernelSU 提权", namespace="root/ksu",
            strings=("ksud", "/dev/ksu", "com.sukisu", "com.topjohnwu.magisk"),
            desc="检测到 KernelSU / Magisk 提权环境"),
    CapRule(id="root_frida", name="Frida 注入", namespace="instrumentation/frida",
            strings=("frida-agent", "libfrida-agent.so", "gum-js-loop", "gmain"),
            desc="检测到 Frida 注入痕迹（可能被反调试利用）"),
    CapRule(id="root_xposed", name="Xposed 框架", namespace="root/xposed",
            strings=("de.robv.android.xposed", "XposedBridge"),
            desc="检测到 Xposed / LSPosed 环境"),

    # --- 网络 ---
    CapRule(id="net_http", name="HTTP 通信", namespace="communication/http",
            apis=("sendto", "connect", "SSL_write"),
            strings=("http://", "https://", "User-Agent:", "Content-Type:"),
            desc="具备发起 HTTP/HTTPS 通信的能力"),
    CapRule(id="net_socket", name="套接字通信", namespace="communication/socket",
            apis=("socket", "bind", "listen", "accept", "send", "recv"),
            desc="具备原始套接字通信能力"),
    CapRule(id="net_dns", name="DNS 解析", namespace="communication/dns",
            apis=("getaddrinfo", "gethostbyname"),
            desc="具备域名解析能力"),
    CapRule(id="net_ssl", name="TLS/SSL", namespace="communication/tls",
            apis=("SSL_connect", "SSL_new", "SSL_read"),
            strings=("SSL_CTX", "TLSv1", "-----BEGIN CERTIFICATE-----"),
            desc="具备 TLS/SSL 加密通信能力"),

    # --- 加密 ---
    CapRule(id="crypto_aes", name="AES 加密", namespace="crypto/aes",
            strings=("AES/ECB", "AES/CBC", "AES_set_encrypt_key", "rijndael"),
            desc="具备 AES 加密能力"),
    CapRule(id="crypto_rsa", name="RSA 加密", namespace="crypto/rsa",
            strings=("RSA_publicEncrypt", "RSA_privateDecrypt", "BEGIN RSA PUBLIC KEY"),
            desc="具备 RSA 加解密能力"),
    CapRule(id="crypto_md5", name="MD5 摘要", namespace="crypto/hash",
            strings=("MD5_Init", "MD5Update", "EVP_md5"),
            desc="具备 MD5 摘要能力"),
    CapRule(id="crypto_base64", name="Base64 编解码", namespace="crypto/encoding",
            strings=("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            desc="疑似 Base64 编解码表"),
    CapRule(id="crypto_custom", name="自研加密", namespace="crypto/custom",
            desc="出现非标准加密特征，需人工确认"),

    # --- 设备指纹 / 隐私 ---
    CapRule(id="fp_device", name="设备指纹采集", namespace="fingerprint/device",
            apis=("getprop", "Build", "__system_property_get"),
            strings=("ro.build.version", "ro.product.model", "ro.serialno"),
            desc="采集设备型号/系统版本等指纹信息"),
    CapRule(id="fp_sim", name="SIM/IMEI 读取", namespace="fingerprint/sim",
            apis=("getDeviceId", "getSubscriberId", "getSimSerialNumber"),
            strings=("TelephonyManager", "getLine1Number"),
            desc="读取 SIM 卡 / IMEI 等标识"),
    CapRule(id="fp_location", name="定位信息", namespace="fingerprint/location",
            apis=("getLastKnownLocation", "requestLocationUpdates"),
            strings=("LocationManager", "ACCESS_FINE_LOCATION"),
            desc="具备定位能力"),

    # --- 数据采集 ---
    CapRule(id="collect_sms", name="短信读取", namespace="collection/sms",
            apis=("SmsManager", "getDefault"),
            strings=("content://sms", "pdus"),
            desc="具备短信读取能力"),
    CapRule(id="collect_contacts", name="通讯录读取", namespace="collection/contacts",
            apis=("getContentResolver", "ContactsContract"),
            strings=("content://com.android.contacts",),
            desc="具备通讯录读取能力"),
    CapRule(id="collect_calllog", name="通话记录读取", namespace="collection/calllog",
            strings=("content://call_log", "CallLog.Calls"),
            desc="具备通话记录读取能力"),

    # --- 反分析 ---
    CapRule(id="anti_debug", name="反调试检测", namespace="anti-analysis/anti-debug",
            apis=("ptrace", "TracerPid", "inotify"),
            strings=("/proc/self/status", "/proc/self/maps", "ro.debuggable"),
            desc="具备反调试/反分析检测能力"),
    CapRule(id="anti_root", name="Root 检测", namespace="anti-analysis/anti-root",
            strings=("/system/xbin/su", "/system/bin/su", "/sbin/su",
                      "com.noshufou.android.su", "com.thirdparty.superuser",
                      "eu.chainfire.supersu", "com.koushikdutta.superuser"),
            desc="具备 Root 环境检测能力"),
    CapRule(id="anti_emulator", name="模拟器检测", namespace="anti-analysis/anti-emulator",
            strings=("goldfish", "ranchu", "generic", "vbox", "qemu", "genymotion"),
            desc="具备模拟器/虚拟环境检测能力"),
    CapRule(id="anti_frida", name="Frida 检测", namespace="anti-analysis/anti-frida",
            strings=("frida", "linjector", "gadget", "27042"),
            desc="具备 Frida 检测能力（可能反插桩）"),

    # --- 执行 ---
    CapRule(id="exec_shell", name="Shell 命令执行", namespace="execution/shell",
            apis=("system", "popen", "execve", "fork"),
            strings=("/bin/sh", "/system/bin/sh", "sh -c"),
            desc="具备执行 Shell 命令的能力"),
    CapRule(id="exec_dlopen", name="动态库加载", namespace="execution/dynamic-load",
            apis=("dlopen", "dlsym", "System.loadLibrary"),
            desc="具备运行时动态加载代码的能力"),
    CapRule(id="exec_reflect", name="反射调用", namespace="execution/reflection",
            strings=("java/lang/reflect/Method", "invoke", "forName", "getDeclaredMethod"),
            desc="具备 Java 反射调用能力（动态特征提取）"),
)


@dataclass
class CapMatch:
    """一条命中的能力规则。"""
    rule: CapRule
    evidence: list[str] = field(default_factory=list)
    source: str = ""

    def to_dict(self) -> dict:
        return {"id": self.rule.id, "name": self.rule.name,
                "namespace": self.rule.namespace, "tactic": self.rule.tactic,
                "technique": self.rule.technique, "desc": self.rule.desc,
                "evidence": self.evidence[:8], "source": self.source}


def match_capabilities(strings: Iterable[str] = (),
                       apis: Iterable[str] = (),
                       sections: Iterable[str] = (),
                       magic: bytes = b"",
                       source: str = "") -> list[CapMatch]:
    """
    用内置规则集匹配能力。

    strings  全部字符串（大小写不敏感比对）
    apis     导入的 API / 函数名
    sections 节名 / 段名
    magic    文件头字节
    """
    s_pool = [s.lower() for s in strings]
    a_pool = {a.lower() for a in apis}
    sec_pool = {s.lower() for s in sections}
    out: list[CapMatch] = []

    for rule in CAP_RULES:
        ev: list[str] = []
        for pat in rule.apis:
            p = pat.lower()
            if p in a_pool:
                ev.append(f"api:{pat}")
        for pat in rule.strings:
            p = pat.lower()
            # 短模式必须精确相等，否则 "A" 会命中任何含 a 的字符串。
            # 长模式（>=6 字符）才允许子串匹配。
            if len(p) >= 6:
                for s in s_pool:
                    if p in s:
                        ev.append(f"str:{pat}")
                        break
            else:
                if p in s_pool:
                    ev.append(f"str:{pat}")
        for pat in rule.sections:
            if pat.lower() in sec_pool:
                ev.append(f"sec:{pat}")
        for pat in rule.magic:
            if magic.startswith(pat):
                ev.append(f"magic:{pat.hex()}")
        if ev:
            out.append(CapMatch(rule=rule, evidence=ev, source=source))
    return out


def tactics_summary(matches: Iterable[CapMatch]) -> dict[str, list[str]]:
    """按 ATT&CK 战术归类。"""
    out: dict[str, list[str]] = {}
    for m in matches:
        key = m.rule.tactic or m.rule.namespace.split("/")[0]
        out.setdefault(key, []).append(m.rule.name)
    return out
