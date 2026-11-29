# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.typeplugins · 类型插件库（120 种）
============================================================================

【解决什么问题】
    Agent 最怕"看见文件不知道拿什么工具"。行业里的通用模型对
    Unity il2cpp、Flutter AOT、Tauri、Magisk 模块这些具体形态，
    往往给不出一套真正能走通的处理链，于是来回试，token 全烧在试错上。

    这里把「类型 → 探测手段 → 推荐工具链 → 常见保护 → 关键提醒」
    固化成表。命中就直给，不命中才退回通用流程。

【怎么用】
    hit = match("样本.apk")          # 按扩展名 + 魔数
    hit = match(path, header=前64字节)
    hit["tools"]                     # 推荐工具链（逗号分隔）
    hit["probe"]                     # 先用哪个工具确认

【怎么扩】
    1) 往 _T 里加一条元组
    2) 或者放到 %LOCALAPPDATA%\\ReverseForge\\typeplugins\\*.py，
       模块里定义 _T = [(...)] 即可被加载
============================================================================
"""
from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# 元组格式：
#   (key, 中文名, 匹配, probe, tools, note)
#   match : 扩展名（逗号分隔，带点）或 "magic:hex前缀" 或 "name:文件名片段"
#   probe : 先用哪个 api 确认（pe/elf/apk_info/identify/file_type 等）
#   tools : 推荐工具链
#   note  : 一句话要点（为什么会卡、怎么绕）
# ---------------------------------------------------------------------------

_T: list[tuple[str, str, str, str, str, str]] = [

    # ================= Windows / PE =================
    ("pe", "Windows PE 可执行", ".exe,.com", "pe", "pe,disasm,functions,strings,auth_scan",
     "先看节表与导入表；壳看入口点是否落在非 .text 段"),
    ("pe_dll", "Windows DLL", ".dll,.ocx,.cpl", "pe", "pe,disasm,functions,auth_scan",
     "导出表是入口；被注入型要看 DllMain 和 TLS 回调"),
    ("pe_sys", "Windows 驱动", ".sys", "pe", "pe,disasm,functions",
     "DriverEntry 是入口，重点 IoControl 分发"),
    ("dotnet", ".NET 程序集", "magic:4d5a", "pe", "pe,strings,identify",
     "有 mscoree 引用就是 .NET；用 dnSpy/ILSpy，别上 x64dbg"),
    ("pyinstaller", "PyInstaller 打包", "magic:4d5a", "file_type", "strings,identify,decrypt_auto",
     "找 PYINSTALLER 魔数，pyinstxtractor 解包后反编译 pyc"),
    ("nuitka", "Nuitka 编译", "magic:4d5a", "file_type", "strings,identify",
     "C 编译后的 Python，无 pyc；只能靠字符串和常量定位"),
    ("enigma", "Enigma Protector", "magic:4d5a", "file_type", "strings,identify",
     "节名 .enigma1/.enigma2；虚拟机保护，优先动态而非静态"),
    ("vmprotect", "VMProtect", "magic:4d5a", "file_type", "strings,identify",
     "节名 .vmp0/.vmp1；u3kq 之类是误判，看是否有 VM 入口表"),
    ("themida", "Themida / WinLicense", "magic:4d5a", "file_type", "strings,identify",
     "节名 .themida/.winlice；反调试极强，静态难，走动态 dump"),
    ("upx_pe", "UPX 压缩 PE", "magic:4d5a", "file_type", "strings",
     "找 UPX0/UPX1 段名；upx -d 直接脱"),
    ("msi", "Windows Installer", ".msi", "identify", "identify",
     "本质是 OLE 复合文档；7z 可直接解出 cab"),
    ("iso_win", "Windows ISO", ".iso", "identify", "identify",
     "找 BOOTMGR / sources/install.wim"),
    ("chm", "Windows 帮助文件", ".chm", "identify", "identify",
     "7z 可解；里面的 hhc 有目录树"),

    # ================= Linux / ELF =================
    ("elf", "Linux ELF 可执行", "magic:7f454c46", "elf", "elf,disasm,functions,strings,auth_scan",
     "先看 e_type（EXEC/DYN）；PIE 的话地址要加基址"),
    ("elf_so", "Linux/Android 共享库", ".so", "elf", "elf,disasm,functions",
     "导出符号是入口；JNI 库看 Java_ 前缀"),
    ("elf_static", "静态链接 ELF", "magic:7f454c46", "elf", "elf,functions,disasm",
     "无 .dynamic；函数符号可能被剥，靠 FLIRT 或特征码"),
    ("sh", "Shell 脚本", ".sh,.bash,.zsh", "file_type", "strings,auth_scan",
     "先看 shebang；混淆常见 eval+base64 多层"),
    ("deb", "Debian 包", ".deb", "identify", "identify",
     "ar 归档：debian-binary + control.tar + data.tar"),
    ("rpm", "RPM 包", ".rpm", "identify", "identify",
     "rpm2cpio | cpio -id 解"),
    ("appimage", "AppImage", ".appimage", "identify", "identify",
     "自带运行时；--appimage-extract 解开"),
    ("snap", "Snap 包", ".snap", "identify", "identify",
     "squashfs，unsquashfs 解"),
    ("kmod", "Linux 内核模块", ".ko", "elf", "elf,disasm,functions",
     "init_module/exit_module；看 vermagic 对内核版本"),
    ("busybox", "BusyBox / 裁剪固件", "magic:7f454c46", "elf", "elf,strings",
     "命令集在字符串表；applet 表定位"),

    # ================= macOS =================
    ("macho", "Mach-O", "magic:cffaedfe", "identify", "identify,strings,disasm",
     "fat binary 先 lipo -thin；arm64 与 x86_64 分开看"),
    ("dmg", "macOS 磁盘映像", ".dmg", "identify", "identify",
     "7z 可解；UDIF 格式，加密的要密码"),
    ("pkg_mac", "macOS 安装包", ".pkg", "identify", "identify",
     "xar 归档；Payload 是 cpio.gz"),
    ("ipa", "iOS 应用包", ".ipa", "identify", "identify,strings",
     "本质 zip；Mach-O 在 Payload/*.app/ 下"),
    ("dylib", "macOS 动态库", ".dylib", "identify", "identify,disasm",
     "同 Mach-O；看 LC_LOAD_DYLIB"),

    # ================= Android =================
    ("apk", "Android APK", ".apk,.apks", "apk_info", "apk_info,apk_unpack,patch_scan,strings",
     "先看是否加固（梆梆/爱加密/360/腾讯乐固），加固的解包出来是壳"),
    ("aab", "Android App Bundle", ".aab", "identify", "identify,apk_unpack",
     "zip 结构；base/ 下是各模块，dex 在内"),
    ("xapk", "XAPK 分包", ".xapk", "identify", "identify",
     "zip 内含多个 apk + manifest.json"),
    ("dex", "Dalvik 字节码", "magic:6465780a", "file_type", "dex,strings",
     "dex 头后有 20 字节签名；多 dex 要全看"),
    ("odex", "优化过的 DEX", ".odex,.vdex,.cdex", "file_type", "dex,strings",
     "需配 oat；vdex 里是原始 dex"),
    ("smali", "Smali 汇编", ".smali", "file_type", "strings,auth_scan",
     "补丁改这个是正道；注意 .registers 与 p0 约定"),
    ("android_so", "Android 原生库", ".so", "elf", "elf,disasm,functions,strings",
     "arm64-v8a 为主；看 JNI_OnLoad 与 Java_ 导出"),
    ("axml", "Android 二进制清单", ".xml", "file_type", "strings",
     "二进制 XML；apktool 或 axml2xml 转明文"),
    ("arsc", "Android 资源表", ".arsc", "file_type", "strings",
     "resources.arsc；apktool 解，改资源常配合这个"),
    ("frida_js", "Frida 脚本", ".js", "file_type", "strings",
     "看 Java.perform / Interceptor.attach 定位 hook 点"),
    ("magisk", "Magisk 模块", ".zip", "identify", "identify",
     "看 module.prop + customize.sh；system/ 下是覆盖文件"),
    ("xposed", "Xposed 模块", ".apk", "apk_info", "apk_info,apk_unpack",
     "找 IXposedHookLoadPackage 实现"),
    ("lsposed", "LSPosed 模块", ".apk", "apk_info", "apk_info,apk_unpack",
     "同 Xposed；看 xposed_init 声明"),
    ("android_fw", "Android 固件", ".img,.bin", "identify", "identify",
     "先看是否 sparse；simg2img 转 raw 再挂载"),

    # ================= JVM =================
    ("jar", "Java 归档", ".jar", "identify", "identify,strings",
     "zip 结构；META-INF/MANIFEST.MF 找 Main-Class"),
    ("war", "Java Web 归档", ".war,.ear", "identify", "identify",
     "WEB-INF/classes + lib；同 jar 处理"),
    ("class", "Java 字节码", ".class", "file_type", "strings",
     "cafebabe 魔数；javap -c 或 CFR 反编译"),
    ("kotlin", "Kotlin 编译产物", ".class,.jar", "identify", "identify,strings",
     "看 @Metadata 注解；Kotlin 特有内联会打散逻辑"),
    ("springboot", "Spring Boot fat jar", ".jar", "identify", "identify",
     "BOOT-INF/classes + BOOT-INF/lib；嵌套 jar 要单独解"),
    ("proguard", "ProGuard/R8 混淆", ".jar,.apk", "identify", "identify,strings",
     "类名变 a/b/c；靠字符串与调用图还原语义"),

    # ================= 脚本语言 =================
    ("js", "JavaScript", ".js,.mjs,.cjs", "file_type", "strings,auth_scan",
     "先格式化；webpack/vite 产物找 sourceMappingURL"),
    ("ts", "TypeScript 源码", ".ts,.tsx", "file_type", "strings",
     "通常已被编译；.ts 源文件本身直接读"),
    ("py", "Python 源码", ".py", "file_type", "strings,auth_scan",
     "看 import 链；有 .pyc 优先反编译 pyc"),
    ("pyc", "Python 字节码", ".pyc,.pyo", "file_type", "strings",
     "魔数前 4 字节对版本；uncompyle6/decompyle3 按版本选"),
    ("lua", "Lua 脚本", ".lua", "file_type", "strings,auth_scan",
     "看是否 luac 编译；LuaJIT 的字节码要 luajit-decompiler"),
    ("luac", "Lua 字节码", ".luac", "identify", "identify,strings",
     "1b4c7561 魔数；版本字节决定反编译工具"),
    ("php", "PHP 脚本", ".php", "file_type", "strings,auth_scan",
     "看是否 ionCube/SG/Zend 加密；加密的要专用解码"),
    ("ruby", "Ruby 脚本", ".rb", "file_type", "strings",
     "可能打包成 exe（RubyScript2Exe）"),
    ("perl", "Perl 脚本", ".pl,.pm", "file_type", "strings",
     "PAR 打包的话找 PK 头"),
    ("ps1", "PowerShell", ".ps1,.psm1", "file_type", "strings,auth_scan",
     "常被 base64 编码（-EncodedCommand）；先解码再读"),
    ("vbs", "VBScript", ".vbs,.vbe", "file_type", "strings",
     ".vbe 是编码过的，需 decode"),
    ("bat", "批处理", ".bat,.cmd", "file_type", "strings",
     "看 set /a 与 goto 混淆"),
    ("ahk", "AutoHotkey 脚本", ".ahk", "file_type", "strings",
     "编译版是 exe，字符串还在"),
    ("autoit", "AutoIt 编译脚本", "magic:4d5a", "file_type", "strings,identify",
     "找 AU3!EA06 标记；Exe2Aut 或 myAut2Exe"),

    # ================= Web / 前端 =================
    ("html", "HTML 页面", ".html,.htm", "file_type", "strings",
     "内联脚本与 data: URI 是重点"),
    ("wasm", "WebAssembly", ".wasm", "file_type", "strings,identify",
     "0061736d 魔数；wasm2wat 转文本，或 wasm-decompile"),
    ("sourcemap", "Source Map", ".map", "file_type", "strings",
     "能还原原始源码，优先找这个"),
    ("webpack", "Webpack 打包产物", ".js", "file_type", "strings",
     "模块数组 + __webpack_require__；按模块边界切"),
    ("vite", "Vite 打包产物", ".js", "file_type", "strings",
     "ESM 分块；import 图还原入口"),
    ("nextjs", "Next.js 应用", ".js", "file_type", "strings",
     "_next/static 下分块；__NEXT_DATA__ 里有初始状态"),
    ("nuxt", "Nuxt 应用", ".js", "file_type", "strings",
     "window.__NUXT__ 是状态注入点"),
    ("electron", "Electron 应用", ".asar,.exe", "identify", "identify,strings",
     "app.asar 是核心；asar extract 解开就是前端源码"),

    # ================= 游戏引擎 =================
    ("unity_mono", "Unity (Mono)", ".dll", "identify", "identify,strings,disasm",
     "Assembly-CSharp.dll 是主逻辑；dnSpy 直接看"),
    ("unity_il2cpp", "Unity (IL2CPP)", "name:libil2cpp.so", "elf", "elf,functions,disasm,strings",
     "global-metadata.dat 配 il2cppdumper 还原符号"),
    ("unity_ab", "Unity AssetBundle", ".bundle,.assets", "identify", "identify,strings",
     "UnityFS 魔数；AssetStudio 解"),
    ("ue4_pak", "Unreal Engine 4 PAK", ".pak", "identify", "identify",
     "看 pak 版本；UE4 的 AES key 常在可执行里"),
    ("ue5_pak", "Unreal Engine 5 PAK", ".pak", "identify", "identify",
     "同 UE4，pak 版本更高；IoStore (.utoc/.ucas) 要配套处理"),
    ("godot_pck", "Godot PCK", ".pck", "identify", "identify",
     "GDPC 魔数；godotpcktool 解，脚本可能是 .gdc"),
    ("cocos2d", "Cocos2d-x", ".zip,.plist", "identify", "identify",
     "资源在 assets/；lua 脚本常加密（XXTEA）"),
    ("cocos_creator", "Cocos Creator", ".json,.bin", "identify", "identify",
     "import/ 下是序列化资源；native 版逻辑在 libcocos2djs.so"),
    ("gamemaker", "GameMaker", ".win,.exe", "identify", "identify,strings",
     "data.win 是资源包；UndertaleModTool 处理"),
    ("rpgmaker", "RPG Maker", ".rgssad,.rxdata", "identify", "identify",
     "RGSSAD 有固定 XOR 密钥"),
    ("renpy", "Ren'Py", ".rpy,.rpa", "identify", "identify",
     ".rpyc 是编译脚本；unrpa 解资源包"),
    ("construct", "Construct 3", ".c3p", "identify", "identify",
     "本质 zip；event sheet 是 JSON"),

    # ================= 跨平台框架 =================
    ("flutter", "Flutter", "name:libflutter.so", "elf", "elf,strings,identify",
     "Dart AOT 在 libapp.so；blutter 可还原符号"),
    ("rn", "React Native", "name:index.android.bundle", "file_type", "strings",
     "bundle 是 Hermes 字节码或 JS；Hermes 要 hbctool"),
    ("xamarin", "Xamarin", "name:Xamarin.Forms", "identify", "identify",
     "程序集在 assemblies/；用 dnSpy"),
    ("cordova", "Cordova / PhoneGap", "name:cordova.js", "identify", "identify,strings",
     "www/ 下就是网页源码"),
    ("tauri", "Tauri", "name:tauri.conf", "identify", "identify,strings",
     "前端资源打包进 exe；Rust 后端是原生代码"),
    ("nwjs", "NW.js", "name:nw.pak", "identify", "identify",
     "package.nw 是 zip，解开就是源码"),
    ("qt", "Qt 应用", "name:Qt5Core", "identify", "identify,strings",
     "rcc 资源在 qrc；QML 部分可读"),
    ("wpf", "WPF 应用", "magic:4d5a", "identify", "identify,strings",
     "BAML 资源；可用 dnSpy 看 XAML"),
    ("winforms", "WinForms 应用", "magic:4d5a", "identify", "identify",
     ".NET 的直接反编译；原生的看资源段"),

    # ================= 容器 / 归档 =================
    ("zip", "ZIP 归档", ".zip", "identify", "identify",
     "看是否加密（general purpose bit 0）；伪加密改位即可"),
    ("rar", "RAR 归档", ".rar", "identify", "identify",
     "RAR5 头 52617221 0100；老版可爆破"),
    ("7z", "7-Zip 归档", ".7z", "identify", "identify",
     "377abcaf271c 魔数；AES-256 可先试弱口令"),
    ("tar", "TAR 归档", ".tar", "identify", "identify",
     "无压缩；ustar 标记在 257 偏移"),
    ("gzip", "GZIP 压缩", ".gz,.tgz", "identify", "identify",
     "1f8b 魔数；原始文件名在头里"),
    ("bzip2", "BZIP2 压缩", ".bz2", "identify", "identify",
     "425a68 魔数"),
    ("xz", "XZ 压缩", ".xz", "identify", "identify",
     "fd377a585a00 魔数"),
    ("zstd", "Zstandard", ".zst", "identify", "identify",
     "28b52ffd 魔数"),
    ("cab", "CAB 归档", ".cab", "identify", "identify",
     "MSCF 魔数；expand 或 7z 解"),
    ("squashfs", "SquashFS", ".squashfs,.sqfs", "identify", "identify",
     "hsqs 魔数；unsquashfs 解，固件常用"),
    ("cramfs", "CramFS", ".cramfs", "identify", "identify",
     "只读压缩文件系统；cramfsck 解"),
    ("ext4", "ext4 映像", ".img", "identify", "identify",
     "先看是否 sparse；debugfs 可直接读"),
    ("qcow2", "QCOW2 磁盘", ".qcow2", "identify", "identify",
     "QFI 魔数；qemu-img convert 转 raw"),
    ("iso9660", "ISO 映像", ".iso", "identify", "identify",
     "CD001 在 0x8001；7z 或 mount"),

    # ================= 固件 / 嵌入式 =================
    ("uefi", "UEFI 固件", ".rom,.bin,.fd", "identify", "identify,strings",
     "找 FV 签名 _FVH；UEFITool 拆卷"),
    ("bios", "传统 BIOS", ".rom,.bin", "identify", "identify",
     "看是否 AMI/Award/Phoenix；模块化程度低"),
    ("router_fw", "路由器固件", ".bin,.trx", "identify", "identify",
     "binwalk 先扫；常见 squashfs/cramfs 尾随"),
    ("cortex_m", "ARM Cortex-M 固件", ".bin,.hex", "identify", "identify,disasm",
     "向量表在 0x0；首 4 字节是初始 SP"),
    ("esp32", "ESP32 固件", ".bin", "identify", "identify",
     "0x1000 处是 app 描述符；esptool 拆"),
    ("stm32", "STM32 固件", ".bin,.hex", "identify", "identify",
     "看 0x08000000 映射；HAL 库特征明显"),
    ("iot_tls", "IoT 内嵌证书", ".pem,.crt,.der", "identify", "identify,strings",
     "硬编码证书/私钥是常见突破口"),
    ("jtag_dump", "JTAG/SWD 转储", ".bin,.dump", "identify", "identify",
     "先确认基址；否则交叉引用全错"),

    # ================= 协议 / 数据 =================
    ("pcap", "网络抓包", ".pcap,.pcapng", "identify", "identify,strings",
     "先看 TLS 与否；明文直接跟流"),
    ("pcap_tls", "TLS 抓包", ".pcapng", "identify", "identify",
     "有 keylog 才能解；否则只能看握手与 SNI"),
    ("protobuf", "Protocol Buffers", ".pb,.proto", "identify", "identify,strings",
     "无 .proto 时靠字段号猜；protoc --decode_raw"),
    ("flatbuffers", "FlatBuffers", ".bfbs", "identify", "identify",
     "根表偏移在首 4 字节"),
    ("msgpack", "MessagePack", ".msgpack", "identify", "identify",
     "看首字节类型标记 0x8x/0x9x"),
    ("mqtt", "MQTT 流量", ".pcap", "identify", "identify",
     "CONNECT 首字节 0x10；topic 明文"),
    ("websocket", "WebSocket", ".pcap", "identify", "identify",
     "先 HTTP Upgrade；之后是帧"),
    ("grpc", "gRPC", ".pcap", "identify", "identify",
     "HTTP/2 之上；protobuf 载荷"),
    ("sqlite", "SQLite 数据库", ".db,.sqlite,.sqlite3", "identify", "identify,strings",
     "SQLite format 3 魔数；直接 sqlite3 查"),
    ("leveldb", "LevelDB", ".ldb,.sst", "identify", "identify",
     "MANIFEST + .ldb；可用 plyvel 读"),
    ("redis_rdb", "Redis RDB", ".rdb", "identify", "identify",
     "REDIS 魔数；rdbtools 解析"),

    # ================= 加密 / 混淆 =================
    ("aes_blob", "AES 密文块", ".bin,.dat", "identify", "identify,keys_any,decrypt_auto",
     "16 字节对齐 + 高熵；密钥常在可执行文件里"),
    ("rsa_key", "RSA 密钥材料", ".pem,.der", "identify", "identify,strings",
     "DER 以 3082 开头；公私钥结构不同"),
    ("xor_obl", "XOR 混淆", ".bin,.dat", "identify", "identify,decrypt_auto",
     "单字节 XOR 可用频率分析；多字节要已知明文"),
    ("b64_chain", "Base64 多层", ".txt,.dat", "file_type", "strings,decrypt_auto",
     "反复 decode 看是否收敛；注意 URL-safe 变体"),
    ("rc4", "RC4 加密", ".bin", "identify", "identify,decrypt_auto",
     "无 IV；密钥流前 256 字节常丢弃"),
    ("tea", "TEA / XXTEA", ".bin,.lua", "identify", "identify,decrypt_auto",
     "delta 0x9e3779b9 是特征常量"),
    ("custom_vm", "自定义虚拟机保护", "magic:4d5a", "identify", "identify,functions,disasm",
     "找解释器主循环；handler 表是关键"),
    ("str_enc", "字符串加密", "magic:4d5a", "identify", "strings,identify",
     "字符串段熵高但长度正常；找解密函数批量还原"),

    # ================= 其他 =================
    ("font_obl", "字体加密", ".ttf,.woff", "identify", "identify",
     "字形映射被打乱；对比标准字体还原码位"),
    ("pdf", "PDF 文档", ".pdf", "identify", "identify,strings",
     "%PDF 头；对象流可解压，JS 动作要看"),
    ("office_macro", "Office 宏文档", ".docm,.xlsm,.pptm", "identify", "identify,strings",
     "vbaProject.bin 是宏；oletools 提取"),
    ("lnk", "Windows 快捷方式", ".lnk", "identify", "identify,strings",
     "参数里常藏命令行；UTF-16 存路径"),
    ("qr_barcode", "二维码 / 条码", ".png,.jpg", "identify", "identify",
     "zbar 解；变形码要图像预处理"),
    ("stego", "图像隐写", ".png,.bmp", "identify", "identify",
     "先看 LSB 与附加数据；binwalk 扫尾部"),
    ("audio_payload", "音频附加数据", ".mp3,.wav", "identify", "identify",
     "ID3 之后或 RIFF 之后可能有载荷"),
    ("wasm_pack", "WASM 打包产物", ".wasm", "file_type", "strings,identify",
     "同 wasm，重点看导入表暴露的宿主能力"),
]

# 索引
_BY_KEY = {t[0]: t for t in _T}

# 这些是「PE 的子变种」，靠 4d5a 魔数去抢会把所有 exe/dll 都吞掉，
# 所以只允许通过 by_key() 二次分派，不参与魔数索引。
_NO_MAGIC = {
    "dotnet", "pyinstaller", "nuitka", "enigma", "vmprotect", "themida",
    "upx_pe", "autoit", "custom_vm", "str_enc", "wpf", "winforms",
}

# (匹配类型, 值) -> key 的索引
_BY_EXT: dict[str, str] = {}
_BY_MAGIC: list[tuple[bytes, str]] = []
_BY_NAME: list[tuple[str, str]] = []

for _t in _T:
    _key, _name, _match, _probe, _tools, _note = _t
    for _m in _match.split(","):
        _m = _m.strip()
        if not _m:
            continue
        if _m.startswith("magic:"):
            if _key in _NO_MAGIC:
                continue
            try:
                _BY_MAGIC.append((bytes.fromhex(_m[6:]), _key))
            except ValueError:
                pass
        elif _m.startswith("name:"):
            _BY_NAME.append((_m[5:].lower(), _key))
        elif _m.startswith("."):
            # 先声明者胜：具体类型（apk/lua/pcap）写在泛化类型前面
            _BY_EXT.setdefault(_m.lower(), _key)
        else:
            _BY_EXT.setdefault(("." + _m.lstrip(".")).lower(), _key)

# 长魔数优先，避免 4d5a 抢掉更具体的匹配
_BY_MAGIC.sort(key=lambda x: -len(x[0]))


def _pack(key: str) -> dict:
    t = _BY_KEY[key]
    return {
        "key": t[0], "name": t[1], "match": t[2],
        "probe": t[3], "tools": t[4], "note": t[5],
        "source": "builtin",
    }


def match(path: str | Path = "", header: bytes | None = None) -> dict | None:
    """按 文件名 / 扩展名 / 魔数 匹配类型插件。命中返回 dict，否则 None。"""
    name = ""
    ext = ""
    if path:
        p = Path(str(path))
        name = p.name.lower()
        ext = p.suffix.lower()

    # 1) 文件名片段（最具体，如 libil2cpp.so）
    for frag, key in _BY_NAME:
        if frag in name:
            return _pack(key)

    # 2) 扩展名优先于魔数：.so 应该算安卓原生库而不是笼统的 ELF，
    #    .apk 应该算 APK 而不是 zip
    if ext and ext in _BY_EXT:
        return _pack(_BY_EXT[ext])

    # 3) 魔数兜底（无扩展名或没登记过的扩展名）
    if header:
        for magic, key in _BY_MAGIC:
            if header.startswith(magic):
                return _pack(key)
    return None


def match_file(path: str | Path) -> dict | None:
    """读文件头再匹配（读不到就只靠名字）。"""
    p = Path(str(path))
    head = b""
    try:
        with p.open("rb") as f:
            head = f.read(64)
    except OSError:
        pass
    return match(p, head)


def all_types() -> list[dict]:
    return [_pack(t[0]) for t in _T]


def by_key(key: str) -> dict | None:
    return _pack(key) if key in _BY_KEY else None


def count() -> int:
    return len(_T)


# ---------------------------------------------------------------------------
# 用户扩充：LOCALAPPDATA\ReverseForge\typeplugins\*.py 里定义 _T = [(...)]
# ---------------------------------------------------------------------------
def load_user_plugins() -> list[str]:
    """返回加载成功的文件名列表。失败不抛，记进返回值里的 error 行。"""
    import importlib.util
    from .. import config

    loaded: list[str] = []
    # 原先写的是 config.APP_DIR —— config 里没有这个属性，这里没有任何
    # 兜底，AttributeError 直接往外抛：用户自定义类型插件永远加载不了。
    # 统一用 config.DATA_ROOT。
    base = config.DATA_ROOT / "typeplugins"
    if not base.is_dir():
        return loaded

    for py in sorted(base.glob("*.py")):
        try:
            spec = importlib.util.spec_from_file_location("rf_tp_" + py.stem, py)
            if not spec or not spec.loader:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            rows = getattr(mod, "_T", None) or []
            for row in rows:
                if not (isinstance(row, (tuple, list)) and len(row) == 6):
                    continue
                _T.append(tuple(row))
                _BY_KEY[row[0]] = tuple(row)
            loaded.append(py.name)
        except Exception as e:                          # noqa: BLE001
            loaded.append("%s（失败：%r）" % (py.name, e))
    return loaded
