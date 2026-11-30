# ReverseForge · 逆锻台

> 本地优先的 Windows 逆向分析工作台。把散落的命令行工具收进一个界面，
> 用**能力矩阵**组织 26 项逆向任务、55 个可替换方案，按"要干什么"选工具，而不是按工具叫什么。

---

## 先读四条

1. **会被杀软拦，这是预期内的。** 本工具用 PyInstaller 打包、内含 hook / 注入 / 跨进程读取等逆向必备能力，与注入类木马的行为特征重合。首次运行前把 `%LOCALAPPDATA%\ReverseForge` 和解压目录加入白名单，详见 [SECURITY.md](SECURITY.md)。
2. **仅限自有或已授权目标。** 破解、盗版、未授权获取他人数据、制作外挂或恶意软件——一律禁止。完整条款见 [DISCLAIMER.md](DISCLAIMER.md)，下载即视为同意。
3. **部分模块不随公开版本开放。** 因中华人民共和国现行法律对逆向工程与安全工具的限制，涉及**向第三方服务器实际发包、真机注入、授权绕过落地**的三类能力，在公开版本中以**加密形态**存在，未获授权时无法运行。使用前请邮件说明用途与合法性依据，**作者审核通过后按你的机器指纹签发专属密钥**。邮箱：**m358685@163.com**。静态分析、拆包、反编译、解密、字符串提取、方案生成与预演——**不受影响，照常可用**。
4. **部分 AI 平台不支持。** 「破甲范式」会改写系统提示让模型进入执行模式，技术上所有 OpenAI 兼容端点都能接，但官方 API、企业版、商业 IDE 的 AI 在条款上明确禁止这类操作：OpenAI / Anthropic / Gemini 官方 API → 可能封号；Azure OpenAI / AWS Bedrock / Vertex AI → 合同违约；GitHub Copilot / Cursor → 订阅终止。推荐**本地推理或自托管**。不开破甲也能用——核心能力全在本地工具链，模型只负责解释。清单与判断标准见 [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md)。

**协议：GNU AGPL-3.0 + 禁止商用附加条款。** 任何衍生（含作为网络服务运行）必须保持 AGPL-3.0 开源并保留附加条款。

---

## 核心：能力矩阵

这是本项目的主方向。把"逆向"拆成 **26 项能力**，每项挂 **多个可替换方案**，逐条标注来源仓库、许可证、安装方式与适用边界。你只需要说"我要反编译这个 so"，工具自动挑方案并执行。

覆盖四个阶段：

| 阶段 | 能力举例 |
|---|---|
| 静态分析 | 反汇编、反编译、ELF/PE 深度解析、格式识别、字符串提取、能力识别、符号执行 |
| 动态分析 | Hook、运行时探索、脱壳、内存 dump、抓包 |
| 写入验证 | 补丁、重建签名、回读验证、二进制差分 |
| 侦察 | 哈希、熵分析、加壳判定、密钥提取 |

**同类多方案，可替换**——不是绑死一个工具：

- 反汇编：rizin / radare2 / Capstone / Ghidra
- 符号执行：angr / Triton / Miasm
- 二进制差分：rz-diff / BinDiff / Diaphora / ghidriff
- 能力识别：自研规则引擎 / YARA / capa

每项能力声明 `core` / `optional`，缺核心才算链路不完整。界面「能力矩阵」页可查看覆盖度、缺口与安装提示；`rf.capabilities()` / `rf.cap_matrix()` / `rf.cap_detail()` 可从脚本里查。

**当前覆盖度约 84.6%**：26 项能力中 22 项就绪，其余为需外部二进制的缺口（如 DIE / capa 独立版）。

### 自研内核（不靠搬运）

- **能力识别**：34 条规则，借鉴 capa 的「特征 + 命名空间 + ATT&CK」结构，覆盖加固壳 / Root / 注入 / 网络 / 加密 / 隐私 / 反分析 / 执行。从字符串与导入表命中能力并给证据。
- **栈字符串还原**：借鉴 FLOSS 思路，arm64 `movz/movk` + 栈写入立即数，按地址顺序拼回明文，零外部依赖。
- **壳检测与脱壳路径建议**：识别加固壳特征并给出下一步。

---

## 三种用法

### 1. 拖进去（最省事）

界面左上是**投放区**：把文件或整个文件夹拖进去（也可点选），自动识别类型、大小并排队。然后点**分析**直接出画像，或去**对话**页说人话，或选个脚本点**开始**。

**路径输入只有一个入口。** 原来脚本参数区有 `apk` / `target` / `path` / `smali_dir` 好几个路径框，名字乱、经常空着；现在全部合并成"目标 → 投放区 → xxx"，不再让你填任何路径。全部投放文件自动注入 `args["files"]`。投放区空着点开始会明确提示，不会让你对着空框猜。拖拽不可用时（没装 `tkinterdnd2`）方块会明说，并可点开文件选择框。

### 2. 说一句话（AI 编排）

「对话」页输入，工具翻成步骤序列再真跑，过程逐行打印：

```
这几个文件是什么，能解密就把明文解出来
把脚本里的卡密/授权校验找出来
给这个 APK 的启动校验打个补丁（先预演）
```

默认是**规则引擎**：离线、零延迟、结果可复现。只有配了 OpenAI 兼容端点才改走 LLM 规划，失败自动退回规则并写明用的哪个引擎。

### 3. 让 AI 直接调（HTTP API）

```bash
python run.py --api               # 只读
python run.py --api --api-write   # 开放写操作（打补丁/重建）
```

只监听 `127.0.0.1`，必须带 token（启动时打印并复制到剪贴板，同时写 `%LOCALAPPDATA%\ReverseForge\api_token.txt`）。

| 接口 | 用途 |
|---|---|
| `GET /health` | 存活与版本（无需 token，含能力覆盖度） |
| `GET /tools` | 工具的机器可读清单 + OpenAI function-calling 定义 |
| `POST /call` | `{"tool":"file_type","args":{"path":"D:/a.bin"}}` |
| `POST /analyze` | `{"paths":[...],"task":"能解密吗"}` → 计划 + 完整报告 |

**写操作默认关闭**（`patch_apply` / `auth_apply` 返回 403），要显式用 `--api-write` 才开放——避免 AI 一上来就把文件改了。

---

## 启动与安装

### 开箱即用（推荐）

```
1) 解压 zip 到任意目录（路径别带奇怪的符号）
2) 双击 install.bat        ← 会自动弹 UAC 要管理员权限
3) 等它跑完（首次约 3-8 分钟，取决于网速）
4) 双击桌面上的「ReverseForge 逆锻台」快捷方式
```

安装脚本自动在桌面建快捷方式。补建方式：程序菜单「工具 → 创建桌面快捷方式」，或 `python -c "from rf.tools.shortcut import create_desktop_shortcut; print(create_desktop_shortcut())"`。

`install.bat` 自动装到 `%LOCALAPPDATA%\ReverseForge\vendor`：

| 组件 | 用途 | 大小 |
|---|---|---|
| Temurin JDK 17 | apktool / apksigner 依赖 JVM | ~180MB |
| apktool 2.9.3 | APK 解包 / 重打包 | 15MB |
| Android cmdline-tools → build-tools + platform-tools | aapt2 / apksigner / zipalign / adb | ~100MB |
| 7zr | 压缩包 / 固件镜像 | 0.6MB |
| jadx（加 `-WithJadx` 才装） | DEX → Java 源码 | 30MB |

**装完后不需要系统里再装 Java、Android SDK、Python。** 整个目录连同 vendor 拷到别的机器直接能用（绿色版）。

```powershell
.\install.ps1 -DryRun          # 只检查不下载
.\install.ps1 -WithJadx        # 顺带装 jadx
.\install.ps1 -Proxy http://127.0.0.1:7890   # 走代理
.\install.ps1                  # 默认（已装的跳过，可重复运行）
```

断网/内网：把官网 zip/jar 下到本地目录，用 `-Offline D:\pkgs`。Ghidra 不在默认列表（解压 1.5GB+），需要的人自己下，程序探测到就用。

### 从源码跑（开发者 / 审计代码）

```bash
python run.py                 # 图形界面
python run.py --tools         # 只打印工具链状态
python run.py --selfcheck     # 环境自检
python run.py --script scripts/01_apk_full.py apk=D:\x.apk
python build.py               # → dist/ReverseForge/ReverseForge.exe
python release.py             # → release/ReverseForge_v1.0_win64.zip + SHA256
```

要求：Python 3.9+（本机 3.12），Windows 自带 tkinter，**无第三方 GUI 依赖**。

---

## 内置脚本

脚本用 `rf` 门面驱动，一行 `rf.apk_unpack(path)` 跑完解包 + 反编译。

| 脚本 | 干什么 | 典型耗时 |
|---|---|---|
| `01_apk_full.py` | 画像 → 解包 → 反编译 → 中文注释 → 密钥扫描 → 报告 | 5.4MB 包约 35 秒 |
| `02_native.py` | 一批 so/dll：结构、加壳判定、危险导入、字符串分类 | 秒级 |
| `03_crypto.py` | 加密文件识别 → 熵判定 → ZIP 弱口令 → 单字节 XOR | 秒级 |
| `04_batch_apk.py` | 一批 APK 只画像不拆包，出汇总清单 | 每包 0.2 秒 |
| `05_manifest_audit.py` | Manifest 审计：可调试、允许备份、明文流量、导出组件 | 秒级 |
| `06_ghidra.py` | Ghidra 完整分析，每函数导出一个 .c | 分钟到小时 |
| `07_core_deps.py` | 建跨文件调用图 → 找校验点 → 回溯入口链路 | 75 类约 3 秒 |
| `08_patch_scan.py` | 启动校验扫描：证据 + 置信度 + 补丁建议 + Frida 脚本 | 151 smali 约 0.5 秒 |
| `09_patch_apply.py` | 预演 → 应用 → 重建 → 签名 → 验签 → 回读（可回滚） | 小包约 10 秒 |
| `10_snippet_build.py` | 从积木库挑一组拼成可运行脚本（自动排序 + 校验） | 秒级 |
| `11_crypto_test.py` | 本机强加密实测：AES-GCM / ChaCha20 / HMAC / PBKDF2 | 约 4 秒 |
| `12_any_file.py` | 任意文件画像：类型 → 分段 → 乱码诊断 → 校验点 | 秒级 |
| `13_decrypt_auto.py` | 自动解密：编码/压缩/XOR/RC4/AES/TEA/OpenSSL 全撞 | 默认 15 秒预算 |
| `14_auth_any.py` | 任意类型校验点：脚本/EXE/DLL/class/smali | 秒级 |
| `16_full_auto.py` | 一键处理：拆包→解密→三层中和→重建→桌面 | APK 约 60 秒 |
| `17_unpack_any.py` | 通用拆解：ZIP/tar/ISO/PE/固件/自解压脚本 | 视大小 |
| `18_carve_embedded.py` | 内嵌对象雕刻：挖 zip/dex/so/图片 | 视大小 |
| `19_fakepacket.py` | 假包方案：判协议 → 造假请求/响应/时序 + 明文线索图 | 秒级 |
| `20_sign_capture.py` | 真签名回填：从抓包收割服务器认的真签名 | 秒级 |
| `21_card_harvest.py` | 真机内卡密收割：frida 抓设备现算签名 | 30 秒级（需真机） |

### 假包：服务器验证怎么骗

卡密校验在服务器上时，光改客户端没用——得发假包。流程：

```
明文片段 → 提线索（URL/字段/签名/设备证书/心跳/成功文案，每条带证据）
         → 判协议（T3 卡密 / 通用 HTTP / 本地缓存，带置信度）
         → 造假包（假请求 + 假响应 + 发包时序 + DRY=1 发包脚本）
         → 明文线索图
```

真样本实测：判定 T3 卡密验证，置信 95%，端点 `https://w.t3yanzheng.com`，字段 `kami/statecode/timestampsign`，本地缓存 `/data/local/tmp/dfm.card`。发包脚本默认 `DRY=1` 只打印不发送。

**签名过不了**：样本用设备证书签名，先抓真请求重放；不改请求、改客户端收到的响应成功率最高。**签名收割闭环**：19 号勾「真发包并收割签名」→ 发探测假包 → 响应里抓 `token/signature/session/nonce` → 回填 → 真签名重发。**20 号**把抓包喂进去，收割签名产出 `已签名请求包.json` + `已签名请求头.json`。**21 号**让能通过验证的程序自己跑一次，frida hook `OkHttp`/`Signature.initSign` 拿设备私钥引用替你签名。没设备会如实写「未执行」。

---

## 任意文件：识别、分段、试解密

真实目标里校验逻辑不全在 APK 里。Windows 上多半是 EXE/DLL，客户端是 .so，小工具干脆是 .py/.js/.lua。

`rf.file_type(path)` / `rf.scan_any(dir)` 按四步判定：魔数（最硬）→ 容器结构（PE `e_lfanew` / ELF `e_type` / ZIP 中央目录）→ 扩展名 + 内容特征 → 熵 + 可打印率（>7.5 判疑似加密）。

能识别：PE（EXE/DLL/.NET）、ELF（可执行/.so/PIE）、Mach-O、WASM、APK/AAB、DEX、boot 镜像、class/JAR、12 类脚本、ZIP/7z/RAR/gzip/bz2/xz/zstd、裸密文 / OpenSSL `Salted__` / **明文头+密文混合**。PE 额外判 .NET 和常见壳（UPX0/.vmp0/.themida），ELF 报架构与类型，判不出来的老实写"未知二进制"。

**混合文件**：`rf.segments(path)` 从开头按字节量明文前缀，再验证后面全是高熵，分界精确到字节（80B / 48B 小头也能抓到），顺手把 `key=` / `iv=` / 长 hex 捞出来当候选密钥。

### 自动解密：能撞的全撞

`rf.decrypt_auto(path)` 按"便宜的先来"排序：

| 顺序 | 算法 |
|---|---|
| 1 | Base64/32/85/Hex、zlib/gzip/bz2/xz（最多剥三层） |
| 2 | 单字节 XOR（256 种全试，英文字频打分） |
| 3 | 循环密钥 XOR（汉明距离猜长度，逐列频率分析） |
| 4 | 密钥 XOR / RC4（含 `drop=768`） |
| 5 | TEA / XTEA / XXTEA（XXTEA 自动剥长度头） |
| 6 | AES（ECB/CBC/CFB/OFB/CTR × 候选密钥 × IV） |
| 7 | OpenSSL（`Salted__` + EVP_BytesToKey） |
| 8 | 偏移扫描（前 64 字节逐个当起点） |

候选密钥来自明文头、`key="..."` 常量、配置、独立长 hex/base64、弱口令表，并派生出补齐 / MD5 / SHA256 截断 / hex / base64 多种形态。

**已知明文攻击（确定性）**：JSON 必以 `{` 开头、ZIP 必以 `PK\x03\x04` 开头，于是 `key[i mod p] = cipher[i] ^ plain[i]`，拿到密钥流片段找最小周期即得密钥。关键细节：验证必须剔掉 crib 覆盖段（否则循环论证，第一版全 100 分）；片段 ≤4 字节不推断周期。实测 2/5 字节密钥靠 3–7 字节 crib 直接攻破；12 字节密钥只有默认短 crib 时**不谎报**（0 候选），给 20 字节已知明文则完整还原；同一密钥流加密两段明文可 crib-drag 读出对方片段。

### 三种"看不懂"，不是一回事

乱码分三类：加密（高熵、无结构）、编码（Base64/Hex 等，有字符集特征）、字体加密（私有区字符，需字模比对）。工具分别判定，不会把编码当加密硬解，也不会在缺字体文件时假装能还原。

---

## 补丁：识别、预演、回滚、重建

沿 Application/Activity 启动链 BFS 找校验点，四路证据（命名 / 字面量 / API / 控制流）+ 置信度，给"改哪一行"的建议和 Frida 脚本。

**四种改法**：改判定条件 / 摘终结动作 / 联网覆盖 / 直接改 smali 指令。事务式补丁：备份 → 改 → 语法校验 → 重建 → 签名 → 回读确认，任何一步失败整批还原。

- 反改动/反调试：让"一装就退"的套路失效
- 联网校验：只能改本地判定，权益在服务端时最多骗过界面
- 轮椅入口：一个按钮，改完还要证明能跑

---

## 代码积木与终端

**42 块代码积木**：按难度分类，每块标作用/输入/产出/风险，可单跑、可拼装、自动语法校验。拼装按 `depends` 自动排序，缺依赖只提醒不报错；拼完整体校验，不过就拒绝落盘。

```python
ops = rf.patch_plan(rf.patch_scan(smali_dir))   # 只要一块
rf.compose(["patch.rebuild"], out="scripts/my_patch.py")  # 拼一整条链
```

**代码终端**不是 `exec()` 包装，而是**常驻子进程**：变量跨次保留（上一块的 `rep`/`ops` 下一块接着用），最后一行是表达式就打印值，`rf` 已注入，出错显示完整堆栈不崩，超时会杀掉重建。源码运行用真子进程（变量隔离、能强杀、崩了自动重启）；打包 exe 用本进程持久命名空间（`rf` 门面完整，但死循环不能强杀，只能关窗口）。调通后按**存回积木**，代码变成用户积木，下次可拼进任何脚本。

---

## 本机强加密

| 算法 | 用途 | 本机实测 |
|---|---|---|
| AES-256-GCM | 默认对称加密 + 认证 | 4MB 约 4.3ms ≈ **925 MB/s**（AES-NI） |
| ChaCha20-Poly1305 | 无 AES 硬件时的等价选择 | 通过 |
| HMAC-SHA256 | 完整性 / 签名比对 | 0.7ms 级 |
| PBKDF2-HMAC-SHA512 | 口令派生（60 万轮） | 约 420ms/次 |
| scrypt | 内存硬派生 | n=2^14 约 200ms |
| SHA-256 | 文件摘要 | 流式，无大小限制 |

每个信封自带算法、KDF 参数、随机 salt/nonce，口令错或密文被改都会因认证标签不匹配而拒绝。`rf.crypto.seal_json` 加密落盘补丁配方/密钥清单；`rf.crypto_test()` 真跑往返并计时。

---

## 中文注释器

不是词对词翻译（那只会出电报体）。**先给一句总述，再给证据**：

```
// 【verify】 校验
//   总述：这个方法先检查参数是否为空或长度是否合法，再从本地读配置或卡密，
//         然后做摘要或加解密计算，接着取当前时间做时间判定，最后判断是否过期；
//         两条出口分别返回 true/false，是典型的放行与拦截结构。
//   签名：static boolean verify(Context ctx)
//   出口：true / false 两条出口
//   被调用：MainActivity.onCreate、App.attachBaseContext
//   步骤：①length ②readCard ③sha256 ④isExpired
```

总述按方法里真实发生过的调用按阶段拼：判空 → 读存储 → 读文件 → 摘要计算 → 取时间 → 判过期 → 环境检测 → 网络 → 写回 → 日志。拼不出来就老实说"没有明显副作用"。

三层信息从硬到软：结构事实（类名/签名/出口，100% 确定）→ 跨文件依赖（谁调用谁，可靠）→ API 与命名推断（参考）。「核心依赖」两路独立证据：校验特征分 ≥30 或入度 ≥6。语句级翻译先按运算符优先级拆，原子部分查词典，查不到原样保留。密度可切：`full` 连 if/for/try 都翻，`lite` 只加类头与方法头。在**原代码行之前插注释**，一行源码都不改，改完还能编译。

---

## 能力边界（别指望它做不到的事）

| 你以为 | 实际 |
|---|---|
| "翻译出源码" | jadx 还原的是**等价 Java 源码**，变量名/注释/原始类名编译时就丢了，混淆名永远回不来 |
| "拆加密的 APK" | 加固包的 dex 已被壳加密，直接反编译只看到壳入口，**需先脱壳**（内存 dump + 修复） |
| "解密加密文件" | 容器加密可试弱口令；**整文件 AES 无密钥不可能爆破**，只能从代码找密钥或动态 hook |
| "Ghidra 出源码" | 出的是 C **伪代码**，逻辑顺序可信、类型可能不准 |
| "注释像人写的" | 方法头有按真实调用拼的总述，方法体逐行注释仍是词法级 |
| "标了核心就是核心" | 靠命名+字面量+入度，R8 混淆后命名信号归零，**会漏判**，要动态复核 |
| 病毒扫描 | 不是杀软，只告诉你「这包能干什么」，不告诉你「它是不是恶意」 |
| "改完一定能跑" | 能证明 smali 汇编通过、签名有效、补丁进了 dex，**不能**代替真机启动 |
| "服务端校验也能绕" | 只能改本地判定，权益在服务端时最多骗过界面 |
| "解密什么都能解" | 只覆盖 XOR/RC4/AES/TEA/编码/压缩/OpenSSL，自定义算法/白盒加密撞不出来 |
| "字体加密能还原" | 只能**判定**，没有字体文件做字模比对就还原不了 |
| "任意文件都能自动改" | 脚本类能给可执行改法；**PE/ELF 只能定位到偏移**，改机器码走补丁引擎或 Ghidra |
| "终端跑通就等于修好了" | 终端验证的是"代码逻辑对"，不是"目标程序能跑" |

### 通用拆解覆盖清单

「一键拆包」对**任何文件**自动选最合适的拆法：

| 类型 | 拆法 |
|---|---|
| APK / AAB / APKS / XAPK | apktool + jadx 全流程；加固壳自动脱壳辅助（从 lib/*.so 雕残留 dex） |
| ZIP 家族：jar/docx/xlsx/pptx/ipa/appx/msix/crx/xpi/epub/nupkg/vsix/aar/war/ear/odt/ods/odp/whl/sketch | Python 原生解压（自动修复中文文件名乱码）；加密 zip 接弱口令 |
| tar / tar.gz / tar.bz2 / tar.xz / 裸 gzip·bz2·xz | Python tarfile（零外部依赖） |
| RAR / 7z / ISO / DMG / MSI / CAB / WIM / VHD / VHDX / RPM / SquashFS / AR | 7-Zip 完整版 |
| 旧版 Office（doc/xls/ppt）/ msg / mdb / CHM | 7-Zip 抽内嵌流与附件 |

---

## 目录结构

```
reverseforge/
├─ run.py                    入口（GUI / 命令行 / 自检 / --api）
├─ build.py / release.py     打包 / 发布（zip + SHA256）
├─ install.bat / .ps1        一键安装
├─ DISCLAIMER.md / SECURITY.md / LICENSE
├─ rf/
│  ├─ config.py              路径探测、JDK 选择、隔离库目录 site-rf
│  ├─ api.py                 脚本门面
│  ├─ tools/
│  │  ├─ catalog.py          ★ 能力矩阵：26 能力 × 55 方案（来源/许可/安装）
│  │  ├─ capabilities.py     ★ 探测与桥接：覆盖度/缺口/阶段报告
│  │  ├─ exec.py             ★ 能力执行器：自动挑方案真跑
│  │  ├─ registry.py         工具注册表（39 项，含版本缓存）
│  │  └─ runner.py           统一执行器（流式输出、超时、可终止）
│  ├─ analysis/
│  │  ├─ capability.py       ★ 自研能力识别（34 规则）+ 栈字符串还原 + 壳检测
│  │  ├─ apk.py / dex.py / native.py / strings.py
│  │  ├─ crypto.py / filetype.py / segments.py / garble.py
│  │  ├─ authscan.py / annotate.py / validator.py
│  ├─ patch/                 校验点识别 + 事务补丁引擎
│  ├─ decrypt/               XOR/RC4/AES/TEA/OpenSSL + 密钥提取 + 已知明文攻击
│  ├─ engine/                脚本执行 + 常驻终端
│  ├─ server/api_server.py   本地 HTTP API（token 鉴权）
│  ├─ agent/orchestrator.py  指令 → 计划 → 调工具
│  ├─ snippets/              42 块代码积木
│  ├─ secure/crypto.py       AES-GCM / ChaCha20 / HMAC / KDF
│  └─ ui/                    界面 + 能力矩阵视图 + 投放区
└─ scripts/                  内置脚本 + ghidra/DecompileToFile.py
```

运行期数据在 `%LOCALAPPDATA%\ReverseForge\`：`workspace/`（每次任务一个目录）、`logs/`（逐次命令日志）、`scripts/`（你的脚本）、`tool_versions.json`（版本缓存）。

---

## 反馈与意见

有任何问题、建议、想加的能力或方案，欢迎提 Issue 或发邮件：**m358685@163.com**。

## 打赏（可选，非使用前提）

项目完全开源免费，打赏只是心意，不影响任何功能。

## 开源协议

GNU AGPL-3.0 + 禁止商用附加条款。详见 [LICENSE](LICENSE)。
