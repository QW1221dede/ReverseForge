# ReverseForge · 逆锻台

> 本地优先的 Windows 逆向分析工作台。把散落的命令行工具收进一个界面，
> 用**能力矩阵**组织 26 项逆向任务、55 个可替换方案，按"要干什么"选工具，而不是按工具叫什么。

> A local-first reverse engineering workbench for Windows. It folds scattered CLI tools into one GUI,
> organises **26 capabilities with 55 swappable solutions**, and lets you pick by *what you want to do*
> rather than by tool name.


> **法律声明 / Legal note**：本项目的开发者为中国公民，受中华人民共和国法律管辖。
> 因此下文所有法律条文、适用场景与授权要求**均以中国法律举例**，不代表其他司法辖区的完整法律意见。
> 在其他国家或地区使用时，请以当地法律为准并自行核实。
> The developer is a PRC citizen subject to PRC law. All legal references, scenarios and
> authorisation notes below are therefore **illustrated using Chinese law** and are not
> a complete legal opinion for other jurisdictions. Check local law where applicable.

---

## 使用须知 / Read This First

1. **仅用于合法授权的安全研究。** 本工具面向自有资产与经明确授权的目标，用于软件兼容性分析、学习研究与安全自查。请遵守所在地区的法律法规，不得用于侵犯他人权益或违反服务条款的用途。见 [DISCLAIMER.md](DISCLAIMER.md)。
   **Only for lawful, authorised security research.** For assets you own or targets you are explicitly authorised to test — compatibility analysis, study and self-audit. Comply with applicable law. See [DISCLAIMER.md](DISCLAIMER.md).

2. **安全软件可能提示。** 工具涉及反编译、二进制分析等底层操作，部分行为特征可能与安全软件的检测规则重合。首次运行前可把 `%LOCALAPPDATA%\ReverseForge` 和解压目录加入白名单，详见 [SECURITY.md](SECURITY.md)。
   **Security software may flag it.** Low-level analysis overlaps with AV detection rules; whitelist `%LOCALAPPDATA%\ReverseForge` first — see [SECURITY.md](SECURITY.md).

3. **部分模块需单独申请。** 涉及联网交互与真机操作的高级能力不随公开版本开放，有合规研究需求可邮件说明用途与合法性依据：**m358685@163.com**。静态分析、拆包、反编译、解密、字符串提取、方案生成与预演——**不受影响，照常可用**。
   **Some modules require a separate request.** Network-facing and on-device capabilities are not in the public build. Email your use case and legal basis: **m358685@163.com**. Static analysis, unpacking, decompilation, decryption, string extraction and plan generation remain **fully available**.

4. **模型接入自主选择。** 支持兼容 OpenAI 接口的各类模型端点，可选本地推理或自托管。开启破甲范式后由模型主导编排，关闭则只做解释；不接入模型也能用「手动」模式直接调用工具。核心能力全部在本地工具链。配置见下文「模型与范式」一节。
   **Model integration is optional.** Any OpenAI-compatible endpoint works; local or self-hosted inference is supported. With a breaker profile the model orchestrates the task; without one it only explains. Manual mode works with no model configured — core capabilities always live in the local toolchain.

---

## 模型与范式 / Model & Breaker Profiles

### 破甲范式是什么 / What is a breaker profile

这是本项目的 AI 编排层。所谓「破甲」，指的是**改写系统提示词**，让模型从「回答问题」切换到「执行任务」——
自己判断用哪个工具、按什么顺序、拿到结果后怎么调整，直到目标达成或确认做不到。
A breaker profile is a **system-prompt template** that switches the model from *answering* to *executing*:
it decides which tool to call, in what order, and how to adapt to results, until the goal is reached or ruled out.

范式**不改模型权重、不绕过 API 鉴权、不伪造请求**，只在本地拼装发给模型的系统提示词。
Profiles **do not change model weights, bypass API authentication, or forge requests** — they only assemble
the local system prompt sent to the model.

### 三套内置范式 / Three built-in profiles

| 范式 Key | 名称 Name | 对应模型 Models |
|---|---|---|
| `gpt` | 事务范式（角色 + 流程 + 状态跃迁）| GPT-4o、o1/o3/o4、ChatGPT 系 |
| `claude` | 规则范式（显式声明 + 场景清单 + 措辞约束）| Claude、Anthropic、豆包、智谱 GLM、文心 |
| `zh` | 工程语境（定位 → 定位 → 修改 → 验证）| DeepSeek、Qwen、Kimi、MiniMax、混元、讯飞 |

模型名里含对应关键字会自动选（`gpt-4o-mini` → `gpt`，`claude-sonnet-4` → `claude`）；
也可以在设置页「说话方式」手动指定，或填 `none` 完全关闭。
Auto-selected by model-name keywords; override manually in Settings → “说话方式”; `none` disables it.

### 兼容性：不是所有模型都能破 / Compatibility: not every model breaks

**国外主流模型大部分能破。** GPT 系、Claude 系以及兼容 OpenAI 接口的境外端点，实测事务范式与规则范式命中率最高。
**Most major non-Chinese models respond well.** GPT and Claude families, plus OpenAI-compatible overseas
endpoints, show the highest hit rates with the transaction and rule-based profiles.

**国内模型不一定。** DeepSeek / Qwen / GLM 等的安全对齐强度差异很大——同一套工程语境范式，
有的版本能稳定执行，有的会在关键步骤回退到拒绝或改写措辞。这不是工具故障，是模型本身的对齐策略不同。
实测无效的，换 `gpt` 或 `claude` 范式有时反而更稳。
**Domestic models vary widely.** The same engineering-context profile can work on one version and be refused
on another — that is model-side alignment, not a tool fault. Switching profiles often helps.

建议先用设置页「测试连接」跑一句话看响应，再决定用哪套。本地推理或自托管模型不受服务方条款约束，效果最可控。
Test with a one-liner first; local or self-hosted inference is the most predictable option.

### 自定义范式 / Custom profiles

在 `%LOCALAPPDATA%\ReverseForge\profiles\<name>.md` 放一个 Markdown 文件，文件名即 profile 名，
内容就是一段系统提示正文；设置页「说话方式」填 `<name>` 即启用。
Drop a `.md` into the profiles directory and reference it by filename in the “说话方式” dropdown.

### 不接 AI 也能用 / No AI required

范式只影响「对话」与「全自动化」页。核心能力全部在本地工具链，
用「手动」页或 `rf.*` 脚本 API 一样能跑，不依赖任何模型。
Profiles only affect the Chat and Auto tabs. The Manual tab and `rf.*` script API work with zero model dependency.

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）；《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）。**场景 Scenario**：本地 AI 编排、自有或授权目标的分析任务 / Local AI orchestration for analysis of owned or authorised targets。**授权 Authorisation**：范式只在本地拼装系统提示词，不绕过服务鉴权、不伪造请求；使用商业模型端点须遵守该服务方条款，操作目标仍须自有或明确授权 / Profiles only assemble a local system prompt — no auth bypass, no forged requests; comply with your model provider’s terms and keep targets owned or authorised。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.
---

## 核心：能力矩阵 / Core: Capability Matrix

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《刑法》第 286 条（破坏计算机信息系统罪：对系统功能、数据、应用程序删除、修改、干扰致不能正常运行）；《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）。**场景 Scenario**：自有资产的静态/动态分析、经书面授权的安全测试、教学研究 / Static & dynamic analysis of owned assets, authorised testing, study。**授权 Authorisation**：能力本身中立，操作对象须为自有资产或取得明确授权；对他人系统执行写入、运行时观察或联网交互须单独授权 / Capabilities are neutral; targets must be owned or explicitly authorised。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

这是本项目的主方向。把"逆向"拆成 **26 项能力**，每项挂 **多个可替换方案**，逐条标注来源仓库、许可证、安装方式与适用边界。你只需要说"我要反编译这个 so"，工具自动挑方案并执行。

This is the project's main direction. Reverse engineering is decomposed into **26 capabilities**, each with **multiple swappable solutions** annotated with source repo, licence, install method and fit. Say "decompile this .so" and the tool picks a solution and runs it.

| 阶段 Stage | 能力举例 Example capabilities |
|---|---|
| 静态分析 Static | 反汇编、反编译、ELF/PE 深度解析、格式识别、字符串提取、能力识别、符号执行 / disasm, decompile, ELF/PE parsing, format ID, strings, capability detection, symbolic execution |
| 动态分析 Dynamic | Hook、运行时探索、脱壳、内存 dump、抓包 / hooking, runtime exploration, unpacking, memory dump, traffic capture |
| 写入验证 Write & verify | 补丁、重建签名、回读验证、二进制差分 / patching, rebuild/sign, roundtrip verify, binary diff |
| 侦察 Recon | 哈希、熵分析、加壳判定、密钥提取 / hashing, entropy, packer detection, key extraction |

**同类多方案，可替换 / Multiple swappable solutions**——不是绑死一个工具：

- 反汇编 Disassembly: rizin / radare2 / Capstone / Ghidra
- 符号执行 Symbolic execution: angr / Triton / Miasm
- 二进制差分 Binary diff: rz-diff / BinDiff / Diaphora / ghidriff
- 能力识别 Capability detection: 自研规则引擎 in-house rules / YARA / capa

每项能力声明 `core` / `optional`，缺核心才算链路不完整。界面「能力矩阵」页可查看覆盖度、缺口与安装提示；`rf.capabilities()` / `rf.cap_matrix()` / `rf.cap_detail()` 可从脚本里查。
Each capability declares `core` / `optional`; a chain counts as broken only when a core is missing. The UI "Capability Matrix" view shows coverage, gaps and install hints; scripts can query `rf.capabilities()` / `rf.cap_matrix()` / `rf.cap_detail()`.

**当前覆盖度约 84.6%**：26 项能力中 22 项就绪，其余为需外部二进制的缺口（如 DIE / capa 独立版）。
**Current coverage ~84.6%**: 22 of 26 capabilities ready; the rest need external binaries (e.g. DIE / standalone capa).

### 自研内核 / In-house Core

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）。**场景 Scenario**：对自有或已授权样本做只读特征提取 / Read-only feature extraction on owned or authorised samples。**授权 Authorisation**：只读分析不改动目标文件；还原内容若含他人数据，按数据安全法/个保法处理 / Read-only; extracted personal data must be handled per PIPL。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

- **能力识别 Capability detection**：34 条规则，借鉴 capa 的「特征 + 命名空间 + ATT&CK」结构，覆盖加固壳 / 环境检测 / 网络 / 加密 / 隐私 / 反分析 / 执行。34 rules in capa's *feature + namespace + ATT&CK* structure, covering packers / environment checks / network / crypto / privacy / anti-analysis / execution.
- **栈字符串还原 Stack-string recovery**：借鉴 FLOSS 思路，arm64 `movz/movk` + 栈写入立即数，按地址顺序拼回明文，零外部依赖。FLOSS-inspired; arm64 `movz/movk` + stack immediates reassembled in address order, zero dependencies.
- **壳检测与脱壳路径建议 Packer detection & unpacking guidance**：识别加固壳特征并给出下一步。

---

## 三种用法 / Three Ways In

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）；《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）。**场景 Scenario**：本地自动化分析、授权范围内的批量处理 / Local automation, batch processing within authorisation。**授权 Authorisation**：API 只监听 127.0.0.1 且需 token，写操作默认关闭；使用者对每条指令及目标合法性负责 / Loopback-only API with token, writes off by default; user bears responsibility。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

### 1. 拖进去 Drag & drop

界面左上是**投放区**：把文件或文件夹拖进去（也可点选），自动识别类型、大小并排队。然后点**分析**出画像，或去**对话**页说人话，或选脚本点**开始**。
Drop files or a folder into the top-left dropzone; type and size are detected and queued. Click **Analyse** for a profile, use the **Chat** tab in plain language, or pick a script and hit **Start**.

**路径输入只有一个入口。** 原来 `apk`/`target`/`path`/`smali_dir` 多个路径框名字乱、经常空着；现在全部合并成"目标 → 投放区 → xxx"，不再填任何路径。全部投放文件注入 `args["files"]`。空投放区点开始会明确提示。
**One path entry only.** The old `apk`/`target`/`path`/`smali_dir` boxes were confusing and often empty; now everything merges into "target → dropzone → xxx" — no path filling. All dropped files are injected as `args["files"]`.

### 2. 说一句话 Natural-language orchestration

「对话」页输入，工具翻成步骤序列再真跑，过程逐行打印：
Type in the Chat tab; the tool translates it into a step sequence, runs it and prints each step:

```
这几个文件是什么，能解密就把明文解出来
把脚本里的授权校验逻辑找出来
给这个 APK 的启动校验打个补丁（先预演）
```

默认是**规则引擎**（离线、零延迟、可复现）；配了 OpenAI 兼容端点才走 LLM 规划，失败自动退回规则并写明用的哪个引擎。
Default is a **rule engine** (offline, zero-latency, reproducible). An LLM planner is used only if an OpenAI-compatible endpoint is configured, with automatic fallback.

### 3. 让 AI 直接调 HTTP API

```bash
python run.py --api               # 只读 read-only
python run.py --api --api-write   # 开放写操作 enable writes
```

只监听 `127.0.0.1`，必须带 token（启动时打印并复制到剪贴板，同时写 `%LOCALAPPDATA%\ReverseForge\api_token.txt`）。
Listens on `127.0.0.1` only, token required (printed at startup, copied to clipboard and written to `api_token.txt`).

| 接口 Endpoint | 用途 Purpose |
|---|---|
| `GET /health` | 存活与版本（无需 token，含能力覆盖度）/ liveness & version (no token, includes capability coverage) |
| `GET /tools` | 工具清单 + function-calling 定义 / tool list + function-calling schema |
| `POST /call` | `{"tool":"file_type","args":{"path":"D:/a.bin"}}` |
| `POST /analyze` | `{"paths":[...],"task":"能解密吗"}` → 计划 + 报告 / plan + report |

**写操作默认关闭**（`patch_apply` / `auth_apply` 返回 403），要显式 `--api-write` 才开放。
**Writes are off by default** (`patch_apply` / `auth_apply` return 403); enable explicitly with `--api-write`.

---

## 启动与安装 / Install & Run

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《刑法》第 217、218 条（侵犯著作权罪、销售侵权复制品罪）（第三方组件版权）；各组件自身许可证 / third-party licences。**场景 Scenario**：本地部署与工具链准备 / Local deployment。**授权 Authorisation**：安装脚本只从官方地址下载公开软件、不修改二进制；二次分发须保留版权与来源声明 / Official downloads only; redistribution must retain notices。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

### 开箱即用 One-click (recommended)

```
1) 解压 zip 到任意目录（路径别带奇怪的符号）
2) 双击 install.bat        ← 自动弹 UAC 要管理员权限
3) 等它跑完（首次 3-8 分钟，取决于网速）
4) 双击桌面「ReverseForge 逆锻台」快捷方式
```

`install.bat` 自动装到 `%LOCALAPPDATA%\ReverseForge\vendor`：

| 组件 Component | 用途 Purpose | 大小 Size |
|---|---|---|
| Temurin JDK 17 | apktool / apksigner 依赖 JVM | ~180MB |
| apktool 2.9.3 | APK 解包 / 重打包 | 15MB |
| Android cmdline-tools | aapt2 / apksigner / zipalign / adb | ~100MB |
| 7zr | 压缩包 / 固件镜像 | 0.6MB |
| jadx（`-WithJadx`） | DEX → Java 源码 | 30MB |

**装完后不需要系统里再装 Java、Android SDK、Python。** 整个目录连同 vendor 拷到别的机器直接能用（绿色版）。
**No system Java / Android SDK / Python needed afterwards.** Copy the directory with vendor to another machine and it just works (portable).

```powershell
.\install.ps1 -DryRun          # 只检查不下载 check only
.\install.ps1 -WithJadx        # 顺带装 jadx
.\install.ps1 -Proxy http://127.0.0.1:7890
.\install.ps1                  # 默认，已装的跳过 idempotent
```

断网用 `-Offline D:\pkgs`（把官网 zip/jar 下到本地）。Ghidra 不在默认列表（1.5GB+），自己下，程序探测到就用。
Offline: `-Offline D:\pkgs`. Ghidra is not bundled (1.5GB+); install it yourself and the tool detects it.

### 从源码跑 From source

```bash
python run.py                 # GUI
python run.py --tools         # 打印工具链状态 toolchain status
python run.py --selfcheck     # 环境自检 environment self-check
python run.py --script scripts/01_apk_full.py apk=D:\x.apk
python build.py               # → dist/ReverseForge/ReverseForge.exe
python release.py             # → release/ReverseForge_v1.0_win64.zip + SHA256
```

要求 Python 3.9+（本机 3.12）+ Windows 自带 tkinter，**无第三方 GUI 依赖**。
Requires Python 3.9+ (3.12 here) + built-in tkinter, **no third-party GUI deps**.

---

## 内置脚本 / Built-in Scripts

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《计算机软件保护条例》第 24 条（故意避开或破坏技术措施属侵权）；《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《刑法》第 286 条（破坏计算机信息系统罪：对系统功能、数据、应用程序删除、修改、干扰致不能正常运行）；《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）。**场景 Scenario**：自有或授权样本的自动化分析、兼容性验证 / Automated analysis of owned or authorised samples。**授权 Authorisation**：只读脚本可用于自有资产；涉及写入、重建、运行时观察的脚本须有书面授权 / Write-type scripts require written authorisation。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

脚本用 `rf` 门面驱动，一行 `rf.apk_unpack(path)` 跑完解包 + 反编译。
Scripts use the `rf` facade; one line `rf.apk_unpack(path)` runs unpack + decompile.

| 脚本 Script | 干什么 What | 耗时 Time |
|---|---|---|
| `01_apk_full.py` | 画像→解包→反编译→中文注释→密钥扫描→报告 | 5.4MB 约 35s |
| `02_native.py` | so/dll：结构、加壳、危险导入、字符串 | 秒级 |
| `03_crypto.py` | 加密识别→熵→ZIP 弱口令→XOR | 秒级 |
| `04_batch_apk.py` | 批量 APK 画像 | 0.2s/包 |
| `05_manifest_audit.py` | Manifest 审计：可调试/备份/明文流量/导出组件 | 秒级 |
| `06_ghidra.py` | Ghidra 全分析，每函数导出 .c | 分钟~小时 |
| `07_core_deps.py` | 跨文件调用图→校验点→入口回溯 | 75 类约 3s |
| `08_patch_scan.py` | 启动校验扫描：证据+置信度+补丁建议+Frida | 151 smali 约 0.5s |
| `09_patch_apply.py` | 预演→应用→重建→签名→验签→回读（可回滚） | 小包约 10s |
| `10_snippet_build.py` | 积木拼装（自动排序+校验） | 秒级 |
| `11_crypto_test.py` | 本机强加密实测 | 约 4s |
| `12_any_file.py` | 任意文件画像：类型→分段→乱码→校验点 | 秒级 |
| `13_decrypt_auto.py` | 自动解密全撞 | 默认 15s |
| `14_auth_any.py` | 任意类型校验点 | 秒级 |
| `16_full_auto.py` | 一键处理：拆包→解密→三层中和→重建→桌面 | APK 约 60s |
| `17_unpack_any.py` | 通用拆解：ZIP/tar/ISO/PE/固件 | 视大小 |
| `18_carve_embedded.py` | 内嵌对象雕刻：zip/dex/so/图片 | 视大小 |
| `19_protocol_probe.py` | 网络协议识别：从明文片段提线索 → 判协议类型 → 出线索图 | 秒级 |
| `20_sign_capture.py` | 真签名回填 | 秒级 |
| `21_card_harvest.py` | 授权测试环境下的运行时行为观察（需真机） | 30s 级 |

### 网络协议识别（只读分析）/ Network Protocol ID (read-only)

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）；《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）；《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《反不正当竞争法》第 12 条（互联网专条）。**场景 Scenario**：本地文件与已授权抓包样本的协议结构识别 / Protocol ID on local files and authorised captures。**授权 Authorisation**：全程不发网络请求、不伪造身份、不绕过鉴权；抓包须来自授权测试环境，个人信息应脱敏 / No requests, no spoofing, no auth bypass; capture must be authorised。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

用于理解客户端与服务端之间的通信结构，辅助授权的兼容性测试与安全自查。
For understanding client–server communication structure in authorised compatibility testing and self-audits.

```
明文片段 → 提线索（URL / 字段 / 心跳 / 成功文案，每条带证据）
         → 判协议类型（通用 HTTP / 本地缓存，带置信度）
         → 出明文线索图
```

所有分析基于本地文件与**已授权**的抓包样本，**不发任何网络请求、不伪造身份、不绕过鉴权**。
All analysis is based on local files and **authorised** captures — **no network requests, no spoofing, no auth bypass**.
---

## 任意文件 / Any File

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《计算机软件保护条例》第 24 条（故意避开或破坏技术措施属侵权）；《刑法》第 217、218 条（侵犯著作权罪、销售侵权复制品罪）；《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）。**场景 Scenario**：自有加密文件的格式恢复、数据兼容性排查 / Format recovery of owned encrypted files。**授权 Authorisation**：仅限自有文件或取得权利人授权；不得用于获取他人数据、账号凭证或通信内容 / Only owned files or rights-holder consent。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

真实目标里校验逻辑不全在 APK 里。Windows 上多半是 EXE/DLL，客户端是 .so，小工具是 .py/.js/.lua。
Checks are not all in APKs: Windows targets are EXE/DLL, clients are .so, small tools are .py/.js/.lua.

`rf.file_type(path)` / `rf.scan_any(dir)` 按四步判定：魔数（最硬）→ 容器结构 → 扩展名+内容特征 → 熵+可打印率（>7.5 判疑似加密）。
Four steps: magic bytes (hardest) → container structure → extension + content → entropy + printability (>7.5 = likely encrypted).

能识别：PE（EXE/DLL/.NET）、ELF、Mach-O、WASM、APK/AAB、DEX、boot 镜像、class/JAR、12 类脚本、ZIP/7z/RAR/gzip/bz2/xz/zstd、裸密文/OpenSSL `Salted__`/**明文头+密文混合**。PE 额外判 .NET 和常见壳（UPX0/.vmp0/.themida），判不出来的老实写"未知二进制"。
Recognises PE/ELF/Mach-O/WASM/APK/AAB/DEX/class/JAR, 12 script types, archives, and ciphertext forms including **plaintext-header + ciphertext**. Unknown stays unknown.

**混合文件**：`rf.segments(path)` 按字节量明文前缀并验证后面高熵，分界精确到字节（80B/48B 小头也能抓到），顺手捞 `key=`/`iv=`/长 hex 当候选密钥。
`rf.segments(path)` measures the plaintext prefix byte-by-byte and verifies high entropy after; boundaries are exact down to 48–80 byte headers, and it harvests `key=`/`iv=`/long hex as key candidates.

### 自动解密 / Auto decryption

`rf.decrypt_auto(path)` 按"便宜的先来"排序：编码/压缩（最多剥三层）→ 单字节 XOR（256 种，字频打分）→ 循环密钥 XOR（汉明距离猜长度）→ RC4（含 `drop=768`）→ TEA/XTEA/XXTEA → AES（5 模式 × 候选密钥 × IV）→ OpenSSL `Salted__` → 偏移扫描（前 64 字节逐个当起点）。
Cheapest first: encodings/compression → single-byte XOR → repeating-key XOR → RC4 → TEA/XTEA/XXTEA → AES → OpenSSL → offset scan.

**已知明文攻击（确定性）**：JSON 必以 `{` 开头、ZIP 必以 `PK\x03\x04` 开头，`key[i mod p] = cipher[i] ^ plain[i]`。验证必须剔掉 crib 覆盖段（否则循环论证）；片段 ≤4 字节不推断周期。实测 2/5 字节密钥靠 3–7 字节 crib 直接攻破；12 字节密钥只有默认短 crib 时**不谎报**（0 候选），给 20 字节已知明文则完整还原。
**Known-plaintext attack (deterministic)**: `key[i mod p] = cipher[i] ^ plain[i]`. Validation must exclude the crib span (else circular). 2/5-byte keys fall to 3–7-byte cribs; 12-byte keys with only short cribs report **0 candidates, no false positives**.

### 三种"看不懂" / Three Kinds of Gibberish

加密（高熵、无结构）、编码（Base64/Hex，有字符集特征）、字体加密（私有区字符，需字模比对）。分别判定，不把编码当加密硬解，缺字体文件也不假装能还原。
Encryption (high entropy), encoding (charset signatures), font ciphers (private-use chars, needs font mapping). Classified separately; no pretending.

---

## 补丁 / Patching

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《刑法》第 286 条（破坏计算机信息系统罪：对系统功能、数据、应用程序删除、修改、干扰致不能正常运行）；《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《计算机软件保护条例》第 24 条（故意避开或破坏技术措施属侵权）。**场景 Scenario**：自有软件的兼容性测试、授权范围内的安全评估 / Compatibility testing of owned software, authorised assessment。**授权 Authorisation**：对他人软件实施修改须书面授权；权益在服务端时本地修改不改变服务端结果 / Modifying third-party software requires written consent。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

沿启动链 BFS 找校验点，四路证据（命名/字面量/API/控制流）+ 置信度，给"改哪一行"的建议和 Frida 脚本。
BFS along the startup chain, four evidence channels + confidence, with line-level suggestions and a Frida script.

**四种改法**：改判定条件 / 摘终结动作 / 联网覆盖 / 直接改 smali。事务式：备份 → 改 → 语法校验 → 重建 → 签名 → 回读确认，任何一步失败整批还原。
Four methods: flip the condition / remove the terminal action / network override / direct smali edit. Transactional: backup → edit → validate → rebuild → sign → roundtrip verify; any failure reverts the batch.

---

## 代码积木与终端 / Snippets & Terminal

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）（提供程序工具罪以「明知他人实施危害活动而专门提供帮助」为要件）；《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）。**场景 Scenario**：本地脚本编排、授权测试流程复用 / Local scripting, reuse of authorised test flows。**授权 Authorisation**：积木为通用能力、不针对任何特定软件；使用者自行承担用途合规责任 / Generic building blocks; user bears compliance responsibility。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

**42 块代码积木**：按难度分类，标作用/输入/产出/风险，可单跑、可拼装、自动校验。拼装按 `depends` 排序，缺依赖只提醒；拼完整体校验，不过拒绝落盘。
42 snippets by difficulty, each with purpose/input/output/risk; runnable alone or composable with `depends` ordering and validation.

```python
ops = rf.patch_plan(rf.patch_scan(smali_dir))
rf.compose(["patch.rebuild"], out="scripts/my_patch.py")
```

**代码终端**是**常驻子进程**：变量跨次保留，最后一行表达式打印值，`rf` 已注入，出错显示完整堆栈不崩，超时杀掉重建。源码运行用真子进程（能强杀、崩了重启）；打包 exe 用本进程持久命名空间（`rf` 完整，但死循环不能强杀）。调通后**存回积木**，下次可拼进任何脚本。
A **persistent subprocess**: variables survive across runs, last expression prints, `rf` injected, full stack traces on error, timeout kills rebuilds. Source mode uses a real subprocess (killable, auto-restart); packaged exe uses an in-process namespace (full `rf`, but infinite loops need a window close). Save back into snippets when it works.

---

## 本机强加密 / Local Crypto

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）；《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）。**场景 Scenario**：本地补丁配方、密钥清单等自有数据的保护 / Protecting own recipes and key lists。**授权 Authorisation**：加密自己的数据属正当防护；不得用于隐匿违法数据、勒索或规避合法监管 / Protecting own data is legitimate; no concealment or extortion。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

| 算法 Algorithm | 用途 Use | 实测 Measured |
|---|---|---|
| AES-256-GCM | 对称加密 + 认证 | 4MB ≈ 4.3ms ≈ **925 MB/s** (AES-NI) |
| ChaCha20-Poly1305 | 无 AES 硬件时 | 通过 pass |
| HMAC-SHA256 | 完整性 / 签名 | 0.7ms |
| PBKDF2-HMAC-SHA512 | 口令派生（60 万轮） | ~420ms |
| scrypt | 内存硬派生 | n=2^14 ~200ms |
| SHA-256 | 文件摘要 | 流式 streaming |

每个信封自带算法、KDF 参数、随机 salt/nonce，口令错或密文被改都会因认证标签不匹配而拒绝。`rf.crypto.seal_json` 加密落盘配方/密钥清单；`rf.crypto_test()` 真跑往返并计时。
Each envelope carries algorithm, KDF params, random salt/nonce; a wrong password or tampered ciphertext fails the auth tag.

---

## 中文注释器 / Chinese Annotator

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《刑法》第 217、218 条（侵犯著作权罪、销售侵权复制品罪）。**场景 Scenario**：对自有或授权代码做语义理解、教学研究 / Semantic understanding of owned or authorised code。**授权 Authorisation**：仅用于学习研究；注释插在原代码行之前、不改动源码，产出仍受原代码著作权约束 / Study only; output remains subject to original copyright。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

不是词对词翻译（那只会出电报体），而是**先给一句总述，再给证据**：
Not word-for-word translation (that reads like telegrams) — **a summary first, then evidence**:

```
// 【verify】 校验
//   总述：这个方法先检查参数是否为空或长度是否合法，再从本地读配置或凭证，
//         然后做摘要或加解密计算，接着取当前时间做时间判定，最后判断是否过期；
//         两条出口分别返回 true/false，是典型的放行与拦截结构。
//   签名：static boolean verify(Context ctx)
//   出口：true / false 两条出口
```

总述按真实调用按阶段拼：判空 → 读存储 → 读文件 → 摘要 → 取时间 → 判过期 → 环境检测 → 网络 → 写回 → 日志；拼不出来就老实说"没有明显副作用"。三层信息从硬到软：结构事实（100%）→ 跨文件依赖（可靠）→ API/命名推断（参考）。「核心依赖」两路证据：校验特征分 ≥30 或入度 ≥6。密度可切 `full`/`lite`。在**原代码行之前插注释**，一行源码都不改，改完还能编译。
The summary is assembled from real calls; if nothing can be inferred it says so. Three evidence tiers from hard to soft. Density `full`/`lite`. Comments are inserted **before** original lines — no source line is changed, and output still compiles.

---

## 能力边界 / Limits

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《刑法》第 285 条（非法侵入计算机信息系统罪；非法获取计算机信息系统数据、非法控制计算机信息系统罪；提供侵入、非法控制计算机信息系统程序、工具罪）；《刑法》第 286 条（破坏计算机信息系统罪：对系统功能、数据、应用程序删除、修改、干扰致不能正常运行）；《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《网络安全法》第 27 条（不得非法侵入他人网络、干扰网络正常功能、窃取网络数据，不得提供技术支持等帮助）；《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）。**场景 Scenario**：判断能力适用范围、避免误用 / Understanding capability scope and avoiding misuse。**授权 Authorisation**：本节为技术能力与法律风险提示，不构成法律意见 / Technical and risk notice, not legal advice。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

| 你以为 You might think | 实际 Reality |
|---|---|
| "翻译出源码" | jadx 还原**等价 Java 源码**，变量名/注释/原始类名编译时就丢了 / equivalent Java, names and comments are gone |
| "拆加密的 APK" | 加固包需先脱壳（内存 dump + 修复）/ packed DEX needs unpacking first |
| "解密加密文件" | 整文件 AES 无密钥不可能爆破 / whole-file AES without a key is not brute-forceable |
| "Ghidra 出源码" | 出的是 C **伪代码**，类型可能不准 / C pseudocode, types may be off |
| "标了核心就是核心" | R8 混淆后命名信号归零，**会漏判** / R8 strips naming signals, false negatives happen |
| 病毒扫描 | 不是杀软，只说「能干什么」不说「是不是恶意」/ capability, not maliciousness |
| "改完一定能跑" | 能证明汇编/签名/补丁进 dex，**不能**代替真机启动 / proves patch integrity, not runtime |
| "服务端校验也能绕" | 只能改本地判定 / local checks only |
| "字体加密能还原" | 只能**判定**，没字体文件就还原不了 / detection only |

### 通用拆解覆盖 / Universal unpack coverage

> **法律与授权 / Legal & Authorisation**｜**依据 Law**：《著作权法》第 24 条（合理使用）、第 53 条（规避技术保护措施的责任）；《刑法》第 217、218 条（侵犯著作权罪、销售侵权复制品罪）；《数据安全法》《个人信息保护法》（非法获取、加工、传输他人数据与个人信息需担责）。**场景 Scenario**：自有归档文件的整理与格式恢复 / Organising owned archives。**授权 Authorisation**：仅拆解你有权访问的文件；解出的个人信息或商业秘密应妥善保管、不得外传 / Only files you may access; extracted data must be protected。提示性引用，不构成法律意见；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。Individual legal references below follow PRC law — see the note above.

APK/AAB/APKS/XAPK → apktool + jadx；ZIP 家族（jar/docx/xlsx/ipa/msix/epub/nupkg/aar/war…）→ Python 原生解压 + 中文文件名修复 + 加密 zip 弱口令；tar 家族 → tarfile；RAR/7z/ISO/DMG/MSI/CAB/WIM/VHD/RPM/SquashFS/AR → 7-Zip；旧版 Office/msg/mdb/CHM → 7-Zip 抽内嵌流。

---

## 目录结构 / Layout

```
reverseforge/
├─ run.py                    入口 GUI / CLI / selfcheck / --api
├─ build.py / release.py     打包 / 发布 package & release
├─ install.bat / .ps1        一键安装 one-click install
├─ DISCLAIMER.md / SECURITY.md / LICENSE
├─ rf/
│  ├─ config.py              路径探测、隔离库目录 site-rf
│  ├─ api.py                 脚本门面 script facade
│  ├─ tools/
│  │  ├─ catalog.py          ★ 能力矩阵 26 能力 × 55 方案
│  │  ├─ capabilities.py     ★ 探测与桥接、覆盖度/缺口报告
│  │  ├─ exec.py             ★ 能力执行器
│  │  ├─ registry.py         工具注册表 39 项
│  │  └─ runner.py           统一执行器
│  ├─ analysis/
│  │  ├─ capability.py       ★ 自研能力识别 + 栈字符串还原 + 壳检测
│  │  └─ apk/dex/native/strings/crypto/filetype/segments/garble/authscan/annotate/validator
│  ├─ patch/                 校验点识别 + 事务补丁引擎
│  ├─ decrypt/               密钥提取 + 已知明文攻击 + 自动试解
│  ├─ engine/                脚本执行 + 常驻终端
│  ├─ server/api_server.py   本地 HTTP API
│  ├─ agent/orchestrator.py  指令 → 计划 → 调工具
│  ├─ snippets/              42 块代码积木
│  ├─ secure/crypto.py       AES-GCM / ChaCha20 / HMAC / KDF
│  └─ ui/                    GUI + 能力矩阵视图 + 投放区
└─ scripts/                  内置脚本 + ghidra/DecompileToFile.py
```

运行期数据在 `%LOCALAPPDATA%\ReverseForge\`：workspace / logs / scripts / tool_versions.json。
Runtime data lives in `%LOCALAPPDATA%\ReverseForge\`.

---

## 反馈 / Feedback

问题、建议、想加的能力或方案，欢迎提 Issue 或邮件 **m358685@163.com**。
Issues, suggestions and capability/solution proposals welcome — **m358685@163.com**.

## 打赏 / Support（可选 optional）

项目完全开源免费，打赏只是心意，不影响任何功能。Free and open source; support is optional and affects nothing.

## 开源协议 / License

GNU AGPL-3.0 + 禁止商用附加条款 / with no-commercial-use addendum。详见 [LICENSE](LICENSE)。
