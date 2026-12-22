# `futilewire` 架构设计基线（v2）

- **项目名称**：`futilewire`
- **规划日期**：2026-12-19
- **使用定位**：面向 **CTF 流量取证** 与 **蓝队实战应急响应** 的离线网络流量分析工具（实用性、稳定性与解题效率优先）

---

## 1. 核心定位与明确边界

### 1.1 产品定位
`futilewire` 是一款基于 **Rust + `egui`** 的原生离线网络流量分析工具（**双二进制：无黑框桌面 GUI + 原生控制台 CLI，共享无头内核**），定位为 **“面向 CTF 与蓝队实战的 Wireshark 优化版”**：

- 保留 Wireshark 的包列表、会话聚合、流追踪、Hex/文本对照与显示过滤习惯；
- 解决手工排查耗时、缺乏线索聚合的核心痛点：开包自动分诊、低信噪比安全降噪、Web 渗透全位置剥壳检测、Webshell 与代理隧道识别解密、多层解码流水线、端点/会话心跳周期与失陷画像、攻击线（Storyline）梳理、多协议文件提取（含图片藏木马/夹带初筛）以及 WiFi/蓝牙无线流量分析。

### 1.2 处理规模与核心约束
- **目标文件规模**：**几十 KB ～ 5GB** 离线 `.pcap` / `.pcapng`（及 Android 蓝牙 `.log` / `btsnoop_hci.log`）。
- **内存控制原则**：采用 **Index-Then-Slice（单遍流式建立紧凑偏移索引 + 按需 `seek` 读取原始包）** 模型，原始包载荷不常驻内存，5GB 文件保持可控内存占用与流畅交互。
- **绿色便携分发**：编译产物为 **2 个独立原生可执行文件**（Windows: `futilewire.exe` + `futilewire-cli.exe`；Linux: `futilewire` + `futilewire-cli`），无 Python / Docker / WebView / DLL / 外部服务依赖。
- **证据只读与提取隔离**：
  - 原始流量文件全程只读打开；
  - **严禁在原始 PCAP 所在目录自动创建或写入任何文件**；
  - 自动提取文件默认落盘到用户指定隔离目录，或系统临时目录下的会话级只读子目录（退出时提示是否清理），采用内容寻址命名（SHA-256）、剥离可执行扩展名，仅在用户显式确认后受控导出。
- **依赖安全基线**：规则引擎 `yara-x` 强制锁定 `>= 1.19.0`（基准 `1.25.0`），规避早期版本 `Rules::deserialize` 内存安全漏洞（`GHSA-2JX3-FF3V-J7JJ`），且仅加载受信任规则；默认不开启 `protoc` / `generate-module-docs` feature。
- **加密流量边界**：离线无密钥时无法直接解密 HTTPS/QUIC 载荷；支持导入 `--keylog`（NSS Key Log Format）或 PCAPNG Decryption Secrets Block（DSB），以及已知 WiFi 密码（`wpa-pwd`）联动解密；无密钥时聚焦元数据（SNI/ALPN/证书）、熵值、包长分布与时序行为评分；启用 ECH（RFC 9849）时 SNI 与 ALPN 不可见。

### 1.3 明确裁剪项（不做的范围）
1. 不做二进制静态分诊工具；
2. 不内置 CPU 模拟执行逆向引擎；
3. 不内置自定义脚本沙箱（`rhai`）；
4. 不引入重型 LSM 嵌入式数据库（`Fjall v3`）与 20GB 极端指标；
5. 不纯 Rust 手写 HTTP/3 + QUIC 解密与 SMB 全协议栈（交给可选 `tshark` 增强层）；
6. 不依赖外部 `hcxpcapngtool`（`.hc22000` 由纯 Rust 内核直接生成）。

---

## 2. 竞品与周边生态调研结论

| 参考项目 | 关系与定位 | 可借鉴的设计点 | 避坑 / 边界 |
|---|---|---|---|
| [LovelyHawk](https://github.com/LovelyTeams/LovelyHawk)（AGPL-3.0） | 上下游互补 | 单目录便携封装、`tshark`/`tcpdump` 预检诊断与清晰中文报错、双重 SHA-256 留证清单 | AGPL-3.0，禁止直接复制源码 |
| [LovelyMiscLab](https://github.com/LovelyTeams/LovelyMiscLab)（GPL-3.0） | 下游互补 | `artifact_store` 内容寻址产物管理；复杂隐写/密码题可将工件导出交给其深挖 | GPL-3.0，松耦合联动，不抄源码 |
| [TingLan（听澜）](https://github.com/xiao-xian-ok/TingLan)（MIT） | CTF + 蓝队 Python 工具 | 蓝牙/USB/CS 覆盖思路、Webshell 结合语法语义降误报、预留 MCP 给 AI 调用 | Python + `pyshark` 对大包性能受限 |
| [TrafficAnalyzer](https://github.com/RynezzZ/TrafficAnalyzer) | 应急响应 HTTP 桌面工作台 | **HTTP 路径树 + 一键隐藏全 404 路径**、**重点会话书签与批注**、WebSocket 还原 | 依赖外部 `cyberchef-server` 与 `tshark` |
| [Webshell_traffic_analysis_tool](https://github.com/Leeyuxun/Webshell_traffic_analysis_tool) | Webshell 与隧道专项 | **`suo5`（含嵌套隧道）、reGeorg、FRP/NPS/Chisel/SOCKS、Cobalt Strike** 与 SM4 | 专项工具，非通用流量工作台 |
| [PCAP Hunter](https://github.com/ninedter/pcap-hunter)（MIT） / [RITA](https://github.com/activecm/rita) | SOC 威胁狩猎与心跳周期 | 端点画像、C2 心跳周期、长连接排行、Strobe 扫描、隐私脱敏视图 | 依赖 Zeek/Docker |

---

## 3. 整体架构与技术选型

### 3.1 分层架构（Headless Core + 双二进制前端 + 双引擎解析）

```text
+-------------------------------------------------------------------+
|                      UI / CLI 交互层（双二进制）                    |
|  futilewire (无黑框 egui GUI)   |  futilewire-cli (原生控制台/管道) |
+-------------------------------------------------------------------+
|                  核心分析内核 (futilewire-core)                     |
|  - 5GB 紧凑流式索引 (定长主表 + 稀疏元数据) & 有界 TCP/UDP/IP 重组   |
|  - 双层 Wireshark 显示过滤引擎 (内置 Rust 解析器 + tshark -Y 兜底)  |
|  - 智能安全降噪 (静态资源/404 折叠 + 伪装异常强制豁免)               |
|  - 多层解码流水线 (自动递归 + 手动可编排 Decode Chain)               |
|  - Web 渗透剥壳归一化检测 & Webshell / 隧道识别解密                 |
|  - 端点画像 + 改进版心跳周期 + 离线攻击线 (Storyline)               |
|  - 多协议文件提取 + 魔数/图种夹带初筛 (infer + aho-corasick + yara-x)|
|  - CTF 专项 (SQL 盲注 / DNS & ICMP 隐蔽信道 / USB HID)              |
|  - 无线专项 (纯 Rust .hc22000 导出 + WiFi / BLE / btsnoop 解析)     |
+-------------------------------------------------------------------+
|                      底层双引擎解析层                               |
|  主引擎：纯 Rust (零依赖、高速)   |  增强桥接：可选本机 tshark       |
|  自研流式 PCAP/PCAPNG/btsnoop    |  版本探测 + -G fields 动态缓存    |
|  + L2–L4 解析 + httparse         |  -n/超时保护 + -T fields / -V    |
|  + tls-parser / x509-parser      |                                 |
+-------------------------------------------------------------------+
```

### 3.2 混合双引擎与 `tshark` 3.4 ～ 5.0+ 动态兼容策略
1. **默认纯 Rust 主引擎零依赖启动**：不依赖本机安装 Wireshark 即可完成 PCAP/PCAPNG/btsnoop 读取、有界 IP 分片与 TCP/UDP 流重组、HTTP/1.x（含 `chunked` 与 `gzip/deflate/br/zstd`）、DNS、ICMP、FTP、SMTP、TLS 握手元数据与证书、Web 渗透检测、Webshell 解密、多层解码、文件提取、纯 Rust `.hc22000` 生成、端点/心跳/攻击线与常用 Wireshark 过滤。
2. **可选 `tshark` 增强桥接**：按 **「用户设置手动路径 → `PATH` 检索 → OS 常见默认安装目录」** 探测（如 Windows 下 `<Wireshark 安装目录>\tshark.exe`、Linux `/usr/bin/tshark`）。探测成功后解锁 TLS `--keylog`/DSB 解密、WiFi 802.11（含 `wpa-pwd`）、蓝牙深度解析、USB HID/SMB/HTTP2–3 长尾协议与生僻过滤字段兜底。
3. **动态字段探测与跨版本映射（覆盖 3.4+ ～ 5.0.x）**：
   - 按 `(tshark_path, version)` 首次执行 `tshark -v` 与 `tshark -G fields`，缓存实际可用字段集合；
   - 关键字段候选回退表：

| 语义 | 优先字段（4.x / 5.x） | 回退字段（旧版） | 5.0.x 变化说明 |
|---|---|---|---|
| TLS SNI | `tls.handshake.extensions_server_name` | `ssl.handshake.extensions_server_name` | `ssl.*` 在 5.0 已移除 |
| WiFi SSID | `wlan.ssid` | `wlan_mgt.ssid` | `wlan_mgt.ssid` 在 5.0 已移除 |
| EAPOL Key Info | `wlan_rsna_eapol.keydes.key_info` | `eapol.keydes.key_info` | 5.0 使用 `wlan_rsna_eapol.*`（含 `.msgnr`） |
| 蓝牙 OBEX | `obex.opcode` / `obex.header.*` | `btobex.*` | `btobex.*` 在 5.0 已移除 |
| USB HID 数据 | `usbhid.data` | `usb.capdata` | 5.0 两者均存在 |
| QUIC SNI | `tls.handshake.extensions_server_name` | `quic.tls.handshake.extensions_server_name` | 5.0 `-G fields` 无 `quic.tls.*` |
| WiFi 解密开关 | `wlan.enable_decryption` | — | 5.0 默认为 `TRUE` |

   - 批量抽取统一优先 `-T fields -e <field>`，单包完整协议树展开时按需调用；
   - 未检测到 `tshark` 或版本 `< 3.4` 时优雅降级，核心引擎 100% 正常工作，绝不闪退。

### 3.3 关键 Crate 与技术栈选型

| 领域 | 推荐选型 | 基准版本 | 注意点 |
|---|---|---|---|
| 工程组织 | Rust Workspace | `rustc >= 1.96` | 4 个 crate：`core`、`tshark`、`gui`、`cli` |
| 抓包读取 | 纯 Rust 流式 PCAP/PCAPNG（含 DSB/SPB）+ `btsnoop` | 内置 | 零第三方读取依赖；单包硬上限 16 MB 防 OOM |
| 协议解析 | 内置 L2–L4 解析 / `httparse` / `tls-parser` / `x509-parser` | 内置 / `1.10.1` / `0.12.2` / `0.18.1` | 配合有界 IP 分片（缓存重组结果供流追踪/详情）与 TCP 生命周期流重组 |
| 规则与初筛 | `infer` / `aho-corasick` / `yara-x`（feature） | `0.22.0` / `1.1.5` / `1.25.0` | `yara-x >= 1.19.0`；禁开 `protoc` feature；M3 正式启用 |
| 解码与压缩 | `base64` / `hex` / `flate2` / `brotli` / `zstd` / `encoding_rs` | `0.23.1` / `0.4.3` / `1.1.11` / `9.1.6` / `0.14.5` / `0.8.44` | 覆盖 `gzip`/`deflate`/`br`/`zstd` 与 GBK 等编码 |
| 密码与哈希 | `aes` / `des` / `sm4` / `cbc` / `ecb` / `cipher` / `md-5` / `sha1` / `sha2` / `hmac` / `pbkdf2` | `0.9.4` / `0.9.0` / `0.6.0` / `0.2.1` / `0.2.1` / `0.5.2` / `0.11.0` / `0.11.0` / `0.11.3` / `0.13.0` / `0.13.0` | 多层解码、Webshell 与 WPA PMK/MIC 计算 |
| 桌面 GUI | `eframe` / `egui` / `egui_extras` | `0.38.1` | 默认 `wgpu`，支持 `FUTILEWIRE_RENDERER=glow` 及失败自动回退 OpenGL (`glow`) |
| 并发与 CLI | `crossbeam-channel` / `rayon` / `clap` / `serde` / `serde_json` / `regex` | `0.5.17` / `1.12.0` / `4.6.10` / `1.0.230` / `1.0.157` / `1.13.2` | 后台线程建索与检测，不阻塞 UI |

---

## 4. 六大核心支柱功能规格

### 支柱 1：5GB 轻量索引、默认边界阈值、双层过滤与安全降噪
- **紧凑 Index-Then-Slice 索引**：定长主包表（目标 **24–32 B/包**）+ 稀疏元数据表（仅对 HTTP/DNS/TLS/FTP/SMTP 等包挂接短字段索引）；详情/Hex/重组流按偏移 `seek` 现读，畸形帧容错计数不中断全局。
- **默认有界重组与提取阈值（可配置）**：

| 参数 | 默认值 | 超限行为 |
|---|---|---|
| 单包/块读取硬上限 | `16 MB` | 跳过并累计畸形计数，禁止分配超大 `Vec` |
| 单条 TCP 流内存重组上限 | `32 MB` | 截断并打 `truncated` 标记；文件类载荷支持流式直落隔离盘 |
| 全局流/提取内存池上限 | `512 MB` | 分片缓存（`min(max_global/4, 64 MB)`）、HTTP 事务与制品提取均受控并在超限时标 `truncated` |
| 单个 IP 分片重组窗口 | `16` 片 / `1 MB` / `30s` | 超限丢弃并累计畸形统计 |
| 单文件自动提取上限 | GUI `32 MB` / CLI `64 MB`（可配） | 超限截断并显式标记 `truncated = true`；导出默认 `<sha256>.<safe_ext>` |
| 自动递归解码最大深度 | `8` 层 | 限制膨胀倍率 `<= 100x` 与单步输出 `<= 16 MB` |

- **双层 Wireshark 显示过滤**：纯 Rust 高频字段毫秒级解析（含自动补全）+ 未覆盖字段自动走 `tshark -Y` 兜底。
- **智能安全降噪**：一键折叠静态资源、全 404 路径、自定义白名单；折叠前校验方法、真实魔数、尾随夹带与响应熵/大小异常，命中即强制豁免并标红置顶。
- **GUI 六大一级视图**：总览与线索 / 包与会话（含 HTTP 路径树与书签批注）/ 端点与心跳 / 攻击线 / 解码工作台 / 文件与专项（Artifacts / CTF / Wireless）。

### 支柱 2：Web 渗透全位置剥壳检测
- 先重组 `chunked` 并解压 `gzip / deflate / br / zstd`，覆盖 URI、Query、全部请求头、POST Body 与异常响应体（含 HTML 注释与伪造 404 隐藏回显）。
- 可控深度归一化剥壳（多重 URL、Unicode/HTML 实体、嵌套 Base64/Hex、SQL 内联注释与空白拆分），并列展示「原始形态 → 剥壳明文 → 命中规则」。
- 覆盖 SQLi、RCE/命令注入、SSTI、XSS、SSRF、XXE、LFI/路径穿越、文件上传、Java/PHP/Python 反序列化。

### 支柱 3：Webshell、代理隧道识别解密与多层解码链
- 覆盖一句话、菜刀、蚁剑、冰蝎（v2–v4，含默认与自定义密钥）、哥斯拉（行为包络 + 手填 key/pass）、魔改高熵 Webshell、`suo5`（含嵌套隧道）、`reGeorg`/`Neo-reGeorg`、`FRP`/`SOCKS`/`Chisel`、Cobalt Strike。
- 解码链支持自动递归（受深度/膨胀限额保护）与手动可编排流水线，支持预设保存与一键批量套用至整条会话。

### 支柱 4：端点画像、心跳周期与离线攻击线（Storyline）
- 端点综合失陷风险仪表盘（上下行字节比、扫描基数、404/500 比例、告警叠加）。
- 改进版 RITA 心跳周期检测（`MADM / Median` 归一化相对抖动率 + 多时间尺度分桶 + 脉冲散点图），同步识别超长连接、稀有 SNI 与非标端口协议错配。
- 因果时间序离线攻击线，支持双向跳转及 Markdown / JSON 报告导出。

### 支柱 5：多协议文件提取、图种初筛与 CTF 专项
- 覆盖 HTTP/1.x、FTP、SMTP、SMB（有 `tshark`）、OBEX 与 DNS/ICMP 重组片段；三步静态初筛：`infer` 真假类型校验 → `aho-corasick` 尾随夹带与第二层魔数扫描（支持虚拟子工件剥离）→ `yara-x` 规则扫描（M3 启用），全部内容寻址只读隔离落盘。
- CTF 专项：全局线索正则检索、SQL 布尔/时间盲注自动还原、DNS/ICMP 隐蔽信道重组、USB HID 键鼠还原与轨迹画布。

### 支柱 6：无线流量专项（WiFi 802.11 + 蓝牙 BLE / 经典蓝牙）
- WiFi：AP/客户端清单、隐藏 SSID 反推、同名多 BSSID 预警、Deauth 统计、**纯 Rust 导出 `.hc22000`（PMKID / EAPOL M1–M2）**、已知 `wpa-pwd` 经 `tshark` 解密回灌主分析流水线。
- 蓝牙：纯 Rust `btsnoop_hci.log` 读取；BLE ATT/GATT Handle 分组汇总、OBEX（`obex.*`）文件提取、RFCOMM/SPP 串口流、蓝牙 HID 与 BLE 广播包解析。

---

## 5. CLI 契约（`futilewire-cli`，与 GUI 共用内核）

```text
futilewire [FILE]                                             # 无黑框启动 GUI
futilewire-cli triage <FILE> [--json]                         # 快速输出总览与高危线索摘要
futilewire-cli storyline <FILE> [--format md|json] [-o OUT]   # 导出完整离线因果攻击线报告
futilewire-cli intel <FILE> [--beacons-only] [--limit 50] [--json]  # 端点风险、心跳周期与异常外联
futilewire-cli extract <FILE> -o <DIR> [--carve-polyglot] [--yara] [--yara-rules <FILE>]  # 批量提取并可选 YARA-X 扫描
futilewire-cli search <FILE> -r <REGEX> [--decoded]           # 跨协议及 URL/Base64/Hex 解码后文本全局正则检索（HTTP URL/头/正文 + 非 HTTP 流）
futilewire-cli decode [INPUT] [--chain ...] [--auto]          # 自动递归或手动链式多层解码（stdin 上限 64 MB）
futilewire-cli web-audit <FILE> [--limit 500] [--json]        # Web 全位置剥壳归一化与漏洞矩阵检测
futilewire-cli ctf <FILE> --mode sqli|icmp|dns|usb [--json]   # SQL 盲注 / ICMP & DNS 隐蔽信道 / USB HID 还原
# 预留：futilewire-cli mcp（本地只读 stdio MCP 服务）
```

---

## 6. 工程结构与脱敏规范

```text
futilewire/
├── Cargo.toml                  # Workspace 根配置
├── DESIGN.md                   # 工程内架构基线（本文件）
├── .gitignore                  # 忽略 target/、提取产物与 tests/local_samples/
├── crates/
│   ├── futilewire-core/        # 纯 Rust 无头引擎
│   ├── futilewire-tshark/      # tshark 探测、-G fields 动态缓存与桥接
│   ├── futilewire-gui/         # futilewire（egui 桌面端，windows_subsystem = "windows"）
│   └── futilewire-cli/         # futilewire-cli（原生控制台入口）
├── rules/                      # 内置默认规则集
└── tests/
    ├── synthetic/              # 可提交至 Git 的合成/脱敏回归样本
    └── local_samples/          # 本地私有验收样本（已 gitignore，禁止提交）
```

---

## 7. 五阶段路线与验收标准（M1a → M4）

| 阶段 | 核心交付物 | 验收标准（DoD） |
|---|---|---|
| **M1a** | Workspace 骨架（4 crate 双二进制）、紧凑索引 + 稀疏元数据、有界 IP/TCP/UDP 重组、`pcap-parser` + 轻量 `btsnoop` 读取、三栏 GUI（中文字体）、基础过滤、`tshark` 动态 `-G fields` 探测 | 流畅打开并过滤数百 MB–数 GB 样本且内存有界；无 `tshark` 零报错降级；4.x/5.x 字段探测准确 |
| **M1b** | HTTP 路径树（藏 404）、防伪装静态资源折叠、书签/批注、全局线索检索、HTTP/FTP/SMTP 文件提取 + `infer`/`aho-corasick` 图种初筛与只读隔离 | 隐藏全 404 且豁免伪装静态资源；准确检出伪造后缀与 JPG/PNG 夹带 ZIP/PHP 并安全隔离（不写入原包目录） |
| **M2a** | `zstd`/`encoding_rs`、自动递归 + 手动解码链（后台异步 + 限额控制）、Web 全位置剥壳归一化 + 10 类告警矩阵、SQL 盲注、DNS/ICMP 隐蔽信道、USB HID 分端点键鼠还原与抽稀轨迹画布 | 已完成并通过多轮审计修复与自动化回归测试（`decode` / `web-audit` / `ctf` CLI 与桌面工作台） |
| **M2b** | Webshell / 代理隧道识别解密（菜刀/蚁剑/冰蝎 v2–v4/哥斯拉/魔改高熵/`suo5`/`reGeorg`/FRP/SOCKS/Chisel/Cobalt Strike） | 已完成核心模块、CLI `webshell` 与 GUI 子标签页，完成第九次审计修复、回归测试及本地菜刀/蚁剑/冰蝎/魔改样本实测 |
| **M3** | 端点风险仪表盘、改进版心跳周期（相对抖动率 + 脉冲图）、扫描与异常外联、攻击线（双向跳转 + MD/JSON 导出）、启用 `yara-x` feature | 已完成核心模块 `intel.rs`/`yara_scan.rs`、`rules/default.yar`、CLI `intel`/`storyline`/`extract --yara`、GUI `端点与心跳`/`攻击线` 视图，以及第十~十三次审计全部修复与回归测试（含 256 KiB 心跳计数预筛、上限可注入测试、SNI 有界统计、`StorylineReport` 降级提示贯穿、core 常量单一来源导出、被动 FTP 真实 PCAP 端到端回归；取舍说明：常见端口水平扫描 `dsts >= 20 && small_ratio >= 0.7`，垂直扫描排除 `total_stream_bytes > 1024 && bytes_b2a > 0` 的双向大流量） |
| **M4** | WiFi 802.11（纯 Rust `.hc22000` + `wpa-pwd` 回灌）、蓝牙（BLE ATT / OBEX / RFCOMM / 广播 / `btsnoop`）、`futilewire-cli` 4 子命令、双平台发布构建与回归测试 | 无线样本准确导出 `.hc22000` 并解密回灌；BLE/OBEX 正常；双二进制便携可用且无 `tshark` 优雅降级 |

### M3 威胁情报关键上限与内存边界（单一来源：`crates/futilewire-core/src/intel.rs`）

| 常量 | 默认值 | 语义与截断行为 |
|---|---|---|
| `BEACON_FILTER_LEN` | `131_072` | 双哈希计数预筛表长度（`2 × 131_072 B = 256 KiB`），饱和 `u8`，零假阴性 |
| `BEACON_STREAM_MIN_SAMPLES` / `BEACON_PACKET_MIN_SAMPLES` | `4` / `6` | 流级/包级预筛与检测最低样本数 |
| `MAX_BEACON_STREAM_KEYS` | `131_072` | 心跳候选流键硬上限（**先到先得**），越界置位 `beacon_keys_truncated` |
| `MAX_BEACON_SAMPLES_PER_KEY` | `512` | 单流键样本数上限，越界置位 `beacon_samples_truncated` |
| `MAX_PACKET_FALLBACK_PACKETS` | `200_000` | 超过此包数跳过包级心跳回退并置位 `packet_fallback_skipped` |
| `MAX_TRACKED_SNIS` | `65_536` | 不同 SNI 统计哈希表硬上限（**先到先得**），越界置位 `sni_truncated` |
| `MAX_ENDPOINT_ROWS` / `MAX_BEACON_CANDIDATES` | `512` / `256` | 端点与心跳候选有界 Top-K 输出上限 |
| `MAX_SCAN_FINDINGS` / `MAX_LONG_CONNS` / `MAX_RARE_SNIS` / `MAX_PORT_MISMATCHES` | `128` | 异常列表有界 Top-K 输出上限（保留准确 `total_*`） |
| `MAX_STORYLINE_EVENTS` / `MAX_STORYLINE_CLUES` / `MAX_STORYLINE_TOP_LIST` | `1_000` / `60` / `15` | 攻击线事件、纳入线索与概览表 Top-N 上限 |
