# `futilewire` 架构设计基线（v2）

- **项目名称**：`futilewire`
- **规划日期**：2026-12-19
- **使用定位**：面向 **CTF 流量取证** 与 **蓝队实战应急响应** 的离线网络流量分析工具（实用性、稳定性与解题效率优先）

---

## 1. 核心定位与明确边界

### 1.1 产品定位
`futilewire` 是一款基于 **Rust + `egui`** 的原生离线网络流量分析工具（**双二进制：无黑框桌面 GUI + 原生控制台 CLI，共享无头内核**），定位为 **“面向 CTF 与蓝队实战的 Wireshark 优化版”**：

- 保留 Wireshark 的包列表、会话聚合、流追踪、Hex/文本对照与显示过滤习惯；
- 解决手工排查耗时、缺乏线索聚合的核心痛点：开包自动分诊、低信噪比安全降噪、Web 渗透全位置剥壳检测、Webshell 与代理隧道识别解密、多层解码流水线、端点/会话心跳周期与失陷画像、攻击线（Storyline）梳理、多协议文件提取（含图片藏木马/夹带初筛）、WiFi/蓝牙无线流量分析，以及工控 ICS/OT 与车联网 IoV/CAN 专项分析。

### 1.2 处理规模与核心约束
- **目标文件规模**：**几十 KB ～ 5GB** 离线 `.pcap` / `.pcapng`（及 Android 蓝牙 `.log` / `btsnoop_hci.log`）。
- **内存控制原则**：采用 **Index-Then-Slice（单遍流式建立紧凑偏移索引 + 按需 `seek` 读取原始包）** 模型，原始包载荷不常驻内存，5GB 文件保持可控内存占用与流畅交互。
- **绿色便携分发**：编译产物为 **2 个独立原生可执行文件**（Windows: `futilewire.exe` + `futilewire-cli.exe`；Linux: `futilewire` + `futilewire-cli`），无 Python / Docker / WebView / DLL / 外部服务依赖。
- **证据只读与提取隔离**：
  - 原始流量文件全程只读打开；
  - **严禁在原始 PCAP 所在目录自动创建或写入任何文件**；
  - 自动提取文件默认落盘到用户指定隔离目录，或系统临时目录下的只读隔离目录（`futilewire_quarantine`，退出自动清理提示已于 `v0.3.0` 落地），采用内容寻址命名（SHA-256）、剥离可执行扩展名，仅在用户显式确认后受控导出。
- **依赖安全基线**：规则引擎 `yara-x` 强制锁定 `>= 1.19.0`（基准 `1.25.0`），规避早期版本 `Rules::deserialize` 内存安全漏洞（`GHSA-2JX3-FF3V-J7JJ`），且仅加载受信任规则；默认不开启 `protoc` / `generate-module-docs` feature。
- **加密流量边界**：离线无密钥时无法直接解密 HTTPS/QUIC 载荷；已知 WiFi 密码（`wpa-pwd`）联动解密回灌已于 `v0.2.0` 落地（通过私有临时 `0o600` UAT 配置文件避免 argv 明文泄漏）；`--keylog`（NSS Key Log Format）与 PCAPNG Decryption Secrets Block（DSB）解密回灌已于 `v0.3.0` 落地（经可选 `tshark`）。无密钥时聚焦元数据（SNI/ALPN/证书/JA3/JA3S）、熵值、包长分布与时序行为评分；启用 ECH（RFC 9849）时 SNI 与 ALPN 不可见。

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
|  - 工控 ICS/OT (7 大协议只读解析 + ATT&CK for ICS 异常映射)         |
|  - 车联网 IoV/CAN (SocketCAN/CAN-FD + .dbc 波形 + UDS/DoIP/J1939)  |
+-------------------------------------------------------------------+
|                      底层双引擎解析层                               |
|  主引擎：纯 Rust (零依赖、高速)   |  增强桥接：可选本机 tshark       |
|  自研流式 PCAP/PCAPNG/btsnoop    |  版本探测 + -G fields 动态缓存    |
|  + L2–L4 解析 + httparse         |  -n/超时保护 + -T fields / -V    |
|  + tls-parser / x509-parser      |                                 |
+-------------------------------------------------------------------+
```

### 3.2 混合双引擎与 `tshark` 3.4 ～ 5.0+ 动态兼容策略
1. **默认纯 Rust 主引擎零依赖启动**：不依赖本机安装 Wireshark 即可完成 PCAP/PCAPNG/btsnoop 读取、有界 IP 分片与 TCP/UDP 流重组、HTTP/1.x（含 `chunked` 与 `gzip/deflate/br/zstd`）、DNS、ICMP、FTP、SMTP、TLS 握手元数据与证书、Web 渗透检测、Webshell 解密、多层解码、文件提取、纯 Rust `.hc22000` 生成、端点/心跳/攻击线、工控 ICS/OT（Modbus TCP / S7comm / IEC-104 / DNP3 / EtherNet/IP + CIP / BACnet/IP / OPC UA）、车联网 IoV/CAN（SocketCAN/CAN-FD、安全只读 `.dbc` 信号波形、ISO-TP + UDS、OBD-II、DoIP、SOME/IP + SD、SAE J1939）与常用 Wireshark 过滤（含 ICS/IoV 字段）。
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
| 协议解析 | 内置 L2–L4 解析 / `httparse` / `tls-parser` | 内置 / `1.10` / `0.12` | 配合有界 IP 分片（缓存重组结果供流追踪/详情）与 TCP 生命周期流重组 |
| 规则与初筛 | `infer` / `aho-corasick` / `yara-x`（feature） | `0.22` / `1.1` / `1.25` | `yara-x >= 1.19.0`；禁开 `protoc` feature；M3 正式启用 |
| 解码与压缩 | `base64` / `hex` / `flate2` / `brotli` / `zstd` / `encoding_rs` | `0.23` / `0.4` / `1.1` / `9.1` / `0.14` / `0.8` | 覆盖 `gzip`/`deflate`/`br`/`zstd` 与 GBK 等编码 |
| 密码与哈希 | `aes` / `des` / `sm4` / `cbc` / `ecb` / `cipher` / `md-5` / `sha2` | `0.9` / `0.9` / `0.6` / `0.2` / `0.2` / `0.5` / `0.11` / `0.11` | 多层解码、Webshell 解密与校验哈希 |
| 桌面 GUI | `eframe` / `egui` / `egui_extras` / `rfd` | `0.38` / `0.38` / `0.38` / `0.18` | 默认 `wgpu`，支持 `FUTILEWIRE_RENDERER=glow` 及失败自动回退 OpenGL (`glow`) |
| 并发与 CLI | `crossbeam-channel` / `clap` / `serde` / `serde_json` / `regex` | `0.5` / `4.6` / `1.0` / `1.0` / `1.13` | 后台线程建索与检测，不阻塞 UI |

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

- **双层 Wireshark 显示过滤**：纯 Rust 高频字段毫秒级解析（含 `ip`/`ipv6`/`frame`/`wlan`/`bthci`）+ 未覆盖字段自动走 `tshark -Y` 兜底；`!=` 对多值字段采用 Wireshark 3.6+ 的 `all_ne` 语义（与 3.4/3.5 旧 `any_ne` 语义存在差异）。
- **智能安全降噪**：一键折叠静态资源、全 404 路径、自定义白名单；折叠前校验方法、真实魔数、尾随夹带与响应熵/大小异常，命中即强制豁免并标红置顶。
- **GUI 十二个一级视图（`ActiveTab`）**：总览与统计 / 包与会话 / 流追踪 / 文件与线索（Artifacts / HTTP 路径树 / 线索 / 书签）/ 解码工作台 / 检测与专项（WebSocket / 邮件 / DNS 等）/ 端点与心跳 / 攻击线 / TLS / JA3 / 认证 / 内网 / 无线专项（WiFi 802.11 与蓝牙 / BLE）/ 工控 / 车联（工控 ICS/OT 与车联网 IoV/CAN，含离线 `.dbc` 波形视图）。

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
- 覆盖 HTTP/1.x、FTP、SMTP、OBEX 与 DNS/ICMP 重组片段（SMB 文件提取暂未实现；SMB2/3 元数据增强已于 `v0.3.0` 经可选 `tshark` 落地）；三步静态初筛：`infer` 真假类型校验 → `aho-corasick` 尾随夹带与第二层魔数扫描（支持虚拟子工件剥离）→ `yara-x` 规则扫描（可选 feature），全部内容寻址只读隔离落盘。
- CTF 专项：全局线索正则检索、SQL 布尔/时间盲注自动还原、DNS/ICMP 隐蔽信道重组、USB HID 键鼠还原与轨迹画布。

### 支柱 6：无线流量专项（WiFi 802.11 + 蓝牙 BLE / 经典蓝牙）
- WiFi：AP/客户端清单、隐藏 SSID 反推、同名多 BSSID 预警、Deauth 统计、**纯 Rust 导出 `.hc22000`（PMKID / EAPOL M1–M2）**、已知 `wpa-pwd` 经 `tshark` 解密回灌主分析流水线。
- 蓝牙：纯 Rust `btsnoop_hci.log` 读取；BLE ATT/GATT Handle 分组汇总、OBEX（`obex.*`）文件提取、RFCOMM/SPP 串口流、蓝牙 HID 与 BLE 广播包解析。

### 支柱 7：工控 ICS/OT 与车联网 IoV/CAN 专项（`v0.4.0`）
- **工控 ICS/OT（`futilewire-core::ics`）**：纯 Rust 解析 Modbus TCP (`502`)、S7comm (`102`)、IEC-104 (`2404`)、DNP3 (`20000`，含 CRC-16 校验)、EtherNet/IP + CIP (`44818`/`2222`)、BACnet/IP (`47808`)、OPC UA Binary (`4840`)；输出协议统计、设备画像、事件明细与 ATT&CK for ICS 高危异常（写操作、PLC Stop/控制、复位进程、重启、ReinitializeDevice、`SecurityPolicy#None` 等），所有流重组与列表设硬上限。
- **车联网 IoV/CAN（`futilewire-core::iov` + `dbc`）**：支持 SocketCAN `linktype 227` 经典 CAN / CAN-FD 与 SLL/SLL2 CAN 封装；`.dbc` 安全单句柄只读加载（拒 symlink/reparse、祖先真目录与句柄身份复核、4 MiB 上限）并解码 Intel/Motorola 物理波形（有界采样点）；解析 ISO-TP 有界重组、UDS (`0x27`/`0x34`/`0x36`/`0x10 0x02` 等异常)、OBD-II、DoIP (`13400`)、SOME/IP + SD (`30490`)、SAE J1939 (29-bit PGN 与 TP.CM/TP.DT 重组)，并检测 CAN 泛洪与周期抖动/注入。
- **全链路接入**：显示过滤 ICS/IoV 字段、Storyline/Evidence 与 `--redact`、CLI `ics` / `iov`（别名 `can`，UTF-8 安全直写）、GUI `工控 / 车联` 视图与 MCP 14 个只读工具（新增 `query_ics` / `query_iov`）。

---

## 5. CLI 契约（`futilewire-cli`，与 GUI 共用内核）

```text
futilewire [FILE]                                             # 无黑框启动 GUI
futilewire-cli env [--json]                                   # 检测本机环境与 tshark 可用状态
futilewire-cli filter <FILE> <EXPR> [--limit <N>] [--json]      # 执行 Wireshark 风格显示过滤（纯 Rust + tshark 兜底）
futilewire-cli triage <FILE> [--json]                         # 快速输出总览与高危线索摘要
futilewire-cli storyline <FILE> [--format md|json] [--with-m4] [--redact] [-o OUT]   # 导出完整离线因果攻击线报告（可选 M4 扩展与脱敏）
futilewire-cli intel <FILE> [--beacons-only] [--limit 50] [--json]  # 端点风险、心跳周期与异常外联
futilewire-cli extract <FILE> -o <DIR> [--carve-polyglot] [--preserve-name] [--yara] [--yara-rules <FILE>] [--json]  # 批量提取并可选 YARA-X 扫描（JSON 含 exported_path / skipped_reason）
futilewire-cli search <FILE> [-r <REGEX>] [--decoded] [--limit 100] [--json]  # 跨协议及解码后文本检索（省略 -r 时运行默认线索扫描）
futilewire-cli decode [INPUT] [--chain ...] [--auto]          # 自动递归或手动链式多层解码（stdin 上限 64 MB）
futilewire-cli web-audit <FILE> [--limit 200] [--json]        # Web 全位置剥壳归一化与漏洞矩阵检测
futilewire-cli ctf <FILE> --mode sqli|icmp|dns|usb [--full] [-o <OUT> [--index N]] [--json]   # SQL 盲注 / ICMP & DNS 隐蔽信道 / USB HID 还原
futilewire-cli webshell <FILE> [--key <pass-or-hex>]... [--key-file <DICT>] [--auto-keys] [--no-defaults] [--tunnels-only] [--limit 200] [--json]  # Webshell 与代理隧道识别解密
futilewire-cli wireless <FILE> [--mode wifi|bt|all] [--export-hc22000 <OUT>] [--extract-obex <DIR>] [--preserve-name] [--wpa-pwd <PASS[:SSID]>]... [--decrypted-out <PCAP>] [--tshark-enrich] [--json]  # WiFi / .hc22000 / wpa-pwd 回灌 / 蓝牙 BLE & OBEX（统一 1-based 帧号）
futilewire-cli tls <FILE> [--keylog <PATH>] [--tshark-decrypt] [--follow-stream <ID>] [--limit 100] [--json]  # 纯 Rust JA3/JA3S 与可选 tshark TLS 解密回灌
futilewire-cli export-pcap <FILE> -o <OUT> [--filter <EXPR> | --frames 1,3-5] [--limit <N>] [--json]  # 按过滤或帧号流式导出子 PCAP（默认剔除 DSB）
futilewire-cli evidence <FILE> -o <DIR> [--filter <EXPR>] [--redact] [--redact-config <JSON>] [--json]  # 一键离线证据包（HTML/JSON/CSV/MD + SHA256SUMS.txt）、派生过滤与可配置脱敏
futilewire-cli auth <FILE> [--tshark-enrich] [--limit 100] [--json]  # 认证爆破与内网横向移动线索（零明文口令/令牌存储）
futilewire-cli lan <FILE> [--limit 100] [--json]  # 纯 Rust L2–L3 内网异常（ARP 欺骗/Rogue DHCPv4-v6/ICMPv4-v6 Redirect，支持 SLL/SLL2）
futilewire-cli ics <FILE> [--limit 100] [-o <OUT>] [--json]  # 工控 ICS/OT 7 大协议分析（ATT&CK for ICS；-o 无 BOM UTF-8 安全直写）
futilewire-cli iov <FILE> [--dbc <DBC>] [--limit 100] [-o <OUT>] [--json]  # 车联网 IoV/CAN + .dbc 波形分析（可见别名 can；-o 无 BOM UTF-8 安全直写）
futilewire-cli websocket <FILE> [--limit 100] [--json]  # 纯 Rust RFC 6455 WebSocket 帧重组
futilewire-cli mail <FILE> [--limit 50] [--json]  # SMTP/POP3/IMAP 邮件正文/头提取与钓鱼特征初筛
futilewire-cli dns <FILE> [--limit 50] [--json]  # 深度 DNS 专项（NXDOMAIN 爆破/DGA/DoH-DoT/Fast-Flux）
futilewire-cli diff-pcap <BASELINE> <TARGET> [--limit 100] [--json]  # 只读双抓包基线对比
futilewire-cli merge-pcap <FILE1> <FILE2> ... -o <OUT> [--offset IDX=MS]... [--json]  # 多分片抓包时钟偏移流式合并为 PCAPNG
futilewire-cli ioc <FILE> --rules <PATH>... [--limit 200] [--json]  # 离线 IOC / Sigma-like / Suricata EVE 规则匹配（接口 A）
futilewire-cli handoff <FILE> -o <DIR> [--rules <PATH>...] [--redact] [--json]  # 受控交接包导出（接口 B）
futilewire-cli triage-dir <DIR> [--recursive] [--max-files N] [--timeout-per-file S] [--rules <PATH>...] [--format text|md|json] [-o <OUT>]  # 批量只读目录分诊
futilewire-cli mcp  # 本地只读 stdio JSON-RPC 2.0 / MCP 服务（14 个工具，含 query_ics/query_iov；零写盘、有界输出）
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
│   └── futilewire-cli/         # futilewire-cli（原生控制台入口；集成测试在 crates/futilewire-cli/tests/）
└── rules/                      # 内置默认规则集
# 私有验收样本与本地夹具放在 gitignore 之外（切勿提交至仓库）
```

---

## 7. 版本规划与验收标准（SemVer `0.1.0` → `0.4.0` / `0.5.0+`）

版本号规则：
- **`0.X.0`（次版本）**：一组完整的里程碑能力交付，验收通过后同步 `Cargo.toml` 的 `version` 并打 Git Tag（如 `v0.1.0`、`v0.2.0`）。
- **`0.X.Y`（修订号）**：Bug 修复、审计修复、小规则或单个小模块增补（如 `0.1.1`、`0.3.1`）。
- **本地工具目录同步**：每次版本更新或 Bug 修复验收后，将便携版双二进制（`futilewire.exe`、`futilewire-cli.exe`）与 `rules/`、`README.md`、`LICENSE` 同步至用户本机取证工具目录（不写入仓库硬编码路径）。

| 版本（阶段） | 核心交付物 | 验收标准（DoD） |
|---|---|---|
| **`v0.1.0`（M1a–M3，已交付）** | 紧凑索引 + 有界重组 + 双层过滤 + 文件提取/图种初筛 + 解码链 + Web 审计 + CTF 专项 + Webshell/隧道识别解密 + 端点风险/改进版心跳/攻击线 + 可选 CLI `yara-x` | 完成第十~十三次审计全部修复与回归测试（153/153 passed，MSRV 1.96 通过，零敏感信息）；M3 取舍：常见端口水平扫描 `dsts >= 20 && small_ratio >= 0.7`，垂直扫描排除 `total_stream_bytes > 1024 && bytes_b2a > 0` 的双向大流量 |
| **`v0.1.x`** | 稳定性与体验修补 | 用户实机深度体验反馈的 Bug 修复、小规则与交互调整 |
| **`v0.2.0`（无线专项版，已交付，`547ffa4`）** | WiFi 802.11（纯 Rust `.hc22000` + `wpa-pwd` 回灌、AP/客户端、隐藏 SSID、伪 AP 多 BSSID、Deauth 统计）、蓝牙（`btsnoop` v1 H1/H4/Monitor、标准 `linktype` `187/201/254` 解析与 `251` BLE LL 计数提示、BLE ADV / ATT Handle / RFCOMM / OBEX TX-RX 分离文件提取 / HID）、统一 1-based 帧号、`wireless` CLI、`无线专项` GUI、可取消索引、`extract --json` `exported_path`/`skipped_reason` | 合成无线/蓝牙测试通过；真实 `BlueTrace.pcapng`（21.5 MB / 34,746 帧）与 `tshark 5.0.0` 全指标一致并还原 `yuji.jpg`；无 `tshark` 优雅降级 |
| **`v0.3.0`（应急响应核心版，已交付，`c6b991b`）** | TLS `--keylog` / PCAPNG DSB 解密回灌（`tshark` 增强）、纯 Rust JA3/JA3S 指纹、认证/登录爆破与横向移动聚合（HTTP Basic/Bearer/JWT、FTP/SMTP/POP3/IMAP/Telnet/MySQL/Redis、可选 `tshark` NTLM/Kerberos/SMB2-3 & HTTP/2-QUIC 元数据）、L2–L3 内网异常（ARP 欺骗/网关 MAC 变化、Rogue DHCP、ICMP Redirect）、过滤结果导出子 PCAP/PCAPNG、证据包一键固定（离线纯文本转义 HTML + JSON + CSV + MD + `SHA256SUMS.txt`）+ `--redact` 脱敏导出、`Storyline` 对齐 ATT&CK 战术编号、Artifact 内联预览（图/文本/Hex/PE 节熵）、Webshell `--key-file` 字典与 `--auto-keys` 候选密钥提取、GUI 接入可选 `yara-x`、防误关确认、隔离区退出清理提示、便携同级 `data/` 目录 | 离线单包完成“解密回灌 → 排查 → ATT&CK 攻击线 → 证据固定”闭环；HTML 零外链/零 XSS；所有导出与隔离操作不触碰原始抓包目录 |
| **`v0.3.1`（CI 绿灯与体验修补，已交付，`ed090f5`）** | Rust `1.101` `clippy::needless_bool` 修复、`deny.toml` 字体许可白名单（`OFL-1.1` / `Ubuntu-font-1.0`）、`THIRD_PARTY_NOTICES.md`、CI 补 `futilewire-gui --features yara` 校验与测试、消除 `release-check` R6 误报、路线图重排 | 双平台 CI 与 `cargo-deny` 全绿；`cargo clippy`/`test`（含 GUI `yara`）与 Release 构建通过且 `--version` 为 `0.3.1` |
| **`v0.3.2`（Linux CI 跨平台修复，已交付，`55946fe`）** | 修复 `Redactor::redact_capture_path` 在 POSIX 下解析 Windows 反斜杠抓包路径 basename 失败的问题；为 `extract.rs` 3 个预建 `qdir` 的隔离区单测补齐 Unix `0o700` 权限 | Linux 与 Windows 双平台单测/Clippy（含 GUI `yara`）与 Release 构建全绿且 `--version` 为 `0.3.2` |
| **`v0.3.5`（应急专项 + 生态联动与 MCP 版，已交付，`8d32472`）** | 合并应急专项、生态联动/MCP 与底层改良：WebSocket 帧重组、邮件正文/头钓鱼视图（SMTP/POP3/IMAP）、深度 DNS 专项视图（NXDOMAIN 爆破/DGA 初筛/DoH-DoT 识别/Fast-Flux 抖动）、自定义降噪白名单规则；总览/攻击线时间轴直方图与框选时间窗过滤、有界拓扑关联图视图、`diff-pcap` 双抓包基线对比、`merge-pcap` 多分片抓包时钟偏移流式合并；离线 Sigma-like/Suricata EVE/CSV-JSON IOC 批量匹配器、松耦合外部接口 A/B/C、`triage-dir` 批量目录分诊；`futilewire-cli mcp` 只读 stdio MCP 服务；全部 10 项底层改良项（`storyline --with-m4 --redact`、可配置脱敏规则与含空格用户名脱敏、`evidence --filter` 派生裁剪、`lan_anomaly` SLL/SLL2 & DHCPv6/ICMPv6 Redirect、`auth_lateral` 有界乱序重组、`subpcap` 流式 `All` 选择器与 SPB 保留、WebP 预览、GUI YARA 磁盘回读、Windows keylog `(volume, file_index)` + 私有 DACL、真实合成 TLS 1.3 `keylog`/DSB & `tshark` 端到端实测）；双平台 GitHub Release 便携包发布（含带/不带 YARA 双变体、`SHA256SUMS.txt`、CycloneDX 1.5 `SBOM` 与字体完整许可文本）。（明确裁剪：不做 CTF 题解辅助报告） | 外部接口零强依赖、零硬编码路径、可独立运行；MCP 全程只读有界零写盘；双二进制便携发布附带 SHA-256、SBOM 与完整许可证清单 |
| **`v0.4.0`（工控 ICS/OT 与车联网 IoV/CAN 专项版，实现完成待统一 3 轮终审）** | 工控 ICS/OT 7 大协议（Modbus TCP / S7comm / IEC-104 / DNP3 含 CRC-16 / EtherNet/IP + CIP / BACnet/IP / OPC UA）纯 Rust 只读解析与 ATT&CK for ICS 异常检测；车联网 IoV/CAN（SocketCAN/CAN 2.0/CAN-FD `linktype 227` 与 SLL/SLL2 / 安全只读单句柄 `.dbc` 信号波形 / ISO-TP + UDS / OBD-II / DoIP / SOME/IP + SD / SAE J1939）；显示过滤、Storyline/Evidence `--redact`、CLI `ics`/`iov`(别名 `can`)、GUI `工控 / 车联` 视图（含离线波形图）与 MCP 14 只读工具（`query_ics`/`query_iov`）；并入 Linux/Windows CI、Release `--repo`、WinRM `/wsman` 降噪与 `-o` 无 BOM UTF-8 安全直写修复 | 本地 11 项校验基线（fmt/clippy/test/release 等）与 `cli_v040` 端到端集成测试通过；零新增外部依赖、有界流式解析；待用户确认后统一执行 3 轮独立盲审并零缺陷 PASS |
| **`v0.4.5`（VoIP 与物联网/特种无线专项版）** | VoIP / SIP / RTP 专项（SIP 信令摘要、通话会话还原、RTP 抖动/丢包统计与离线音频导出）；物联网与特种无线扩展（MQTT / CoAP / AMQP 主题树与未授权发布订阅审计，Zigbee / 802.15.4、LoRaWAN / NFC 离线 PCAP 只读解析）。（明确裁剪：不做 `.fwproj` 工作区快照） | 合成 VoIP 与 IoT/特种无线抓包回归测试通过；零外部强依赖、有界流式解析 |
| **`v0.5.0+`（预留）** | 待后续评估（如跨抓包会话关联、工控/车联网深度行为建模及后续选定的扩展方向） | 暂不排期，仅保留扩展位 |

### 7.1 与外部取证 / 应急工具（如 Lovely 系列）的接口分界

`futilewire`（MIT）聚焦**离线网络流量取证与应急响应**，不重复实现主机在线采集、内存镜像解析或磁盘恢复引擎；与外部工具仅通过**松耦合接口**协作，遵循以下硬性边界：

1. **许可与源码边界**：禁止复制或内嵌 AGPL/GPL 项目源码（如 `LovelyHawk`、`LovelyMiscLab` 等），仅参考公开的工作流与交互思路。
2. **依赖与分发边界**：不捆绑外部二进制、不将其设为必选依赖、不在源码中硬编码本机安装路径；外部路径仅支持用户手动配置或经 `PATH` 探测，缺失时零报错降级。
3. **数据与执行边界（A/B/C 接口，归属 `v0.3.5`）**：
   - **A · 入站（只读导入）**：通过统一、有界的只读 CSV/JSON IOC 与时间线 Schema（`ip` / `domain` / `sha256` / `process` / `pid` / `ts` / `source`）导入内存/主机侧发现（如 `LovelyMem` / `LovelyWinInspect` / Volatility / EDR），在 `futilewire` 的端点风险、提取文件与攻击线中标注交叉命中，不解析原始内存 dump 或注册表文件。
   - **B · 出站（受控交接）**：将已隔离的 Artifact、报告与 `SHA256SUMS.txt` 导出至用户指定的交接目录，供 `LovelyCarve` / `LovelyMiscLab` / 其他工具深挖。
   - **C · 可选快捷唤起**：用户自行在设置中填写外部程序路径（默认留空、未配置时隐藏或置灰），点击后须显式二次确认，使用独立参数数组传递交接目录或单文件路径（禁止拼接 Shell 字符串）。
4. **证据隔离红线**：任何交接或导入操作均不得向原始抓包文件所在目录及其子目录自动写入文件。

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
