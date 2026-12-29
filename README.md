# futilewire

面向 **CTF 流量取证** 与 **蓝队实战应急响应** 的原生离线网络流量分析工具（Rust + `egui`）。

- **双二进制形态**：
  - `futilewire`（GUI）：无黑框桌面工作台（LovelyMem 风格 + Wireshark 三栏 + 双维统计仪表盘；默认 `wgpu`，支持 `FUTILEWIRE_RENDERER=glow` 及失败自动回退 OpenGL）
  - `futilewire-cli`（CLI）：原生控制台入口，支持管道、重定向与 JSON 输出
- **核心引擎**：纯 Rust 零外部读取依赖启动（`futilewire-core`），内置流式 PCAP / PCAPNG（含 DSB / SPB）与 `btsnoop` 读取、32 字节定长索引 + 按需 `seek` 读取、有界 IP/TCP/UDP 重组（单包 16 MB 硬上限 / 512 MB 全局内存预算）、零 I/O 过滤快路径；新增纯 Rust 工控 ICS/OT 7 大协议与车联网 IoV/CAN（SocketCAN/CAN-FD、安全只读 `.dbc` 信号波形、ISO-TP/UDS、OBD-II、DoIP、SOME/IP+SD、SAE J1939）解析与异常检测；可选桥接本机 `tshark`（`>= 3.4` 动态 `-G fields` 探测，带 `-n` 与超时保护）解锁长尾协议过滤与 `-V` 协议树展开。
- **Linktype 与过滤兼容**：显式支持 `101`（RAW IP）、`228`（IPv4）、`229`（IPv6）、`113`/`276`（Linux SLL/SLL2）、`227`（SocketCAN CAN/CAN-FD）及无线/蓝牙 linktype，其他未知 `linktype` 计入 `malformed` / `unsupported_linktype_count`；`!=` 对多值字段采用 Wireshark 3.6+ 的 `all_ne` 语义（与 3.4/3.5 旧 `any_ne` 语义不同）。

## 目录结构

```text
futilewire/
├── Cargo.toml                  # Workspace 根配置
├── CHANGELOG.md                # 版本更新日志
├── DESIGN.md                   # 架构设计与阶段规划（v2）
├── LICENSE                     # MIT 许可证
├── THIRD_PARTY_NOTICES.md      # 第三方许可证说明（含默认字体与可选 yara-x）
├── deny.toml                   # cargo-deny 许可证与安全公告基线
├── .github/workflows/ci.yml    # Windows + Linux 双平台 CI 检查
└── crates/
    ├── futilewire-core/        # 纯 Rust 无头分析内核（含回归单测）
    ├── futilewire-tshark/      # tshark 路径探测、动态字段缓存与桥接
    ├── futilewire-gui/         # futilewire（egui 桌面端）
    └── futilewire-cli/         # futilewire-cli（原生控制台入口）
```

## 环境要求与快速启动

- Rust `>= 1.96`（推荐最新稳定版；`zstd` 经 `zstd-sys` 编译本地 C 代码，从源码构建需本机 C 编译器工具链）
- 可选：`tshark`（`>= 3.4`，支持 4.x / 5.x；未安装时自动优雅降级）

```powershell
# 构建全部成员（Release，默认不含可选 yara-x）
cargo build --release --workspace

# 可选：启用 YARA-X 静态规则扫描（yara-x 1.25.0，零 protoc）
cargo build --release -p futilewire-cli --features yara
cargo build --release -p futilewire-gui --features yara

# 运行单元测试与回归测试
cargo test --workspace

# 启动桌面 GUI（如遇 VM/远程桌面无 DX12/Vulkan，可设 FUTILEWIRE_RENDERER=glow）
.\target\release\futilewire.exe

# 编译构建与常用子命令
.\target\release\futilewire-cli.exe env [--json]
.\target\release\futilewire-cli.exe triage <path-to-capture.pcap> [--json]
.\target\release\futilewire-cli.exe filter <path-to-capture.pcap> "http" [--limit <N>] [--json]
.\target\release\futilewire-cli.exe extract <path-to-capture.pcap> -o <out-dir> [--carve-polyglot] [--preserve-name] [--yara] [--yara-rules <file>] [--json]
.\target\release\futilewire-cli.exe search <path-to-capture.pcap> [-r 'flag\{[^}]+\}'] [--decoded] [--limit <N>] [--json]
.\target\release\futilewire-cli.exe storyline <path-to-capture.pcap> [--format md|json] [--with-m4] [--redact] [-o <out-file>]
.\target\release\futilewire-cli.exe decode [input] [--chain url,b64,gzip] [--auto] [--max-depth 8] [--max-ratio 100] [--max-step-bytes 16777216] [--json]
.\target\release\futilewire-cli.exe web-audit <path-to-capture.pcap> [--limit 200] [--json]
.\target\release\futilewire-cli.exe ctf <path-to-capture.pcap> --mode sqli|icmp|dns|usb [--full] [-o <out-bin> [--index N]] [--json]
.\target\release\futilewire-cli.exe webshell <path-to-capture.pcap> [--key <pass-or-hex>]... [--key-file <dict>] [--auto-keys] [--no-defaults] [--tunnels-only] [--limit 200] [--json]
.\target\release\futilewire-cli.exe intel <path-to-capture.pcap> [--beacons-only] [--limit 50] [--json]
.\target\release\futilewire-cli.exe wireless <path-to-capture.pcap> [--mode wifi|bt|all] [--export-hc22000 <out>] [--extract-obex <dir>] [--preserve-name] [--wpa-pwd <pass[:ssid]>]... [--decrypted-out <pcap>] [--tshark-enrich] [--json]
.\target\release\futilewire-cli.exe tls <path-to-capture.pcapng> [--keylog <path>] [--tshark-decrypt] [--follow-stream <id>] [--limit 100] [--json]
.\target\release\futilewire-cli.exe export-pcap <path-to-capture.pcapng> -o <out-file> [--filter <expr> | --frames 1,3-5] [--limit <N>] [--json]
.\target\release\futilewire-cli.exe evidence <path-to-capture.pcapng> -o <out-dir> [--filter <expr>] [--redact] [--redact-config <json>] [--json]
.\target\release\futilewire-cli.exe auth <path-to-capture.pcap> [--tshark-enrich] [--limit 100] [--json]
.\target\release\futilewire-cli.exe lan <path-to-capture.pcap> [--limit 100] [--json]
.\target\release\futilewire-cli.exe ics <path-to-capture.pcap> [--limit 100] [-o <out-file>] [--json]
.\target\release\futilewire-cli.exe iov <path-to-capture.pcap> [--dbc <file.dbc>] [--limit 100] [-o <out-file>] [--json]
.\target\release\futilewire-cli.exe can <path-to-capture.pcap> [--dbc <file.dbc>] [--limit 100] [-o <out-file>] [--json]
.\target\release\futilewire-cli.exe websocket <path-to-capture.pcap> [--limit 100] [--json]
.\target\release\futilewire-cli.exe mail <path-to-capture.pcap> [--limit 50] [--json]
.\target\release\futilewire-cli.exe dns <path-to-capture.pcap> [--limit 50] [--json]
.\target\release\futilewire-cli.exe diff-pcap <baseline.pcap> <target.pcap> [--limit 100] [--json]
.\target\release\futilewire-cli.exe merge-pcap <file1> <file2> ... -o <out.pcapng> [--offset 2=+1500] [--json]
.\target\release\futilewire-cli.exe ioc <path-to-capture.pcap> --rules <rule-file>... [--limit 200] [--json]
.\target\release\futilewire-cli.exe handoff <path-to-capture.pcap> -o <out-dir> [--rules <rule-file>...] [--redact] [--json]
.\target\release\futilewire-cli.exe triage-dir <dir> [--recursive] [--max-files 128] [--timeout-per-file 60] [--rules <rule-file>...] [--format text|md|json] [-o <out>]
.\target\release\futilewire-cli.exe mcp   # 只读 stdio MCP 服务（14 个只读工具，含 query_ics / query_iov）
```

- **双变体便携发布**：`.github/workflows/release.yml` 在打 `v*.*.*` 标签时自动构建 Windows/Linux 标准版与 `--features yara` 便携压缩包，附带 `licenses/`、`THIRD_PARTY_NOTICES.md`、离线 CycloneDX 1.5 `SBOM` 与汇总 `SHA256SUMS.txt`。
- **桌面 GUI 视图（共 12 个一级视图）**：`总览与统计`、`包与会话`、`流追踪`、`文件与线索`、`解码工作台`、`检测与专项`（含 WebSocket / 邮件 / DNS 等面板）、`端点与心跳`、`攻击线`、`TLS / JA3`、`认证 / 内网`、`无线专项`、`工控 / 车联`（工控 ICS/OT 与车联网 IoV/CAN，含离线 `.dbc` 波形视图）；偏好与缓存支持便携模式同级 `data/` 目录识别（拒绝符号链接与抓包目录树）。

## 安全默认值

- 原始抓包文件全程只读打开，**严禁向抓包所在目录及其子目录自动写入文件**。
- `extract` 默认使用 `<sha256>.<safe_ext>` 安全命名落盘，避免直接落地 `.exe`/`.php`/`.js` 等危险后缀；如需保留原始文件名须显式传入 `--preserve-name` 或在工作台「提取文件」中勾选「保留原名」（无线专项 GUI 的 OBEX 快捷导出固定使用哈希安全命名，CLI 可传 `--preserve-name`）。
- 只读隔离区默认位于系统临时目录下的 `futilewire_quarantine`，写入采用临时文件 + 重命名 + 设只读（幂等校验 SHA-256）。

## 当前进度

- **M1a / M1b（已完成并完成审计修复）**：紧凑流式索引、有界分片/TCP 生命周期流重组、双层 Wireshark 过滤（零 I/O 快路径 + 裸协议名 `tshark` 兜底）、HTTP/FTP/SMTP 文件提取与图种/夹带初筛、HTTP 路径树、全局线索检索（`--decoded` 支持 URL/Base64/Hex，覆盖 HTTP URL/头/正文与非 HTTP 流有界正文）、书签与三主题桌面 GUI。
- **M2a（已完成并完成第七次审计修复）**：`zstd`/`encoding_rs` 支撑、多层解码工作台（17 种算子、6 组预设、自动递归与手动链、后台异步执行与限额控制、单步有界输出分配与跨抓包取消失效）、Web 全位置剥壳归一化与 10 类告警矩阵（含 `--`/`#` 注释剥离与 PostgreSQL `#>`/`#>>`/`#-`/按位异或保留、单层路径穿越、HTML 注释敏感线索与精准 multipart 去重）、CTF 专项（SQL 布尔/时间盲注、DNS 仅查询隐蔽信道与备选解码、ICMP 分向/多主机分离隐蔽信道与预算耗尽空候选过滤、USB HID 分端点键鼠还原与多端点交错抽稀轨迹画布）。
- **M2b（已完成并完成第九次审计修复与本地样本实测）**：纯 Rust 密码学依赖（`aes` / `des` / `sm4` / `ecb` / `cbc` / `cipher`），覆盖一句话/Dropper、菜刀（含 `\x01` 混淆、有序 `->|...|<-` 原始字节二进制/文本分隔与请求侧联合判定）、蚁剑（URL 编码/随机前缀 Base64 JSP `0xCAFEBABE`/字节安全十六进制包裹响应）、冰蝎（v2 候选头、v3/v4 AES-ECB/CBC/SM4-ECB/DES-ECB/强特征 XOR-16 及 JSON 信封解包；AES/SM4/DES 保留合法纯十六进制哈希明文）、哥斯拉（16-hex 包络 + AES-CBC/ECB/XOR-16 + gzip 截断标记 + JSON 特征）、魔改高熵 Webshell（含 `eval(base64_decode(strrev(urldecode(...))))` 自动脱壳），以及多信号代理隧道识别（`suo5`、`reGeorg`/`Neo-reGeorg`、`SOCKS4/5`、`FRP`、`Chisel`、`Cobalt Strike` 启发式）；支持 keep-alive 多命令保留、8/16 字节原始密钥与 16/32-hex 密钥（上限 64 个）；GUI `Webshell 与隧道` 子页支持“仅自定义密钥”、代际/取消重解密、扫描异常捕获、侧栏徽标汇总、200 行渲染限流与请求/响应一键送入解码台。
- **M3（已完成第十~十三次审计修复）**：端点风险仪表盘（上下行字节比、扫描基数、4xx/5xx 比例、告警叠加评分、Top-K 截断）、改进版 RITA 心跳周期检测（`MADM/Median` 相对抖动率 + 多时间尺度分桶 + 基础设施端口降权 + 广播/组播过滤 + `dir_b2a`/时间戳位图精确校验 + 256 KiB 计数预筛防噪声淘汰 + `MAX_BEACON_STREAM_KEYS = 131,072` 先到先得硬上限与拆分流键/样本截断标记 + GUI 脉冲散点图）、扫描（常见服务端口要求 ≥20 目标且小包/无响应占比 ≥0.7，垂直扫描排除双向大流量与被动 FTP 数据流 + 确定性全量计数与 Top-K）/长连接/有界稀有 SNI（`MAX_TRACKED_SNIS = 65,536`）/非标端口协议错配、因果时序离线攻击线（`storyline` 升级 + 携带全部检测降级标记并写入 Markdown/GUI/摘要 + core 常量单一来源驱动文案 + GUI 重解密/线索检索联动刷新 + 阶段筛选/双向跳包跳流/IPv4&IPv6 过滤 + 符号链接安全导出 MD/JSON）、可选 `yara-x` 1.25.0 feature（`--features yara`，零 `protoc`，单句柄有界读取防 TOCTOU + 一次编译批量扫描 + 纯字符串元数据 + 非法规则前置失败 + JSON 输出命中）。
- **`v0.1.0`（已交付，`60f7a3a` / 基线 `0ab5105`）**：包含 M1a–M3 全部核心能力（紧凑索引、有界重组、双层过滤、文件提取与图种初筛、多层解码链、Web 审计、CTF 专项、Webshell/隧道识别解密、端点风险/心跳周期/攻击线及可选 CLI `yara-x`）。
- **`v0.2.0`（无线专项版，已交付，`547ffa4`）**：在 `v0.1.0` 基础上完成纯 Rust WiFi 802.11 与蓝牙分析内核：
  - **WiFi 802.11**：Radiotap 元数据与 FCS 剥离、AP / 客户端清单、隐藏 SSID 反推、同名多 BSSID（伪 AP）预警、Deauth/Disassoc 统计、多轮 EAPOL M1–M2 / M2–M3 与 PMKID 纯 Rust `.hc22000` 导出（含全局预算与严格截断校验）、可选 `tshark` `wpa-pwd` 解密回灌主流水线（排他创建、失败自动清理、分离 `origin_capture_path`）；
  - **蓝牙 / BLE / 经典蓝牙**：按 tcpdump.org 标准支持 `linktype` `187`（H4；注意原始 H4 不含方向头，ACL 默认按单向处理，建议优先使用 `201`/`254`/`btsnoop`）/ `201`（H4+4B direction）/ `254`（Linux Monitor），对 `251`（BLE LL）目前仅累计包数并提示未深度解析；校验 `btsnoop` v1 及 `1001`/`1002`/`2001`（拒绝 `1003`/`1004`/未知类型）；支持 LE 广播包解析、有界 L2CAP 分片重组（含 `PB=0b11`）、ATT/GATT Handle 分组汇总、RFCOMM/SPP（含 2B 扩展长度与 TS 27.010 CRC-8 FCS 校验）、OBEX PUT 文件提取（TX/RX 状态分离、64 MiB 单文件 / 128 MiB 全局预算、图种风险初筛与安全隔离导出）及 Classic/BLE HID 报告；
  - **统一契约与前端/CLI**：无线 DTO 与 `wireless --json` 统一为 1-based 帧号；`extract --json` 新增 `exported_path` 与 `skipped_reason`；CLI 新增 `wireless` 子命令与交叉参数约束；GUI 新增 `无线专项` 一级视图（密码框掩码、分号分隔、渲染限流），并支持可取消索引。
- **`v0.3.0`（应急响应核心版，已交付，`c6b991b`）**：在 `v0.2.0` 基础上按 M1–M4 完成交付，详见 [CHANGELOG.md](CHANGELOG.md)：
  - **M1（`ce7b63f`）**：纯 Rust JA3/JA3S 指纹过滤与总览、可选 `tshark` TLS `--keylog` / PCAPNG DSB 解密回灌与指定流明文预览、CLI `tls` 子命令与 GUI `TLS / JA3` 视图；
  - **M2（`031f463`）**：按过滤/帧号范围流式导出子 PCAP/PCAPNG/`btsnoop`（默认剔除 DSB 密钥块）、一键离线证据包（纯文本转义 HTML/JSON/CSV/MD + `SHA256SUMS.txt`）与确定性 `--redact` 脱敏、`Storyline` 对齐 ATT&CK 战术编号、CLI `export-pcap` / `evidence` 子命令；
  - **M3（`f82a4e2`）**：工作台「文件与线索」只读有界内联预览（文本 UTF-8 安全截断与控制字符转义、16 KiB 分页 Hex、受限尺寸/像素 PNG/JPEG/GIF/BMP 图片预览、纯 Rust PE32/PE32+ 节表与香农熵解析）；`webshell` CLI/GUI 有界 `--key-file`（≤2 MiB、≤4096 条、拒绝符号链接）与 `--auto-keys`（≤256 条候选密钥）；GUI 可选 `--features yara` 接入 `yara-x`（默认关闭，无 `protoc`）；防误关确认、退出清理临时隔离文件提示、便携同级 `data/` 目录识别及 `write_quarantined_artifact` `hard_link` 优先防覆盖加固；
  - **M4（`bd70b87`）**：纯 Rust 认证事件/爆破/横向移动聚合（HTTP Basic/Bearer/JWT、FTP/SMTP/POP3/IMAP/Telnet/MySQL/Redis，严禁存储口令/令牌/哈希）、L2–L3 内网异常检测（ARP 欺骗/网关 MAC 变更/无偿 ARP 洪泛、Rogue DHCP、ICMP Redirect）、可选 `tshark` `--tshark-enrich` NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据增强、攻击线/证据包联动、CLI `auth` / `lan` 子命令与 GUI `认证 / 内网` 视图。
- **`v0.3.1`（CI 绿灯与体验修补，已交付，`ed090f5`）**：修复 Rust `1.101` `clippy::needless_bool`、`deny.toml` 补齐 `OFL-1.1` / `Ubuntu-font-1.0` 许可白名单、新增 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)、CI 补 `futilewire-gui --features yara` 检查与测试、调整 CLI 文档文案并重排后续路线图，详见 [CHANGELOG.md](CHANGELOG.md)。
- **`v0.3.5`（应急专项 + 生态联动与只读 MCP 版，已交付，`8d32472`）**：在 `v0.3.2` 基础上交付 WebSocket RFC 6455 帧重组、邮件钓鱼视图、深度 DNS 专项、自定义降噪白名单与安全豁免、时间轴直方图与框选过滤、有界拓扑关联图、`diff-pcap`/`merge-pcap`、离线 IOC/Sigma/EVE 匹配与接口 A/B/C、`triage-dir` 批量目录分诊、`futilewire-cli mcp` 只读 stdio MCP 服务（12 工具）、全部 10 项底层改良（含真实合成 TLS 1.3 + `tshark` 端到端测试、WebP 预览、SLL/SLL2+DHCPv6/ICMPv6、乱序 TCP 认证重组、SPB 保留、GUI YARA 磁盘回读、Windows keylog 句柄标识 + 私有 DACL、可配置脱敏与 `evidence --filter` 派生裁剪），以及双平台 Release 工作流（标准/YARA 双变体、CycloneDX 1.5 `SBOM`、`SHA256SUMS.txt`、`licenses/`），详见 [CHANGELOG.md](CHANGELOG.md)。
- **当前版本：`v0.4.0`（工控 ICS/OT 与车联网 IoV/CAN 专项版，整版开发完成，待统一 3 轮终审）**：
  - **工控 ICS/OT**：Modbus TCP / S7comm / IEC-104 / DNP3 (CRC-16) / EtherNet/IP + CIP / BACnet/IP / OPC UA 纯 Rust 只读解析与异常检测，映射 ATT&CK for ICS；
  - **车联网 IoV/CAN**：SocketCAN/CAN-FD（`linktype 227` 与 SLL/SLL2）、安全只读 `.dbc` 单句柄加载与 Intel/Motorola 信号波形、ISO-TP + UDS、OBD-II、DoIP、SOME/IP + SD、SAE J1939，以及总线/诊断异常检测；
  - **全链路集成**：显示过滤字段、Storyline / Evidence（含 `--redact`）、`futilewire-cli ics` / `iov`（别名 `can`，均支持 `-o` 无 BOM UTF-8 安全直写）、GUI `工控 / 车联` 一级视图（含离线 `.dbc` 波形图）与 MCP 14 个只读工具（新增 `query_ics` / `query_iov`）；
  - **跨平台与实战改良**：Linux Rust `1.101` Clippy、Windows CI SDDL `LA` 兼容、Release `--repo`、WinRM `/wsman` 高熵 Webshell 降噪、`storyline`/`ics`/`iov` `-o` 无 BOM UTF-8 安全直写，详见 [CHANGELOG.md](CHANGELOG.md)。
- **后续版本规划（SemVer `0.X.Y`）**：
  - **`v0.4.5`（VoIP 与物联网/特种无线专项版）**：VoIP/SIP/RTP 与 MQTT/CoAP/AMQP、Zigbee/802.15.4、LoRaWAN/NFC 等离线只读解析；
  - **`v0.5.0+`（预留）**：待后续评估（如跨抓包会话关联、工控/车联网深度行为建模等）。

完整设计与接口分界见 [DESIGN.md](DESIGN.md)，版本变更明细见 [CHANGELOG.md](CHANGELOG.md)。
