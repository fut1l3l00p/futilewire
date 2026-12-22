# futilewire

面向 **CTF 流量取证** 与 **蓝队实战应急响应** 的原生离线网络流量分析工具（Rust + `egui`）。

- **双二进制形态**：
  - `futilewire`（GUI）：无黑框桌面工作台（LovelyMem 风格 + Wireshark 三栏 + 双维统计仪表盘；默认 `wgpu`，支持 `FUTILEWIRE_RENDERER=glow` 及失败自动回退 OpenGL）
  - `futilewire-cli`（CLI）：原生控制台入口，支持管道、重定向与 JSON 输出
- **核心引擎**：纯 Rust 零外部读取依赖启动（`futilewire-core`），内置流式 PCAP / PCAPNG（含 DSB / SPB）与 `btsnoop` 读取、32 字节定长索引 + 按需 `seek` 读取、有界 IP/TCP/UDP 重组（单包 16 MB 硬上限 / 512 MB 全局内存预算）、零 I/O 过滤快路径；可选桥接本机 `tshark`（3.4 ～ 5.0.x 动态 `-G fields` 探测，带 `-n` 与超时保护）解锁长尾协议过滤与 `-V` 协议树展开。

## 目录结构

```text
futilewire/
├── Cargo.toml                  # Workspace 根配置
├── DESIGN.md                   # 架构设计与阶段规划（v2）
├── LICENSE                     # MIT 许可证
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

# 运行单元测试与回归测试
cargo test --workspace

# 启动桌面 GUI（如遇 VM/远程桌面无 DX12/Vulkan，可设 FUTILEWIRE_RENDERER=glow）
.\target\release\futilewire.exe

# CLI 常用子命令
.\target\release\futilewire-cli.exe env
.\target\release\futilewire-cli.exe triage <path-to-capture.pcap>
.\target\release\futilewire-cli.exe filter <path-to-capture.pcap> "http"
.\target\release\futilewire-cli.exe extract <path-to-capture.pcap> -o <out-dir> [--carve-polyglot] [--preserve-name]
.\target\release\futilewire-cli.exe extract <path-to-capture.pcap> -o <out-dir> [--carve-polyglot] [--preserve-name] [--yara] [--yara-rules <file>]
.\target\release\futilewire-cli.exe search <path-to-capture.pcap> [-r "flag\\{[^}]+\\}"] [--decoded]
.\target\release\futilewire-cli.exe storyline <path-to-capture.pcap> [--format md|json] [-o <out-file>]
.\target\release\futilewire-cli.exe decode [input] [--chain url,b64,gzip] [--auto] [--max-depth 8] [--max-ratio 100] [--json]
.\target\release\futilewire-cli.exe web-audit <path-to-capture.pcap> [--limit 500] [--json]
.\target\release\futilewire-cli.exe ctf <path-to-capture.pcap> --mode sqli|icmp|dns|usb [--full] [-o <out-bin> [--index N]] [--json]
.\target\release\futilewire-cli.exe webshell <path-to-capture.pcap> [--key <pass-or-hex>]... [--no-defaults] [--tunnels-only] [--limit 200] [--json]
.\target\release\futilewire-cli.exe intel <path-to-capture.pcap> [--beacons-only] [--limit 50] [--json]
```

## 安全默认值

- 原始抓包文件全程只读打开，**严禁向抓包所在目录及其子目录自动写入文件**。
- `extract` 默认使用 `<sha256>.<safe_ext>` 安全命名落盘，避免直接落地 `.exe`/`.php`/`.js` 等危险后缀；如需保留原始文件名须显式传入 `--preserve-name` 或在 GUI 中勾选「保留原名」。
- 只读隔离区默认位于系统临时目录下的 `futilewire_quarantine`，写入采用临时文件 + 重命名 + 设只读（幂等校验 SHA-256）。

## 当前进度

- **M1a / M1b（已完成并完成审计修复）**：紧凑流式索引、有界分片/TCP 生命周期流重组、双层 Wireshark 过滤（零 I/O 快路径 + 裸协议名 `tshark` 兜底）、HTTP/FTP/SMTP 文件提取与图种/夹带初筛、HTTP 路径树、全局线索检索（`--decoded` 支持 URL/Base64/Hex，覆盖 HTTP URL/头/正文与非 HTTP 流有界正文）、书签与三主题桌面 GUI。
- **M2a（已完成并完成第七次审计修复）**：`zstd`/`encoding_rs` 支撑、多层解码工作台（17 种算子、6 组预设、自动递归与手动链、后台异步执行与限额控制、单步有界输出分配与跨抓包取消失效）、Web 全位置剥壳归一化与 10 类告警矩阵（含 `--`/`#` 注释剥离与 PostgreSQL `#>`/`#>>`/`#-`/按位异或保留、单层路径穿越、HTML 注释敏感线索与精准 multipart 去重）、CTF 专项（SQL 布尔/时间盲注、DNS 仅查询隐蔽信道与备选解码、ICMP 分向/多主机分离隐蔽信道与预算耗尽空候选过滤、USB HID 分端点键鼠还原与多端点交错抽稀轨迹画布）。
- **M2b（已完成并完成第九次审计修复与本地样本实测）**：纯 Rust 密码学依赖（`aes` / `des` / `sm4` / `ecb` / `cbc` / `cipher`），覆盖一句话/Dropper、菜刀（含 `\x01` 混淆、有序 `->|...|<-` 原始字节二进制/文本分隔与请求侧联合判定）、蚁剑（URL 编码/随机前缀 Base64 JSP `0xCAFEBABE`/字节安全十六进制包裹响应）、冰蝎（v2 候选头、v3/v4 AES-ECB/CBC/SM4-ECB/DES-ECB/强特征 XOR-16 及 JSON 信封解包；AES/SM4/DES 保留合法纯十六进制哈希明文）、哥斯拉（16-hex 包络 + AES-CBC/ECB/XOR-16 + gzip 截断标记 + JSON 特征）、魔改高熵 Webshell（含 `eval(base64_decode(strrev(urldecode(...))))` 自动脱壳），以及多信号代理隧道识别（`suo5`、`reGeorg`/`Neo-reGeorg`、`SOCKS4/5`、`FRP`、`Chisel`、`Cobalt Strike` 启发式）；支持 keep-alive 多命令保留、8/16 字节原始密钥与 16/32-hex 密钥（上限 64 个）；GUI `Webshell 与隧道` 子页支持“仅自定义密钥”、代际/取消重解密、扫描异常捕获、侧栏徽标汇总、200 行渲染限流与请求/响应一键送入解码台。
- **M3（已完成第十~十三次审计修复）**：端点风险仪表盘（上下行字节比、扫描基数、4xx/5xx 比例、告警叠加评分、Top-K 截断）、改进版 RITA 心跳周期检测（`MADM/Median` 相对抖动率 + 多时间尺度分桶 + 基础设施端口降权 + 广播/组播过滤 + `dir_b2a`/时间戳位图精确校验 + 256 KiB 计数预筛防噪声淘汰 + `MAX_BEACON_STREAM_KEYS = 131,072` 先到先得硬上限与拆分流键/样本截断标记 + GUI 脉冲散点图）、扫描（常见服务端口要求 ≥20 目标且小包/无响应占比 ≥0.7，垂直扫描排除双向大流量与被动 FTP 数据流 + 确定性全量计数与 Top-K）/长连接/有界稀有 SNI（`MAX_TRACKED_SNIS = 65,536`）/非标端口协议错配、因果时序离线攻击线（`storyline` 升级 + 携带全部检测降级标记并写入 Markdown/GUI/摘要 + core 常量单一来源驱动文案 + GUI 重解密/线索检索联动刷新 + 阶段筛选/双向跳包跳流/IPv4&IPv6 过滤 + 符号链接安全导出 MD/JSON）、可选 `yara-x` 1.25.0 feature（`--features yara`，零 `protoc`，单句柄有界读取防 TOCTOU + 一次编译批量扫描 + 纯字符串元数据 + 非法规则前置失败 + JSON 输出命中）。
- **当前版本：`v0.1.0`（M1a–M3 已完成并推送）**：涵盖紧凑索引、有界重组、双层过滤、文件提取与图种初筛、多层解码、Web 审计、CTF 专项、Webshell 与代理隧道识别解密、端点风险/改进版心跳/攻击线及可选 CLI `yara-x`。
- **后续版本规划（SemVer `0.X.Y`）**：
  - **`v0.1.x`**：稳定性修补与用户实机深度体验反馈的 Bug 修复；
  - **`v0.2.0`（无线专项版）**：WiFi 802.11（纯 Rust `.hc22000` + `wpa-pwd` 回灌、伪 AP/Deauth）、蓝牙 BLE/OBEX/RFCOMM/广播/`btsnoop`；
  - **`v0.3.0`（应急响应核心版）**：TLS `--keylog`/DSB 解密回灌、JA3/JA3S、认证/爆破与横向汇总、L2–L3 内网异常（ARP/DHCP/ICMP）、子 PCAP 导出、证据包固定（HTML/JSON/CSV/MD + `SHA256SUMS.txt`）与 `--redact`、ATT&CK 战术对齐、Artifact 内联预览、Webshell `--key-file`、GUI 接入可选 `yara-x`、防误关确认、便携 `data/`；
  - **`v0.3.x`**：WebSocket 帧重组、邮件正文/钓鱼视图、时间轴直方图与框选过滤、自定义降噪白名单；
  - **`v0.4.0`（生态联动与发布版）**：与外部取证/应急工具（如 Lovely 系列 / Volatility / EDR）的**松耦合 A/B/C 接口**（只读 IOC 导入、受控产物交接、可选快捷唤起）、`triage-dir` 批量分诊、`futilewire-cli mcp` 只读 MCP 服务、双平台便携包与 SBOM 发布；
  - **`v0.5.0+`（预留）**：ICS/OT 工控协议（Modbus / S7comm / IEC-104）。

完整设计与接口分界见 [DESIGN.md](DESIGN.md)。
