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
# 构建全部成员（Release）
cargo build --release --workspace

# 运行单元测试与回归测试
cargo test --workspace

# 启动桌面 GUI（如遇 VM/远程桌面无 DX12/Vulkan，可设 FUTILEWIRE_RENDERER=glow）
.\target\release\futilewire.exe

# CLI 常用子命令
.\target\release\futilewire-cli.exe env
.\target\release\futilewire-cli.exe triage <path-to-capture.pcap>
.\target\release\futilewire-cli.exe filter <path-to-capture.pcap> "http"
.\target\release\futilewire-cli.exe extract <path-to-capture.pcap> -o <out-dir> [--carve-polyglot] [--preserve-name]
.\target\release\futilewire-cli.exe search <path-to-capture.pcap> [-r "flag\\{[^}]+\\}"] [--decoded]
.\target\release\futilewire-cli.exe storyline <path-to-capture.pcap> [--format md|json] [-o <out-file>]
.\target\release\futilewire-cli.exe decode [input] [--chain url,b64,gzip] [--auto] [--max-depth 8] [--max-ratio 100] [--json]
.\target\release\futilewire-cli.exe web-audit <path-to-capture.pcap> [--limit 500] [--json]
.\target\release\futilewire-cli.exe ctf <path-to-capture.pcap> --mode sqli|icmp|dns|usb [--full] [-o <out-bin> [--index N]] [--json]
.\target\release\futilewire-cli.exe webshell <path-to-capture.pcap> [--key <pass-or-hex>]... [--no-defaults] [--tunnels-only] [--limit 200] [--json]
```

## 安全默认值

- 原始抓包文件全程只读打开，**严禁向抓包所在目录及其子目录自动写入文件**。
- `extract` 默认使用 `<sha256>.<safe_ext>` 安全命名落盘，避免直接落地 `.exe`/`.php`/`.js` 等危险后缀；如需保留原始文件名须显式传入 `--preserve-name` 或在 GUI 中勾选「保留原名」。
- 只读隔离区默认位于系统临时目录下的 `futilewire_quarantine`，写入采用临时文件 + 重命名 + 设只读（幂等校验 SHA-256）。

## 当前进度

- **M1a / M1b（已完成并完成审计修复）**：紧凑流式索引、有界分片/TCP 生命周期流重组、双层 Wireshark 过滤（零 I/O 快路径 + 裸协议名 `tshark` 兜底）、HTTP/FTP/SMTP 文件提取与图种/夹带初筛、HTTP 路径树、全局线索检索（`--decoded` 支持 URL/Base64/Hex，覆盖 HTTP URL/头/正文与非 HTTP 流有界正文）、书签与三主题桌面 GUI；CLI `storyline` 当前为预览摘要占位（总览统计 + 默认线索）。
- **M2a（已完成并完成第七次审计修复）**：`zstd`/`encoding_rs` 支撑、多层解码工作台（17 种算子、6 组预设、自动递归与手动链、后台异步执行与限额控制、单步有界输出分配与跨抓包取消失效）、Web 全位置剥壳归一化与 10 类告警矩阵（含 `--`/`#` 注释剥离与 PostgreSQL `#>`/`#>>`/`#-`/按位异或保留、单层路径穿越、HTML 注释敏感线索与精准 multipart 去重）、CTF 专项（SQL 布尔/时间盲注、DNS 仅查询隐蔽信道与备选解码、ICMP 分向/多主机分离隐蔽信道与预算耗尽空候选过滤、USB HID 分端点键鼠还原与多端点交错抽稀轨迹画布）。
- **M2b（已完成并完成第九次审计修复与本地样本实测）**：纯 Rust 密码学依赖（`aes` / `des` / `sm4` / `ecb` / `cbc` / `cipher`），覆盖一句话/Dropper、菜刀（含 `\x01` 混淆、有序 `->|...|<-` 原始字节二进制/文本分隔与请求侧联合判定）、蚁剑（URL 编码/随机前缀 Base64 JSP `0xCAFEBABE`/字节安全十六进制包裹响应）、冰蝎（v2 候选头、v3/v4 AES-ECB/CBC/SM4-ECB/DES-ECB/强特征 XOR-16 及 JSON 信封解包；AES/SM4/DES 保留合法纯十六进制哈希明文）、哥斯拉（16-hex 包络 + AES-CBC/ECB/XOR-16 + gzip 截断标记 + JSON 特征）、魔改高熵 Webshell（含 `eval(base64_decode(strrev(urldecode(...))))` 自动脱壳），以及多信号代理隧道识别（`suo5`、`reGeorg`/`Neo-reGeorg`、`SOCKS4/5`、`FRP`、`Chisel`、`Cobalt Strike` 启发式）；支持 keep-alive 多命令保留、8/16 字节原始密钥与 16/32-hex 密钥（上限 64 个）；GUI `Webshell 与隧道` 子页支持“仅自定义密钥”、代际/取消重解密、扫描异常捕获、侧栏徽标汇总、200 行渲染限流与请求/响应一键送入解码台。
- **M3 → M4（规划中）**：端点风险仪表盘、改进版心跳周期、完整因果攻击线 / `yara-x` / WiFi & 蓝牙专项。

完整设计与阶段规划见 [DESIGN.md](DESIGN.md)。
