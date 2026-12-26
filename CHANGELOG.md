# 更新日志（CHANGELOG）

本项目遵循语义化版本（SemVer `0.X.Y`）。本文件记录各版本实际已合入并验证的能力与修复。

## [0.3.2] - 2026-12-26

修复 `v0.3.1`（`ed090f5`）在 Linux CI（`ubuntu-latest`）捕获的两类跨平台单测失败：

- **脱敏抓包文件名跨平台解析（`evidence.rs`）**：`Redactor::redact_capture_path` 改为同时按 `/` 与 `\` 切分提取文件名（避免 POSIX 下将 `\` 视为普通字符导致 Windows 抓包路径 basename 漏脱敏），保留 `len >= 3` 过滤与最长优先去重。
- **隔离区测试目录权限（`extract.rs`）**：在 `quarantine_refuses_directory_target_without_touching_it`、`quarantine_refuses_symlink_target_without_touching_victim` 与 `quarantine_hard_link_refuses_overwrite_and_leaves_no_temp_file` 中，创建 `qdir` 后于 Unix 下设为 `0o700` 私有目录权限，满足 `write_quarantined_artifact` 的私有目录校验。

---

## [0.3.1] - 2026-12-26

CI 绿灯、许可合规补齐与路线图重排：

- **Clippy 修复（Rust `1.101.0`）**：修复 `futilewire-core` 中两处 `clippy::needless_bool`（`src/ctf.rs` `is_standard_ping_fill`、`src/webshell.rs` `is_normal_json_or_multipart`），直接返回布尔表达式；全仓扫描确认无其他同型位置。
- **许可与第三方声明**：在 `deny.toml` 的 `[licenses].allow` 中补充 `OFL-1.1` 与 `Ubuntu-font-1.0`（用于 `epaint_default_fonts 0.38.1` 默认字体），并新增 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)（保留原有全部许可白名单）。
- **CI 覆盖增强**：在 `.github/workflows/ci.yml` 的双平台 `check` 任务中新增 `cargo clippy --locked -p futilewire-gui --all-targets --features yara -- -D warnings` 与 `cargo test --locked -p futilewire-gui --features yara`。
- **文案与 hygiene**：调整 `crates/futilewire-cli/src/main.rs` 中 `--decrypted-out` 帮助文档措辞，消除 `release-check` R6 误报。
- **路线图重排**：基于 `v0.3.0`（`c6b991b`）重排 `DESIGN.md` 与 `README.md`——将原应急专项与生态联动/MCP 合并为 `v0.3.5`，将工控 ICS/OT 与车联网 IoV/CAN 前移至 `v0.4.0`，预留 `v0.5.0+`。

---

## [0.3.0] - 2026-12-25（`c6b991b`，已交付）

应急响应核心版，按 M1–M4 四个里程碑交付：

### M1 · TLS 解密回灌与 JA3/JA3S 指纹（`ce7b63f`）
- 纯 Rust TLS 握手元数据与 JA3 / JA3S 指纹统计、显示过滤字段支持及总览联动。
- 可选 `tshark` `--keylog`（NSS Key Log Format）与 PCAPNG Decryption Secrets Block（DSB）解密回灌，支持指定 TCP 流解密明文预览；拒绝位于抓包目录树内的 keylog 路径，无 `tshark` 时优雅降级。
- 新增 `futilewire-cli tls` 子命令与 GUI「TLS / JA3」一级视图。

### M2 · 子 PCAP 导出、离线证据包与 ATT&CK 映射（`031f463`）
- 纯 Rust 按显示过滤表达式或 1-based 帧号范围流式导出子 PCAP / PCAPNG / `btsnoop`（默认剔除 DSB 密钥块，禁止覆盖既有文件或写入抓包目录树）。
- 一键生成离线证据包（纯文本转义 HTML、JSON、CSV、Markdown 与 `SHA256SUMS.txt`），支持确定性 `--redact` 脱敏（IP/域名/邮箱/Auth/Cookie/JWT/密钥/抓包路径）。
- `Storyline` 攻击线对齐 ATT&CK 战术编号与映射展示。
- 新增 `futilewire-cli export-pcap`、`futilewire-cli evidence` 子命令及 GUI 导出入口。

### M3 · Artifact 内联预览、Webshell 提密、GUI YARA 与桌面加固（`f82a4e2`）
- 工作台「文件与线索」新增只读有界内联预览（文本 UTF-8 安全截断与控制字符转义、16 KiB 分页 Hex、受限尺寸/像素 PNG/JPEG/GIF/BMP 图片预览、纯 Rust PE32/PE32+ 节表与香农熵解析）。
- `webshell` CLI/GUI 新增有界 `--key-file` 字典加载（≤2 MiB、≤4096 条、拒绝符号链接）与 `--auto-keys`（从上传包文本提取 ≤256 条候选密钥）。
- `futilewire-gui` 接入可选 `--features yara`（`yara-x` 1.25.0，默认关闭，无 `protoc`），支持后台取消与代际隔离。
- 新增桌面防误关确认（后台任务/已打开抓包/临时隔离文件）、退出清理本次临时隔离文件提示、便携模式同级 `data/` 目录识别（拒绝符号链接与抓包目录树）以及 `write_quarantined_artifact` `hard_link` 优先防覆盖加固。

### M4 · 认证爆破与横向移动聚合、L2–L3 异常及 `tshark` 增强（`bd70b87`）
- 纯 Rust 认证事件提取、登录爆破/疑似失陷聚合与内网横向移动线索（`auth_lateral`，覆盖 HTTP Basic/Bearer/JWT、FTP/SMTP/POP3/IMAP/Telnet/MySQL/Redis；严禁存储明文口令/令牌/哈希）。
- 纯 Rust L2–L3 内网异常检测（`lan_anomaly`：ARP 欺骗/网关 MAC 变更/无偿 ARP 洪泛、Rogue DHCP、ICMP Redirect）。
- 可选 `tshark` `--tshark-enrich` 追加 NTLM / Kerberos / SMB2-3 / HTTP2-QUIC 元数据增强。
- `Storyline` 与离线证据包联动 M4 认证、横向与内网异常结果。
- 新增 `futilewire-cli auth`、`futilewire-cli lan` 子命令与 GUI「认证 / 内网」一级视图（至此 GUI 共 11 个一级视图）。

---

## [0.2.0] - 2026-12-25（`547ffa4`）

无线专项版与多层审计收口：

- **WiFi 802.11**：Radiotap 元数据与 FCS 剥离、AP/客户端清单、隐藏 SSID 反推、同名多 BSSID（伪 AP）预警、Deauth/Disassoc 统计、纯 Rust `.hc22000`（EAPOL M1–M2 / M2–M3 与 PMKID）导出、可选 `tshark` `wpa-pwd` 解密回灌（排他临时 UAT 配置避免 argv 明文泄漏）。
- **蓝牙 / BLE / 经典蓝牙**：支持 `btsnoop` v1（`1001`/`1002`/`2001`）与标准 `linktype` `187`/`201`/`254`（`251` BLE LL 计数提示）、LE 广播包解析、有界 L2CAP 分片重组、ATT/GATT Handle 汇总、RFCOMM/SPP（含 CRC-8 FCS）、OBEX PUT TX/RX 分离文件提取与 HID 报告。
- **契约与工程加固**：无线 DTO 统一 1-based 帧号；`extract --json` 新增 `exported_path`/`skipped_reason`；新增 `wireless` CLI 与 GUI「无线专项」视图、可取消索引、`.github/workflows/ci.yml` 与 `deny.toml` 许可/安全基线。

---

## [0.1.0] - 2026-12-21（`60f7a3a` / 基线 `0ab5105`）

首个完整里程碑基线（M1a–M3）：

- 紧凑流式索引（Index-Then-Slice）、有界 IP/TCP/UDP 重组、双层 Wireshark 显示过滤（纯 Rust 快路径 + 可选 `tshark -Y` 兜底）。
- HTTP/FTP/SMTP 文件提取与图种/尾随夹带初筛、HTTP 路径树、全局线索检索（含 `--decoded`）、书签与浅/深/樱花三主题 `egui` 桌面工作台。
- 多层解码工作台（17 种算子、自动递归与手动链）、Web 全位置剥壳归一化审计（10 类告警矩阵）、CTF 专项还原（SQL 盲注、DNS/ICMP 隐蔽信道、USB HID）。
- 纯 Rust Webshell（一句话、菜刀、蚁剑、冰蝎、哥斯拉、魔改）与代理隧道（`suo5`、`reGeorg`/Neo-reGeorg、`SOCKS4/5`、`FRP`、`Chisel`、`Cobalt Strike` 启发式）识别解密。
- 端点风险仪表盘、改进版 RITA 心跳周期检测、扫描/长连接/有界稀有 SNI/非标端口错配、因果时序离线攻击线（`storyline` MD/JSON）及可选 CLI `yara-x` 1.25.0 扫描。
