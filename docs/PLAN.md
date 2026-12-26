# futilewire v0.3.5 工程企划（应急专项 + 生态联动与 MCP 版）

> 基线版本：`v0.3.2`（提交 `55946fe`，4/4 CI 全绿，`RELEASE_CHECK=PASS`）。本企划严格继承 [`DESIGN.md`](../DESIGN.md) 架构与安全红线，拆分为 `M1`–`M5` 五个可独立验收的里程碑。

## 0. 文档元信息与状态

- **项目名称**：`futilewire`（MIT 开源协议，离线网络流量取证与应急响应工作台）
- **目标版本**：`v0.3.5`（应急专项 + 生态联动与只读 MCP + 底层改良 + 双平台便携包发布）
- **架构约束**：`futilewire-core`（无 UI 核心引擎）/ `futilewire-tshark`（可选增强）/ `futilewire-cli` / `futilewire-gui`
- **协作分工**：编码实现派发 `Gemini Helium (High)` 子代理；独立盲审采用 **`Gemini Helium (Medium)` + `Gemini Neon (Medium)`**（**`Neon (Medium)` 仅在第 1 轮与第 3 轮双审使用**，第 2/4/5 轮仅用 `Helium (Medium)` 单审）；**严禁使用任何 GLM 模型**；所有经确认的 `P0–P3` 审计问题全修。
- **状态**：进行中（`M1`–`M3` 已完成，`M4`+`M5` 合并一轮实现后统一终审收口）。

## 1. 背景与目标

- `v0.3.0`–`v0.3.2` 已落地单包应急响应核心闭环（TLS `--keylog`/DSB、JA3/JA3S、子 PCAP、离线证据包与 `--redact`、ATT&CK、认证横向、L2–L3 内网异常、Artifact 预览、GUI 可选 `yara-x`）并达成双平台 CI 与 `cargo-deny` 全绿。
- `v0.3.5` 将应急响应场景补齐为**多包、多维关联与外部生态联动工作台**：
  1. 补齐高频实战盲区（WebSocket 帧重组、邮件钓鱼视图、深度 DNS 专项、自定义降噪白名单）；
  2. 提供宏观时间轴框选、有界拓扑关联图与双包对比/多包合并能力；
  3. 打通松耦合外部接口 A/B/C、离线 IOC/Sigma-like/Suricata EVE 批量匹配与 `triage-dir` 批量目录分诊；
  4. 提供本地只读 stdio MCP 服务（`futilewire-cli mcp`）供 AI 安全分析工作流调用；
  5. 补齐 `v0.3.0` 审出的全部底层改良项，并建设双平台 GitHub Release 便携包与 `SBOM` 发布工程。

## 2. 范围与非目标

### 2.1 本期核心范围（`M1`–`M5`）
- **`M1`（应急专项与深度分析）**：WebSocket RFC 6455 帧重组、邮件正文/头钓鱼视图（SMTP/POP3/IMAP）、深度 DNS 专项视图（NXDOMAIN 爆破、DGA 初筛、DoH/DoT 识别、Fast-Flux 抖动）、自定义降噪白名单规则（带安全豁免）。
- **`M2`（时间轴、拓扑关联图与多包工具）**：总览/攻击线时间轴直方图与框选时间窗过滤、有界拓扑关联图视图（Host ↔ 协议 ↔ 域名/JA3/Artifact）、`diff-pcap` 双抓包基线对比、`merge-pcap` 多分片抓包流式合并（支持时钟偏移校准）。
- **`M3`（离线规则匹配、生态联动接口 A/B/C 与批量分诊）**：离线 Sigma-like / Suricata EVE / CSV-JSON IOC 批量匹配器、接口 A（只读入站 IOC/时间线交叉命中）、接口 B（受控 Artifact + `SHA256SUMS.txt` 交接导出）、接口 C（可选用户自配外部工具路径 + 二次确认 + 参数数组调用）、`triage-dir` 批量目录分诊。
- **`M4`（只读 stdio MCP 服务与底层改良）**：`futilewire-cli mcp` 只读 stdio MCP 服务，以及全部已批准底层改良项（`storyline --with-m4`、可配置脱敏规则与含空格用户名脱敏、`evidence --filter` 真正派生过滤、`lan_anomaly` SLL/SLL2 & DHCPv6/ICMPv6 Redirect、`auth_lateral` 有界乱序重组、`subpcap` 流式 `All` 选择器与 SPB 时间戳保留、WebP 预览、GUI YARA 磁盘回读、Windows keylog `(volume, file_index)` + DACL、真实合成 TLS 1.3 `keylog`/DSB & `tshark` 端到端实测）。
- **`M5`（发布工程与收口）**：双平台 GitHub Release 便携包工作流（标准版与 `--features yara` 双变体、`SHA256SUMS.txt`、`SBOM`、`OFL-1.1`/`Ubuntu-font-1.0` 完整许可文本）、版本升至 `0.3.5`、文档与 `CHANGELOG.md` 同步、发布审计收口、`release-check`、本机便携同步、打 Tag 推送与 CI 验证。

### 2.2 明确非目标（用户已裁定不做或顺延）
- **明确不做**：CTF 题解辅助报告导出、`.fwproj` 轻量可复现工作区快照。
- **顺延版本**：工控 ICS/OT 与车联网 IoV/CAN 归 `v0.4.0`；VoIP/SIP/RTP 与物联网/特种无线（MQTT/CoAP/AMQP、Zigbee/802.15.4、LoRaWAN/NFC）归 `v0.4.5`。
- **架构红线不变**：不做在线抓包、主机采集、内存镜像解析、自定义脚本沙箱或重型嵌入式数据库。

## 3. 技术方案与模块映射

| 模块 | 涉及 crate / 文件 | 关键设计要点 |
| --- | --- | --- |
| WebSocket 帧重组 | `futilewire-core/src/websocket.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/{analysis_ui,workbench}.rs` | 识别 HTTP `101 Switching Protocols` 升级流，纯 Rust 解析 RFC 6455 帧头/掩码/分片续传（Continuation），双向有序还原 Text/Binary/Control 帧；严格设定单消息上限、总消息上限与字节池上限，超限标 `truncated`。 |
| 邮件钓鱼视图 | `futilewire-core/src/mail.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/analysis_ui.rs` | 从 SMTP/POP3/IMAP 流抽取邮件头与 MIME 实体，解码 RFC 2047 标题与 Quoted-Printable/Base64 正文（有界膨胀保护），输出 `Received` 跳数链、`Authentication-Results`（SPF/DKIM/DMARC）、附件摘要与钓鱼风险信号（发件人/Reply-To/Return-Path 错配、punycode、IP URL、双扩展名/高危附件）；零明文凭据落盘。 |
| 深度 DNS 专项 | `futilewire-core/src/dns_deep.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/analysis_ui.rs` | 流式扫描 DNS 报文与 TLS/HTTP 元数据，聚合 NXDOMAIN 爆破（按源 IP/父域名）、DGA 初筛（香农熵 + 辅音/数字比 + 标签长启发式 + 白名单抑制）、DoH/DoT 识别（853 端口、已知 DoH SNI/IP、`/dns-query` 路径）、Fast-Flux（短 TTL + 多解析 IP 抖动）；全部哈希表与返回列表设硬上限。 |
| 自定义降噪白名单 | `futilewire-core/src/noise.rs`、`futilewire-gui/src/{prefs,app,workbench}.rs`、`futilewire-cli/src/main.rs` | 支持域名/后缀、IP/CIDR、URL 路径前缀、JA3 规则；支持从受限大小的 JSON 文件只读加载及 GUI 持久化至便携 `data/`；强制复用安全豁免逻辑（命中伪装魔数/尾随夹带/异常方法/高危告警/高熵异常响应时绝不隐藏）。 |
| 时间轴直方图与关联图 | `futilewire-core/src/graph.rs`、`futilewire-gui/src/{overview,intel_ui,graph_ui,app}.rs` | 自适应时间分桶（包/字节/告警）+ 鼠标框选时间窗联动过滤；有界拓扑图（硬上限节点 `<= 200` / 边 `<= 500`，Top-K 裁剪与截断提示），纯离线 `egui` 交互绘制（缩放/平移/高亮/双向跳转）。 |
| `diff-pcap` & `merge-pcap` | `futilewire-core/src/{diff_pcap,merge_pcap}.rs`、`futilewire-cli/src/main.rs` | `diff-pcap` 只读对比双包新增/消失端点、域名、JA3/JA3S、端口与告警增量；`merge-pcap` 用有界 k-way 最小堆流式合并多路 PCAP/PCAPNG 为标准 PCAPNG，支持每文件毫秒级 `--offset` 时钟偏移校准，保留各接口 LinkType，默认剔除 DSB，禁止写入输入抓包目录树与覆盖已有文件。 |
| 离线 IOC/Sigma/EVE 与接口 A/B/C | `futilewire-core/src/{ioc,handoff,triage_dir}.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/{prefs,workbench,intel_ui}.rs` | 接口 A：只读有界导入 CSV/JSON IOC、声明式简化 Sigma-like 规则与 Suricata EVE 告警，交叉标注端点/Artifact/攻击线；接口 B：原子导出交接包 + `SHA256SUMS.txt`；接口 C：用户自配外部工具路径（默认空且隐藏），唤起前强二次确认并用独立参数数组执行；`triage-dir` 只读目录扫描（拒绝 symlink、有界数量/超时）输出风险降序汇总。 |
| 只读 stdio MCP 服务 | `crates/futilewire-cli/src/mcp.rs`（及核心查询封装） | JSON-RPC 2.0 / MCP stdio 实现，严格只读工具集，所有输出强制有界条数/字节截断与可选脱敏，禁止写入磁盘或执行外部任意命令，单请求输入上限防 OOM。 |
| 底层改良批次 | `core/src/{intel,evidence,lan_anomaly,auth_lateral,subpcap,preview}.rs`、`tshark/src/bridge.rs`、`gui/src/{workbench,app}.rs` | 落地 `storyline --with-m4`、可配置脱敏与含空格用户名脱敏、`evidence --filter` 真正派生裁剪、`lan_anomaly` SLL/SLL2+DHCPv6/ICMPv6、`auth_lateral` 有界乱序重组、`subpcap` 流式 `All`+SPB 时间戳、WebP 预览（核查 MIT 许可）、GUI YARA 磁盘回读、Windows keylog `(volume, file_index)`+DACL、真实 TLS 1.3 + `tshark` 端到端测试。 |
| 发布工程 | `.github/workflows/release.yml`、`THIRD_PARTY_NOTICES.md`、`licenses/`、`CHANGELOG.md` | Windows/Linux 双平台自动打包（标准版 + YARA 版）、生成 `SHA256SUMS.txt` 与离线 `SBOM`、内置 `OFL-1.1` 与 `Ubuntu-font-1.0` 完整许可文本。 |

## 4. 安全与开源合规红线

- **原始证据只读**：严禁在任何原始抓包文件所在目录及其子目录自动创建或写入文件（含 `merge-pcap`、`triage-dir`、接口 A/B/C、MCP 服务）。
- **有界内存与防 DoS**：所有新增解析器（WebSocket、MIME/邮件、DNS 聚合、关联图、IOC/Sigma/EVE、MCP JSON-RPC、`merge-pcap` 缓冲、乱序 TCP 窗口）均须设显式硬上限并标注 `truncated`，严禁无界 `Vec`/`HashMap` 增长与递归爆炸。
- **防命令/公式/XSS 注入**：接口 C 严禁拼接 Shell 字符串；HTML/CSV/终端输出复用现有安全转义与控制字符净化；MCP 工具路径参数须做规范化与只读校验，绝不执行非只读操作。
- **依赖与许可红线**：新增任何 crate 或 feature（含 WebP 解码、`serde_yaml`/YAML 解析等）前必须核查 MIT/Apache-2.0 兼容性并通过 `cargo deny check licenses`；保持 `yara-x >= 1.19.0`（无 `protoc`）；严禁抄袭 GPL/AGPL 代码或硬编码个人本机路径/代理/样本。

## 5. 目录与兼容性约定

- CLI 既有命令与 `--json` 输出保持向后兼容，新增子命令：`websocket`、`mail`、`dns`、`diff-pcap`、`merge-pcap`、`ioc`、`triage-dir`、`mcp`；为 `storyline` 追加 `--with-m4`，为 `evidence` 追加可配置脱敏参数。
- 所有新增文档、CLI 摘要与 GUI 面板保持中文优先；全部测试使用纯合成良性测试夹具（避免触发安全软件误报）。

## 6. 验证基线与构建命令

每个里程碑完成与收口前必须执行并通过以下全部校验：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p futilewire-core -p futilewire-cli --all-targets --features yara -- -D warnings
cargo clippy -p futilewire-gui --all-targets --features yara -- -D warnings
cargo test --workspace
cargo test -p futilewire-core -p futilewire-cli --features yara
cargo test -p futilewire-gui --features yara
cargo deny check licenses
cargo deny check licenses --all-features
```

发布验收前追加执行：

```powershell
cargo build --release --workspace
cargo build --release -p futilewire-cli -p futilewire-gui --features yara
```

## 7. 里程碑规划与验收清单

| ID | 里程碑 | 范围 | 依赖 | 验收要点 | 状态 |
| --- | --- | --- | --- | --- | --- |
| M1 | 应急专项与深度分析 | WebSocket 帧重组、邮件钓鱼视图、深度 DNS 专项、自定义降噪白名单 | v0.3.2 | 合成 WS/SMTP-POP3-IMAP/DNS-DGA-DoH-FastFlux 准确还原与识别；降噪安全豁免不可绕过；CLI+GUI 联动可用 | 已完成 |
| M2 | 时间轴、关联图与多包工具 | 时间轴直方图与框选过滤、有界拓扑关联图、`diff-pcap`、`merge-pcap`（含时钟偏移） | M1 | 时间窗联动准确；关联图有界交互流畅；`diff-pcap` 增量准确；`merge-pcap` 输出标准 PCAPNG 且可被本工具复读、不写输入目录 | 已完成 |
| M3 | 离线规则匹配与生态联动 A/B/C | 离线 Sigma-like/Suricata EVE/CSV-JSON IOC 匹配、接口 A/B/C、`triage-dir` 批量分诊 | M1–M2 | IOC/Sigma/EVE 交叉命中正确且有界；接口 B 原子交接带 `SHA256SUMS.txt`；接口 C 默认隐藏+二次确认+参数数组；`triage-dir` 拒 symlink 且排序正确 | 已完成 |
| M4 | 只读 MCP 服务与底层改良 | `futilewire-cli mcp` 只读 stdio MCP + 全部 10 项底层改良 | M1–M3 | MCP 严格只读有界零写盘；10 项底层改良（含真实合成 TLS 1.3 + `tshark` 端到端测试、WebP、SLL/DHCPv6/ICMPv6、乱序重组、SPB、Windows `(volume, file_index)`+DACL 等）逐项实测通过 | 已完成 |
| M5 | 发布工程与 `v0.3.5` 收口 | 双平台 Release workflow（含标准/YARA 双变体、`SHA256SUMS.txt`、`SBOM`、字体许可文本）、升 `0.3.5`、全仓盲审、`release-check`、便携同步、Tag & Push | M1–M4 | 全 11 项校验与双 Release 构建 exit 0；3 轮独立盲审零缺陷 PASS；待用户确认后 commit / tag / push | 已完成 |

### 可勾选验收清单
- [x] M1：纯 Rust 解析 RFC 6455 WebSocket 帧（含掩码、分片重组、控制帧与有界截断），CLI `websocket` 与 GUI 面板正常展示
- [x] M1：纯 Rust 解析 SMTP/POP3/IMAP 邮件头、MIME 正文与附件摘要，准确识别钓鱼特征（发件人错配/认证失败/高危附件/punycode），零明文口令存储
- [x] M1：深度 DNS 视图覆盖 NXDOMAIN 爆破、DGA 初筛、DoH/DoT 识别与 Fast-Flux 多 IP 抖动，CLI `dns` 与 GUI 面板可用且严格有界
- [x] M1：自定义降噪白名单支持域名/IP-CIDR/路径/JA3 与 JSON 只读加载、GUI 便携持久化，异常报文强制豁免不隐藏
- [x] M2：总览/攻击线支持时间轴直方图与鼠标框选时间窗联动过滤及一键重置
- [x] M2：有界拓扑关联图视图（节点/边硬上限 + 截断提示）离线流畅渲染，支持缩放、拖拽、悬停高亮与双向跳转
- [x] M2：`diff-pcap` 准确输出双包基线对比（新增/消失端点、域名、JA3、端口与告警增量）
- [x] M2：`merge-pcap` 支持多包流式归并输出标准 PCAPNG 与 `--offset` 时钟偏移校准，默认剔除 DSB，拒绝覆盖与写入输入目录
- [x] M3：离线 IOC/Sigma-like/Suricata EVE 批量匹配器（接口 A）有界只读导入并在端点/Artifact/攻击线标注交叉命中
- [x] M3：接口 B 受控交接导出 Artifact + 报告 + `SHA256SUMS.txt`；接口 C 默认空隐藏、显式二次确认且仅用参数数组调用
- [x] M3：`triage-dir` 只读目录扫描（拒绝 symlink、有界上限）输出按风险降序的汇总表与 JSON/MD 报告
- [x] M4：`futilewire-cli mcp` 提供标准只读 stdio MCP 服务，全程零写盘、有界输出、支持脱敏模式
- [x] M4：完成全部 10 项底层改良并补齐对应单测/集成测试（含真实合成 TLS 1.3 + `tshark` 端到端测试）
- [x] M5：完成双平台 GitHub Release 工作流（含双变体、`SHA256SUMS.txt`、`SBOM`、字体完整许可文本）、`0.3.5` 版本收口、3 轮盲审零缺陷 PASS 与本机便携同步（待用户确认后 commit / tag / push）

## 8. 调度与审计策略

- **主控对话**：负责规划、契约定义、进度追踪、验收把关与 Git 发布确认，保持主上下文精简。
- **编码实现**：派发上下文隔离的 **`Gemini Helium (High)`** 子代理实现各里程碑与审计修复，附明确文件边界、安全红线与验证命令。
- **独立盲审**：每里程碑完成后：**第 1 轮与第 3 轮**派发全新无上下文 **`Gemini Helium (Medium)` + `Gemini Neon (Medium)`** 双审，**第 2/4/5 轮**派发 **`Gemini Helium (Medium)`** 单审；**严禁 GLM**；所有经确认的 `P0–P3` 缺陷全修；每里程碑收口更新 `docs/PROGRESS.md`（已完成项压成一行）并本地提交。

## 9. 风险与应对

- **新增依赖与 `cargo-deny` 门禁**：WebP 解码或 YAML/规则解析优先选择纯 Rust MIT/Apache-2.0 轻量 crate 或手写有界解析器，引入后立即执行 `cargo deny check licenses --all-features` 验证。
- **跨平台 CI（Rust `1.101+` / MSRV `1.96` / Linux POSIX）**：路径切分兼顾 `/` 与 `\`；Unix 临时目录权限显式设置 `0o700`；避免触发较新 Clippy lint（如 `needless_bool`、`manual_strip` 等）。
- **大包与畸形报文 OOM / Panic**：所有字符串切片使用安全 UTF-8 边界，所有映射/重组队列设硬上限并配畸形输入单测；全部合成测试载荷使用良性内容，避免安全软件误报。

## 10. 开工提示词模板

```text
请按 docs/PLAN.md 与 docs/PROGRESS.md 启动 futilewire v0.3.5 的 <M1/M2/M3/M4/M5>：
1. 保持主上下文精简，编码实现派发 Gemini Helium (High) 子代理，盲审第 1/3 轮派发 Gemini Helium (Medium) + Gemini Neon (Medium) 双审，第 2/4/5 轮派发 Gemini Helium (Medium) 单审（严禁 GLM），所有确认的 P0–P3 缺陷全修。
2. 严守原抓包只读、禁写抓包目录树、有界流式内存、防覆盖/防注入/防密钥泄漏与 MIT/cargo-deny 依赖红线。
3. 完成后跑通第 6 章全部校验命令，更新 docs/PROGRESS.md 并本地提交。
```
