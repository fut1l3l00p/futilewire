# futilewire v0.3.0 工程企划（应急响应核心版）

> 基线版本：`v0.2.0`（提交 `547ffa4`）。本企划严格继承 [`DESIGN.md`](../DESIGN.md) 架构与安全红线，按用户确认的首批范围拆分为 `M1`（批次 A）、`M2`（批次 C）、`M3`（批次 D）、`M4`（批次 B 顺延）与 `M5`（收口发布）。

## 0. 文档元信息与状态

- **项目名称**：`futilewire`（MIT 开源协议，离线网络流量取证与应急响应工作台）
- **目标版本**：`v0.3.0`（首批覆盖批次 A / C / D；批次 B 列为 `M4` 顺延）
- **架构约束**：`futilewire-core`（无 UI 核心引擎）/ `futilewire-tshark`（可选增强）/ `futilewire-cli` / `futilewire-gui`
- **协作分工**：编码实现派发 `Gemini Helium (High)` 子代理；独立盲审采用 `Gemini Helium (Medium)` + `Gemini Neon (Medium)`（**`Neon (Medium)` 仅在第 1 轮与第 3 轮双审时使用**，第 2/4/5 轮仅用 `Helium (Medium)` 单审；后续若配置可用 DeepSeek API 可按需并入）；**严禁使用任何 GLM 模型**；所有经确认的 `P0–P3` 审计问题全修。
- **状态**：已批准开工（2026-12-25，首批推进 `M1` → `M2` → `M3`）。

## 1. 背景与目标

- `v0.2.0` 已交付 Wi-Fi 802.11、蓝牙/BLE `btsnoop` 专项分析、`tshark` 联动与 5 轮审计收口。
- `v0.3.0` 聚焦离线单包应急响应闭环：**解密回灌（TLS Key Log / DSB）→ 线索与指纹排查（JA3/JA3S、Webshell 提密、Artifact 内联预览、GUI YARA）→ ATT&CK 攻击线对齐 → 子 PCAP 与离线证据包一键固定（含脱敏导出）**。
- 完成后，分析人员可在无外网、不污染原始抓包目录的前提下，完成常见加密/明文流量研判并输出可复核、防篡改（`SHA256SUMS.txt`）的证据报告。

## 2. 范围与非目标

### 2.1 本期核心范围（首批：批次 A / C / D）
- **批次 A（`M1`）**：TLS `--keylog`（NSS Key Log Format）与 PCAPNG Decryption Secrets Block（DSB）经可选 `tshark` 解密回灌主分析流水线；纯 Rust JA3 / JA3S 指纹提取、索引展示与 CLI/GUI 查询。
- **批次 C（`M2`）**：过滤结果导出子 PCAP/PCAPNG；离线证据包一键固定（纯文本转义零外链 HTML + JSON + CSV + Markdown + `SHA256SUMS.txt`）；`--redact` 脱敏导出；`Storyline` 对齐 MITRE ATT&CK 战术/技术编号。
- **批次 D（`M3`）**：Artifact 内联预览（图片/文本/Hex/PE 节熵，只读有界）；Webshell `--key-file` 字典与上传包候选密钥提取；GUI 接入可选 `yara-x`（`>= 1.19.0`，默认无 `protoc`）；防误关确认、隔离区退出清理提示与便携同级 `data/` 目录；顺带加固 `write_quarantined_artifact` 在 Windows 下为 `hard_link` 优先消除 `rename` 窄 TOCTOU 窗口。

### 2.2 顺延范围（`M4`：批次 B）
- 认证/登录爆破与横向移动聚合（HTTP Basic/Bearer/JWT、FTP/SMTP/POP3/IMAP/Telnet/MySQL/Redis、可选 `tshark` NTLM/Kerberos/SMB2-3 & HTTP/2-QUIC 元数据）。
- L2–L3 内网异常检测（ARP 欺骗/网关 MAC 变化、Rogue DHCP、ICMP Redirect）。

### 2.3 明确非目标
- 不纯 Rust 手写 TLS 1.3 / QUIC / HTTP/3 解密器或 SMB 全协议栈（交给可选 `tshark`）。
- 不做在线抓包、主机采集、内存镜像解析、二进制静态反汇编或自定义脚本沙箱。
- 不引入重型嵌入式数据库（如 LSM），保持 Index-Then-Slice 流式有界内存模型。

## 3. 技术方案与模块映射

| 模块 | 涉及 crate / 文件 | 关键设计要点 |
| --- | --- | --- |
| TLS Key Log / DSB 回灌 | `futilewire-tshark/src/{bridge,discovery}.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/app.rs` | 仅在用户显式提供 `--keylog` 或检测到 PCAPNG DSB 时调用 `tshark`；密钥路径与配置通过私有 `0o700`/`0o600` 临时目录传递，不泄露到无关日志/参数；私有输出目录 + `TempDecryptDirGuard` RAII 清理；无 `tshark` 优雅降级。 |
| 纯 Rust JA3 / JA3S | `futilewire-core/src/{protocols,model,reader,filter}.rs`、`futilewire-gui/src/{overview,workbench}.rs` | 解析 TLS ClientHello/ServerHello（剔除 GREASE 值），按标准字段顺序生成 MD5 JA3/JA3S（仅指纹兼容，标注非安全校验用途）；接入过滤与总览聚合。 |
| 子 PCAP/PCAPNG 导出 | `futilewire-core/src/{reader,model}.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/app.rs` | 按当前命中帧索引流式切片写新文件（禁止覆盖既有文件、禁止写入原始抓包目录树）；保留原始 linktype、时间戳与有效元数据（含必要 IDB/SHB）。 |
| 证据包与 `--redact` | `futilewire-core/src/{intel,extract}.rs`（按需拆 `evidence.rs`）、`futilewire-cli/src/main.rs`、`futilewire-gui/src/workbench.rs` | 原子创建导出目录；HTML 严格全量转义、零外链、零内联脚本（CSP `default-src 'none'`）；CSV 防公式注入（`=`, `+`, `-`, `@`, `\t`, `\r` 前缀转义）；`SHA256SUMS.txt` 逐文件流式校验生成；`--redact` 统一脱敏 IP/域名/Token/Cookie/密钥/邮箱/用户名，保持关联 ID 一致。 |
| ATT&CK 映射 | `futilewire-core/src/intel.rs` | 给 `Storyline` 节点与告警规则挂载明确战术/技术编号（如 `T1190`/`T1505.003`/`T1071`/`T1041`/`T1046`/`T1110`），附置信度与命中依据。 |
| Artifact 内联预览 | `futilewire-core/src/extract.rs`（或 `preview.rs`）、`futilewire-gui/src/workbench.rs` | 只读有界读取：文本 UTF-8 安全截断与控制字符转义、Hex 分页、图片解码尺寸/像素硬上限、PE 节表与香农熵纯 Rust 只读解析（畸形 PE 容错不 panic）。 |
| Webshell 密钥增强 | `futilewire-core/src/webshell.rs`、`futilewire-cli/src/main.rs`、`futilewire-gui/src/analysis_ui.rs` | `--key-file` 严格限制文件大小/行数/UTF-8 容错；从已提取上传包文本中提取有限候选密钥（带去重与上限），防止爆炸式尝试。 |
| GUI 可选 `yara-x` | `futilewire-gui/Cargo.toml`、`futilewire-gui/src/workbench.rs`、`futilewire-core/src/yara_scan.rs` | 仅通过 `--features yara` 可选启用，保持 `yara-x >= 1.19.0`（默认 `1.25.0`，关闭默认特性，无 `protoc`）；复用受信任规则有界单句柄读取与超时/取消保护。 |
| 桌面安全与便携 `data/` | `futilewire-gui/src/{app,prefs}.rs`、`futilewire-core/src/extract.rs` | 扫描中/有未导出结果关闭窗口弹出确认；退出时检测到隔离区残留提示清理（不误删用户指定导出目录）；便携模式下自动识别可执行文件同级 `data/`（拒绝 symlink 且不位于抓包目录树）；加固 `write_quarantined_artifact` 为 `hard_link` 优先并保留 `ErrorKind::Unsupported` 降级。 |

## 4. 安全与开源合规红线

- **原始证据只读**：严禁自动在原抓包文件所在目录及其子目录创建或写入任何文件。
- **有界内存与流式处理**：保持 Index-Then-Slice，禁止将多 GB 载荷全量载入内存；对解密回灌、图片预览、PE 解析、候选密钥尝试、证据包写入均设定显式硬上限与可取消标志。
- **防覆盖与防路径穿越**：所有导出/证据包均通过安全路径校验（拒绝 symlink 与抓包目录树）、先写临时文件再原子落盘、默认不覆盖已有文件。
- **防注入与防泄漏**：HTML 全量转义零外链零脚本；CSV 防公式注入；终端与 UI 输出复用控制字符净化；密钥/密码不写入日志或报告（`--redact` 模式强制替换）。
- **依赖与隐私**：主依赖保持 MIT 兼容；`yara-x >= 1.19.0` 且无 `protoc`/`generate-module-docs`；严禁提交个人路径、本机代理、真实样本或 `AGENTS.md`。

## 5. 目录与兼容性约定

- CLI 新增参数保持向后兼容（不破坏既有 `v0.2.0` 命令与 `--json` 字段；新增字段仅做追加）。
- 导出子 PCAP/PCAPNG、证据包、`--keylog` 解密缓存均须遵守系统临时目录或用户显式指定安全目录规则。
- 文档、CLI 汇总与 GUI 界面保持中文优先；同步维护 `README.md`、`DESIGN.md` 与测试夹具（仅合成流量，严禁真实比赛或敏感抓包）。

## 6. 验证基线与构建命令

每个里程碑完成与收口前必须执行并通过以下基线校验：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p futilewire-core -p futilewire-cli --all-targets --features yara -- -D warnings
cargo test --workspace
cargo test -p futilewire-core -p futilewire-cli --features yara
```

如启用了 GUI `yara` 特性，追加校验：

```powershell
cargo clippy -p futilewire-gui --all-targets --features yara -- -D warnings
cargo test -p futilewire-gui --features yara
```

发布验收前追加执行：

```powershell
cargo build --release --workspace
```

## 7. 里程碑规划与验收清单

| ID | 里程碑 | 范围 | 依赖 | 验收要点 | 状态 |
| --- | --- | --- | --- | --- | --- |
| M1 | 批次 A：TLS 解密回灌与 JA3/JA3S | `tshark` `--keylog`/DSB 回灌（CLI+GUI）+ 纯 Rust JA3/JA3S 过滤与总览 | v0.2.0 | 合成 TLS 流量可解密回灌并生成一致 JA3/JA3S；无 `tshark` 优雅降级；零密钥泄漏 | 已完成 |
| M2 | 批次 C：子 PCAP、证据包与 ATT&CK | 子 PCAP/PCAPNG 导出、离线证据包（HTML/JSON/CSV/MD/`SHA256SUMS.txt`）+ `--redact`、`Storyline` ATT&CK 映射 | M1（可独立开发，联合验收） | 子 PCAP 可复读；HTML 零外链零 XSS；CSV 防公式注入；`--redact` 脱敏一致；拒绝覆盖与抓包目录写入 | 已完成 |
| M3 | 批次 D：预览、提密、GUI YARA 与桌面加固 | Artifact 内联预览、Webshell `--key-file`/上传包提密、GUI 可选 `yara-x`、防误关/隔离区清理提示/便携 `data/`、`write_quarantined_artifact` `hard_link` 加固 | M1–M2 | 畸形 PE/大图不 panic 且有界；字典上限生效；GUI `--features yara` 编译测试通过；退出与隔离提示正常 | 已完成 |
| M4 | 批次 B：认证爆破与内网异常 | 明文/Token/可选 `tshark` 认证与横向移动聚合 + ARP/DHCP/ICMP Redirect 异常 | M1–M3 | 合成暴力破解/横向/ARP/DHCP/ICMP 准确识别，零明文口令/令牌落盘，无 `tshark` 优雅降级 | 已完成 |
| M5 | `v0.3.0` 审计收口与发布 | 第 1/3 轮 `Helium (Medium)` + `Neon (Medium)` 双审，其余轮次 `Helium (Medium)` 单审（禁 GLM）、全修 `P0–P3`、`Cargo.toml` 升 `0.3.0`、`release-check`、便携同步、`tag/push` | M1–M4 | 全部 CI 命令 exit 0、审计闭环、无脱敏阻断、远端 `v0.3.0` tag 发布 | 进行中 |

### 可勾选验收清单
- [x] M1：提供 `--keylog` 文件与含 DSB 的合成 PCAPNG 时，可通过可选 `tshark` 解密回灌主分析流程，且无 `tshark` 时提示明确并正常降级至元数据模式
- [x] M1：纯 Rust 正确计算 TLS ClientHello/ServerHello 的 JA3/JA3S（剔除 GREASE），并在核心过滤器、CLI、GUI 总览中可检索展示
- [x] M1：密钥文件与临时配置严格限制权限并在结束/出错/取消时由 RAII 守卫清理，不向抓包目录写入且不泄露敏感内容到日志
- [x] M2：过滤结果支持流式导出子 PCAP/PCAPNG，保留原时间戳与 linktype，可被本工具与 `tshark` 正常读取，且拒绝覆盖既有文件或写入抓包目录
- [x] M2：离线证据包包含转义 HTML（零外链/零脚本）、JSON、CSV（防公式注入）、Markdown 与准确的 `SHA256SUMS.txt`；`--redact` 对敏感字段做一致性脱敏
- [x] M2：`Storyline` 报告与 GUI 视图输出 ATT&CK 战术/技术编号与命中依据
- [x] M3：Artifact 内联预览支持文本、Hex、受限尺寸图片与只读 PE 节熵（畸形输入容错不崩溃、无磁盘执行风险）
- [x] M3：Webshell 检测支持有界 `--key-file` 字典与从上传包提取候选密钥，命中率提升且不产生无界尝试
- [x] M3：GUI `--features yara` 接入 `yara-x`（无 `protoc`），规则扫描可取消且有界；防误关确认、隔离区退出清理提示与便携同级 `data/` 生效
- [x] M3：`write_quarantined_artifact` 在 Windows 下改为 `hard_link` 优先（仅 `ErrorKind::Unsupported` 回退 `rename`），消除窄 TOCTOU 窗口
- [x] M4：完成认证爆破/横向移动聚合（HTTP/FTP/SMTP/POP3/IMAP/Telnet/MySQL/Redis + 可选 `tshark` NTLM/Kerberos/SMB2-3/HTTP2-QUIC）与 L2–L3 内网异常（ARP 欺骗/Rogue DHCP/ICMP Redirect），零明文口令/令牌存储
- [ ] M5：完成第 1/3 轮 `Helium (Medium)` + `Neon (Medium)` 双审与必要复审（禁 GLM），全部确认 `P0–P3` 修复并通过全部 CI 命令、`release-check` 与便携同步后打 `v0.3.0` tag 并推送

## 8. 调度与审计策略

- **主控对话**：负责任务拆解、接口契约定义、进度追踪、验收把关与 Git 发布确认，保持主上下文精简，不直接批量读取/修改大文件。
- **编码实现**：派发上下文隔离的 **`Gemini Helium (High)`** 子代理逐里程碑/子任务实现，每次附明确文件边界、输入输出契约、安全红线与验证命令。
- **独立盲审**：每个里程碑及发布收口前，先向用户汇报范围/轮次/席位并经确认后，**第 1 轮与第 3 轮**派发全新无上下文 **`Gemini Helium (Medium)` + `Gemini Neon (Medium)`** 双审，**第 2/4/5 轮**派发 **`Gemini Helium (Medium)`** 单审（后续若配置可用 DeepSeek API 可按需并入；当前环境变量未设置 `DEEPSEEK_API_KEY` 且 OpenCode Go 无额度）。
- **硬禁令与收口原则**：严禁调用任何 GLM 模型；严禁复用旧审计上下文；所有经确认的 `P0–P3` 缺陷全修；每完成一个里程碑更新 `docs/PROGRESS.md`（已完成项压成一行）并本地提交。

## 9. 风险与应对

- **TLS 1.3 / ECH / `tshark` 版本差异**：以合成 TLS 1.2/1.3 + `--keylog` / DSB 测试夹具覆盖；按 `tshark -v` 动态探测参数并明确提示不可解密边界（如启用 ECH）。
- **证据包 XSS / CSV 注入 / 大包 OOM**：严格使用统一转义辅助函数、CSP `default-src 'none'` 与流式写入；单文件预览与图片解码设字节/分辨率硬上限。
- **Windows Defender 误报测试样本**：所有测试夹具使用良性合成字节（避免经典 webshell 特征串或真实恶意载荷），绝不关闭或修改安全软件设置。
- **`cargo-deny` 与跨平台差异**：新增依赖前核查 MIT 兼容性与 `deny.toml`；Windows/Unix 权限与原子落盘分支均需明确 `#[cfg]` 注释与针对性单测。

## 10. 开工提示词模板

```text
请按 docs/PLAN.md 与 docs/PROGRESS.md 启动 futilewire v0.3.0 的 <M1/M2/M3>：
1. 保持主上下文精简，编码实现派发 Gemini Helium (High) 子代理执行，独立盲审待汇报方案并经我确认后：第 1/3 轮派发 Gemini Helium (Medium) + Gemini Neon (Medium) 双审，第 2/4/5 轮派发 Gemini Helium (Medium) 单审（严禁 GLM）。
2. 严守原抓包只读、禁写抓包目录树、有界流式内存、防覆盖/防注入/防密钥泄漏与 MIT 依赖红线。
3. 完成后跑通第 6 章全部 CI 验证命令，同步便携产物并更新 docs/PROGRESS.md。
```
