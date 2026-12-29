# futilewire v0.4.0 工程企划（工控 ICS/OT 与车联网 IoV/CAN 专项版）

> 基线版本：`v0.3.5`（提交 `8d32472`）。本企划严格继承 [`DESIGN.md`](../DESIGN.md) 架构与安全红线，采用**整版单轮全量开发 → 本地全项验收通过即暂停 → 用户确认后统一执行 3 轮独立盲审**的节奏（绝不拆分多里程碑反复审计，绝不擅自提交）。

## 0. 文档元信息与状态

- **项目名称**：`futilewire`（MIT 开源协议，离线网络流量取证与应急响应工作台）
- **目标版本**：`v0.4.0`（工控 ICS/OT 与车联网 IoV/CAN 纯 Rust 只读解析与异常检测 + 并入修复 `v0.3.5` 远程 CI/Release 红灯与 2 条本地实战反馈）
- **架构约束**：`futilewire-core`（无 UI 核心引擎）/ `futilewire-tshark`（可选增强）/ `futilewire-cli` / `futilewire-gui`；**零新增外部 Crate**（保持 MSRV `1.96` 与 `cargo-deny` 许可纯净）。
- **协作分工**：主控负责架构契约、企划、进度协调、GUI/验收把关与 Git 发布确认；后端与核心编码优先派发 `opencode-cli`（`opencode-go/deepseek-v4.1-flash`）或 `Gemini Helium (High)` 子代理；全部开发完成后经用户确认启动 3 轮独立盲审（绝不使用 GLM；经确认的 `P0–P3` 全部修复）。
- **状态**：整版开发完成，本地校验进行中，待用户确认后进入统一 3 轮独立盲审。

## 1. 背景与目标

1. **清零 `v0.3.5` 远程 CI / Release 跨平台遗留与实战反馈**：
   - 修复 Linux CI（Rust `1.101`）`handoff.rs` `dead_code` 与 `handoff.rs` / `merge_pcap.rs` / `triage_dir.rs` `clippy::needless_bool` 及 `futilewire-tshark/Cargo.toml` 未使用 `serde_json` 告警；
   - 修复 Windows CI runner（内置管理员 RID `-500`）下 `bridge::tests::windows_keylog_staging_verifies_file_id_and_applies_private_dacl` 的 SDDL 别名 `LA` 兼容；
   - 修复 `.github/workflows/release.yml` `publish` job 缺少 `--repo "${GITHUB_REPOSITORY}"` 导致 `gh release create` 失败的问题；
   - 落地实战反馈 ①：核实并强化 `storyline -o/--out`（及 `ics` / `iov`）直接安全写入 UTF-8 文件（避免 PowerShell 重定向生成 UTF-16LE）；
   - 落地实战反馈 ②：`webshell.rs` 对标准 WinRM `/wsman`（5985/5986，SPNEGO/Kerberos/CredSSP/Negotiate/SOAP）加密流量在高熵启发式分支降权豁免（保留已确认木马检出与 `auth_lateral` 横向追踪），避免大量误报淹没真实 C2。
2. **交付完整的纯 Rust 工控 ICS/OT 离线分析能力**：
   - 覆盖 7 大常见工控协议（Modbus TCP、S7comm、IEC-104、DNP3、EtherNet/IP + CIP、BACnet/IP、OPC UA），提供有界流式解析、控制/写操作/停机复位与明文策略异常检测、ATT&CK for ICS 映射。
3. **交付完整的纯 Rust 车联网 IoV/CAN + 可选 `.dbc` 波形离线分析能力**：
   - 覆盖 SocketCAN / CAN 2.0 / CAN-FD（`linktype 227` 及 Linux SLL/SLL2 CAN 封装）、有界非符号链接单句柄 `.dbc` 解析与 Intel/Motorola 信号物理值/波形解码、ISO-TP + UDS、OBD-II、DoIP、SOME/IP + SD、SAE J1939（29-bit PGN + BAM/TP 重组）与总线/诊断异常检测。
4. **打通全链路交互与生态**：
   - 统一接入显示过滤字段、Storyline / Evidence（含 `--redact` 脱敏）、`futilewire-cli ics` / `futilewire-cli iov`、GUI 新增 `工控 / 车联网` 视图（含离线 `.dbc` 信号波形图）与只读 `mcp` 工具（`query_ics` / `query_iov`）。

## 2. 范围与非目标

### 2.1 本期整版范围
- **前置修复与实战改良**：3 处 `v0.3.5` CI/Release 跨平台修复 + WinRM `/wsman` 高熵 Webshell 降噪 + `storyline`/`ics`/`iov` `-o/--out` 安全 UTF-8 直写。
- **工控 ICS/OT 引擎**：Modbus TCP (`502`)、S7comm (`102`)、IEC-104 (`2404`)、DNP3 (`20000` 含 CRC-16 DNP)、EtherNet/IP + CIP (`44818`/`2222`)、BACnet/IP (`47808`)、OPC UA Binary (`4840`) 纯 Rust 解析、异常检测与 ATT&CK for ICS 映射。
- **车联网 IoV/CAN + DBC 引擎**：SocketCAN / CAN 2.0 / CAN-FD (`linktype 227` 与 SLL/SLL2 CAN 封装)、安全单句柄 `.dbc` 加载与 Intel/Motorola 信号波形解码、ISO-TP + UDS、OBD-II、DoIP (`13400`)、SOME/IP + SD (`30490`)、SAE J1939 (29-bit PGN + BAM/TP 重组) 与总线/诊断异常检测。
- **全链路接入**：`filter.rs` 显示过滤、Storyline / Evidence（含 `--redact`）、`futilewire-cli ics` / `iov`（`can` 别名）、`mcp` 只读工具（`query_ics` / `query_iov`，总计 14 工具）、GUI `工控 / 车联网` 视图（含离线 `.dbc` 波形图）。

### 2.2 明确非目标
- 不做 VoIP/SIP/RTP 与 IoT/特种无线（MQTT/CoAP/AMQP、Zigbee/802.15.4、LoRaWAN/NFC）——归属 `v0.4.5`；
- 不做在线 CAN 接口/串口采集或向工控设备发包；
- 不引入任何新的第三方 Crate（零新增依赖，完全纯 Rust 实现）。

## 3. 技术方案与模块映射

| 模块 | 涉及 crate / 文件 | 关键设计要点 |
| --- | --- | --- |
| CI/Release & 实战修复 | `core/src/{handoff,merge_pcap,triage_dir,webshell}.rs`、`tshark/{Cargo.toml,src/bridge.rs}`、`.github/workflows/release.yml`、`cli/src/main.rs` | 修复 Linux `dead_code` 与 `clippy::needless_bool`、清理 `serde_json` 未使用依赖、兼容 Windows runner SDDL `LA` 别名、`release.yml` 补 `--repo "${GITHUB_REPOSITORY}"`、WinRM `/wsman` 高熵降噪、强化 `-o/--out` 安全 UTF-8 直写。 |
| 工控 ICS/OT 引擎 | `futilewire-core/src/ics/{mod,parsers,tests}.rs` | 流式读取 TCP/UDP 载荷与有界流重组，纯 Rust 解析 7 大工控协议（含 DNP3 CRC-16 反射校验与去 CRC 重组），硬上限防 OOM，输出设备清单、协议事件、高危异常与 ATT&CK for ICS 编号。 |
| 链路层与 `.dbc` 信号 | `futilewire-core/src/{model,protocols,reader,dbc}.rs` | 扩展 `linktype::CAN_SOCKETCAN = 227` 与 SLL/SLL2 CAN 解码；安全单句柄 `.dbc` 加载（拒 symlink/reparse、祖先真目录与句柄身份校验、4 MiB 上限），精确实现 Intel (`@1`) 与 Motorola (`@0`) 锯齿位序提取及有界物理波形采样。 |
| 车联网 IoV/CAN 引擎 | `futilewire-core/src/iov/{mod,parsers,tests}.rs` | SocketCAN/CAN-FD 帧统计与总线泛洪/周期抖动检测、ISO-TP 有界重组、UDS 服务与 `0x27`/`0x34`/`0x36`/`0x11` 异常、OBD-II PID、DoIP 桥接 UDS、SOME/IP + SD、SAE J1939 PGN 与 TP.CM/TP.DT 多包重组。 |
| 过滤 / Storyline / CLI / MCP / GUI | `core/src/{filter,intel,evidence}.rs`、`cli/src/{main,mcp}.rs`、`gui/src/{ics_iov_ui,app,main}.rs` | 扩展显示过滤字段；接入 Storyline/Evidence 脱敏；CLI `#[inline(never)]` `ics`/`iov` 子命令；MCP 新增 `query_ics`/`query_iov`；GUI 新增 `工控 / 车联网` 视图（含离线 `.dbc` 波形折线图与一键跳转）。 |

## 4. 安全与开源合规红线

- **原始证据只读**：严禁在原始抓包文件或 `.dbc` 文件所在目录自动创建/写入任何文件；`-o/--out` 拒绝写入抓包目录树与覆盖符号链接/重解析点。
- **`.dbc` 安全加载**：单句柄打开 + 祖先真目录校验 + 拒 symlink/reparse + 文件句柄身份复核（Unix `(dev, ino)` / Windows `GetFileInformationByHandle`）+ 4 MiB 硬上限。
- **有界内存与防 DoS**：所有 ICS 流、DNP3 重组、ISO-TP 通道、J1939 TP 会话、CAN ID 表、DBC 波形点、事件与异常列表均设显式常量上限并置 `truncated = true`。
- **依赖与隐私红线**：零新增外部 Crate；全部测试使用纯合成良性二进制帧夹具，严禁提交真实抓包或硬编码本机路径。

## 5. 目录与兼容性约定

- 保持现有 CLI 与 `--json` / MCP 12 工具向后兼容；`CaptureStats` 新增字段均标 `#[serde(default)]`。
- CLI 新增 `ics` 与 `iov`（别名 `can`）子命令，均支持 `--limit`、`--json`、`-o/--out`（UTF-8 直写）；MCP 扩展至 14 个只读工具。
- 中文优先：CLI 摘要、GUI 标签、异常告警与文档统一中文。

## 6. 验证基线与构建命令

整版开发收尾与发布前必须执行并通过以下全部 11 项校验：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p futilewire-core -p futilewire-cli --all-targets --features yara -- -D warnings
cargo clippy -p futilewire-gui --all-targets --features yara -- -D warnings
cargo test --workspace
cargo test -p futilewire-core -p futilewire-cli --features yara
cargo test -p futilewire-gui --features yara
cargo deny check licenses
cargo deny --all-features check licenses
cargo build --release --workspace
cargo build --release -p futilewire-cli -p futilewire-gui --features yara
```

## 7. 里程碑规划与验收清单（整版单里程碑，禁止拆段审计）

| ID | 里程碑 | 范围 | 依赖 | 验收要点 | 状态 |
| --- | --- | --- | --- | --- | --- |
| M1 | `v0.4.0` 整版交付（CI/实战修复 + 工控 ICS/OT + 车联网 IoV/CAN & DBC + 全链路接入） | 3 处 CI/Release 修复 + WinRM `/wsman` 降噪与 `-o` UTF-8 + 7 大工控协议 + 车联网 CAN/DBC 波形/ISO-TP/UDS/OBD-II/DoIP/SOME-IP/J1939 + 过滤/Storyline/Evidence/CLI/GUI/MCP + 合成测试与文档升 `0.4.0` | `v0.3.5` | 全 11 项本地校验 exit `0`，随后停下等待用户确认统一执行 3 轮独立盲审零缺陷 PASS | 已完成 |

### 可勾选验收清单
- [x] M1：修复 Linux Clippy 4 处报错、`futilewire-tshark` 未使用 `serde_json`、Windows CI SDDL `LA` 单测与 `release.yml` `--repo`
- [x] M1：修复 WinRM `/wsman`（5985/5986）高熵 Webshell 误报并补齐单测，确保 `storyline`/`ics`/`iov` 支持 `-o/--out` 安全 UTF-8 直写
- [x] M1：纯 Rust 实现 Modbus TCP / S7comm / IEC-104 / DNP3 (CRC-16) / EtherNet/IP+CIP / BACnet/IP / OPC UA 解析与异常检测
- [x] M1：纯 Rust 实现 SocketCAN/CAN-FD (`linktype 227`)、安全只读 `.dbc` (Intel/Motorola) 信号波形、ISO-TP+UDS、OBD-II、DoIP、SOME/IP+SD、SAE J1939 与异常检测
- [x] M1：接入 `filter.rs`、`Storyline`/`Evidence`（含 `--redact`）、`futilewire-cli ics/iov`、`mcp`（`query_ics`/`query_iov`）与 GUI `工控 / 车联网` 视图（含离线波形图）
- [x] M1：补齐纯合成单元测试与端到端 CLI/MCP 集成测试 `cli_v040.rs`，更新版本 `0.4.0` 与文档，并通过本地校验基线
- [x] M1：统一多轮独立盲审（Round-1 Helium / Round-2 Helium / Round-3 9 片 DeepSeek 全仓 / Round-4 Neon 复审）全部 P1–P3 缺陷全修收口，待用户确认受控发布（便携同步 / commit / tag `v0.4.0` / push）

## 8. 调度与审计策略

- **整版单轮开发**：内部按「修复 → ICS 内核 → IoV/DBC 内核 → 全链路 CLI/GUI/MCP → 集成测试与文档」顺序连续编码实现，**中间零审计、零提交**；全部开发完成且 11 项校验 exit `0` 后立即停止。
- **统一 3 轮盲审**：开发完成后先运行 `dual_audit.py inspect` 汇报 diff 规模，通过 `ask_question` 经用户确认模型席位后逐轮执行完整 **3 轮独立盲审**（绝不使用 GLM；经确认的 `P0–P3` 全部修复）。
- **受控发布**：3 轮盲审零缺陷 PASS 后，经用户明确确认再执行 `mark-fixed`、便携同步、`git commit`、`proj_flow.py release-check`、`git tag -a v0.4.0` 与 `git push`。

## 9. 风险与应对

- **跨平台 CI 差异（Rust `1.101` Linux Clippy & Windows Runner 权限）**：编码时避免 `#[cfg(windows)]` 后残余 `if ... { return true; } false` 模式及仅单平台使用的未标注函数；测试兼容 Windows `LA` SDDL 别名与 Unix/Windows 路径差异。
- **DBC 位序（Motorola `@0` 锯齿编号）与 DNP3 CRC-16 易错点**：严格按标准位映射与反射多项式 `0xA6BC` 实现，并在单测中用已知标准向量（跨字节、有符号负值、多块 DNP3 数据段）强校验。
- **大包内存与异常畸形帧**：所有重组器、映射表与采样序列强制上限 + 饱和算术，禁止对未校验长度做切片或无界分配。

## 10. 开工模板与文档联动

- 本企划经 `proj_flow.py plan-approve futilewire --skip-req-check` 归档至 `workplace/docs/futilewire-企划-v3.md`。
- 整版完成后同步更新 `Cargo.toml`（`0.4.0`）、`CHANGELOG.md`、`README.md`、`DESIGN.md`、`docs/PLAN.md` 与 `docs/PROGRESS.md`。
