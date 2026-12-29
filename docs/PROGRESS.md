# futilewire 进度

- 企划版本：v3（`v0.4.0`）

## 已完成版本
- `v0.3.0`（`c6b991b`）：应急响应核心闭环（TLS `--keylog`/DSB + JA3/JA3S、子 PCAP、离线证据包/`--redact` + ATT&CK、Artifact 预览、Webshell 提密、GUI `yara-x`、认证横向与 L2–L3 内网异常）。
- `v0.3.1`（`ed090f5`）& `v0.3.2`（`55946fe`）：双平台 CI / `cargo-deny` 许可修复与 Linux 跨平台回归。
- `v0.3.5`（`8d32472`）：WebSocket RFC 6455、邮件钓鱼视图、深度 DNS、自定义降噪白名单、时间轴直方图与框选、有界拓扑关联图、`diff-pcap`/`merge-pcap`、离线 IOC/Sigma/EVE 与接口 A/B/C、`triage-dir`、只读 stdio MCP（12 工具）、10 项底层改良与双平台 Release 发布工作流。

## 当前版本（`v0.4.0` 整版开发与四轮独立盲审全部收口）
- 已完成：3 处 CI/Release 跨平台修复 + 2 条实战反馈（WinRM `/wsman` 高熵降噪与 `storyline`/`ics`/`iov` `-o` 无 BOM UTF-8 安全直写）+ 工控 ICS/OT 7 大协议（Modbus/S7comm/IEC-104/DNP3/EtherNet-IP/BACnet/OPC UA）+ 车联网 IoV/CAN（SocketCAN/CAN-FD `linktype 227`、安全只读 `.dbc` 波形、ISO-TP+UDS、OBD-II、DoIP、SOME/IP+SD、SAE J1939）+ 过滤/Storyline/Evidence/CLI `ics`/`iov`(别名 `can`)/GUI `工控 / 车联`/MCP 14 只读工具全链路接入 + `cli_v040.rs` 端到端测试与 `0.4.0` 文档同步。
- 审计与校验：已完成 Round-1（Helium 14 项全修）、Round-2（Helium 11 项全修）、Round-3（9 片 DeepSeek 全仓 50+ 项全修）、Round-4（Neon 复审 2 项 P2 全修），全 11 项强制校验（510 workspace / 468 cli-yara / 16 gui-yara / 双 `--locked --release`）均 exit `0`；待用户明确确认后执行本机便携同步、`mark-fixed`、`git commit`、`release-check`、`git tag v0.4.0` 与 `git push`。
