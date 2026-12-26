# futilewire 进度

- 企划版本：v2（`v0.3.5`）

## 已完成版本 / 里程碑
- `v0.3.0`（`M1`–`M5`，`c6b991b`）：TLS `--keylog`/DSB + JA3/JA3S、子 PCAP + 离线证据包/`--redact` + ATT&CK、Artifact 预览 + Webshell 提密 + GUI `yara-x` + 防误关/隔离清理/便携 `data/`、认证爆破/横向移动 + L2–L3 内网异常、收口发布全部完成。
- `v0.3.1`（`ed090f5`）& `v0.3.2`（`55946fe`）：修复 Rust `1.101` Clippy、`deny.toml` 字体许可（`OFL-1.1`/`Ubuntu-font-1.0`）与 `THIRD_PARTY_NOTICES.md`、CI 补 GUI `--features yara`、修复 Linux CI 路径脱敏与 Unix `0o700` 单测，达成 4/4 CI 全绿与 `RELEASE_CHECK=PASS`。
- `v0.3.5 M1`（应急专项与深度分析：WebSocket RFC 6455 帧重组 + SMTP/POP3/IMAP 邮件钓鱼视图 + 深度 DNS 专项 + 自定义降噪白名单与安全豁免）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2/4 单审零缺陷（PASS）收口，全 9 项校验 exit `0`（346 workspace / 313 cli-yara / 8 gui-yara passed，`f7630c2`）。
- `v0.3.5 M2`（时间轴直方图与框选过滤 + 有界拓扑关联图 + `diff-pcap` 双包对比 + `merge-pcap` 多包时钟偏移流式合并）：已完成并经 Round-1/3 双审（Helium+Neon 双路零缺陷 PASS）及 Round-2 单审收口，全 9 项校验 exit `0`（367 workspace / 334 cli-yara / 8 gui-yara passed，`5d0b3b4`）。
- `v0.3.5 M3`（离线 IOC/Sigma-like/Suricata EVE 批量匹配与接口 A/B/C + `triage-dir` 批量目录分诊）：已完成并经 Round-1 双审、Round-2 单审及 Round-3 Helium PASS（0 缺陷）收口，全 9 项校验 exit `0`（389 workspace / 356 cli-yara / 8 gui-yara passed）。

## 当前进行中（`v0.3.5`）
- `M4 + M5`（合并一轮开发，统一终审省额度）：`futilewire-cli mcp` 只读 stdio MCP 服务 + 全部 10 项底层改良 + 双平台 Release 工作流/许可证/`0.3.5` 收口。
