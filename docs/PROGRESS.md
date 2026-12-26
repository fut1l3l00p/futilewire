# futilewire 进度

- 企划版本：v1（`v0.3.0`）

## 已完成里程碑
- `M1`（批次 A：TLS `--keylog`/DSB 解密桥 + 纯 Rust JA3/JA3S + CLI `tls` + GUI 面板）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（246 passed，`ce7b63f`）。
- `M2`（批次 C：子 PCAP/PCAPNG/btsnoop 流式导出 + 离线证据包/`--redact` + ATT&CK 映射）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（271 passed，`031f463`）。
- `M3`（批次 D：Artifact 内联预览 + Webshell `--key-file`/提密 + GUI 可选 `yara-x` + 防误关/隔离区退出清理/便携 `data/` + `hard_link` 加固）：已完成并经 Round-1/3 双审（Helium+Neon 双路零缺陷 `CAN_STOP=true`）及 Round-2 单审收口，全部 7 项校验 exit `0`（workspace 283 / cli-yara 254 / gui-yara 7，`f82a4e2`）。
- `M4`（批次 B：认证爆破/横向移动聚合 + 可选 `tshark` NTLM/Kerberos/SMB2-3/HTTP2-QUIC + L2–L3 内网异常）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2/4 单审收口（含 POP3 `PASS` 精确匹配修复），全部 7 项校验 exit `0`（workspace 306 / cli-yara 273 / gui-yara 8，`bd70b87`）。
- `M5`（`v0.3.0` 收口与发布）：版本升至 `0.3.0`、补充 `CHANGELOG.md`、对齐 `README.md`/`DESIGN.md`、经发布双审并修复 `H-01`/`H-02`/`N-01`，全部 7 项 CI 与 `--release` 构建 exit `0` 并完成便携同步。

## 当前进行中
- `v0.3.0` 已收口交付，待下一版本（`v0.3.x` / `v0.4.0`）规划。
