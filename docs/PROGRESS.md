# futilewire 进度

- 企划版本：v1（`v0.3.0`）

## 已完成里程碑
- `M1`（批次 A：TLS `--keylog`/DSB 解密桥 + 纯 Rust JA3/JA3S + CLI `tls` + GUI 面板）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（246 passed）。
- `M2`（批次 C：子 PCAP/PCAPNG/btsnoop 流式导出 + 离线证据包/`--redact` + ATT&CK 映射）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（271 passed）。

## 当前进行中
- `M3`（批次 D：Artifact 内联预览 + Webshell `--key-file`/提密 + GUI 可选 `yara-x` + 防误关/隔离区退出清理/便携 `data/` + `write_quarantined_artifact` `hard_link` 加固）
