# futilewire 进度

- 企划版本：v1（`v0.3.0`）

## 已完成里程碑
- `M1`（批次 A：TLS `--keylog`/DSB 解密桥 + 纯 Rust JA3/JA3S + CLI `tls` + GUI 面板）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（246 passed）。
- `M2`（批次 C：子 PCAP/PCAPNG/btsnoop 流式导出 + 离线证据包/`--redact` + ATT&CK 映射）：已完成并经 Round-1/3 双审（Helium+Neon）及 Round-2 单审收口，全部 5 项 CI exit `0`（271 passed）。
- `M3`（批次 D：Artifact 内联预览 + Webshell `--key-file`/提密 + GUI 可选 `yara-x` + 防误关/隔离区退出清理/便携 `data/` + `hard_link` 加固）：已完成并经 Round-1/3 双审（Helium+Neon 双路零缺陷 `CAN_STOP=true`）及 Round-2 单审收口，全部 7 项校验 exit `0`（workspace 283 / cli-yara 254 / gui-yara 7）。

## 当前进行中
- 待用户确认：`M4`（批次 B：认证爆破/横向移动 + L2–L3 内网异常）是否并入 `v0.3.0` 或顺延至 `v0.3.x`，以及是否启动 `M5`（升 `0.3.0`、发布收口、`tag/push`）。
