# futilewire

面向 **CTF 流量取证** 与 **蓝队实战应急响应** 的原生离线网络流量分析工具（Rust + `egui`）。

- **双二进制形态**：
  - `futilewire`（GUI）：无黑框桌面工作台（Wireshark 风格三栏 + 高频线索聚合视图）
  - `futilewire-cli`（CLI）：原生控制台入口，支持管道、重定向与后续 MCP 扩展
- **核心引擎**：纯 Rust 零依赖启动（`futilewire-core`），支持紧凑定长索引 + 按需 `seek` 读取（面向几十 KB ～ 5GB 离线包）、有界 IP/TCP/UDP 重组、双层 Wireshark 显示过滤；可选桥接本机 `tshark`（3.4 ～ 5.0.x 动态 `-G fields` 探测）解锁 TLS 解密、无线与长尾协议。

## 目录结构

```text
futilewire/
├── Cargo.toml                  # Workspace 根配置
├── DESIGN.md                   # 架构设计与阶段规划（v2）
├── crates/
│   ├── futilewire-core/        # 纯 Rust 无头分析内核
│   ├── futilewire-tshark/      # tshark 路径探测、动态字段缓存与桥接
│   ├── futilewire-gui/         # futilewire（egui 桌面端）
│   └── futilewire-cli/         # futilewire-cli（原生控制台入口）
├── rules/                      # 内置规则集（后续阶段补充）
└── tests/
    ├── synthetic/              # 合成/脱敏回归样本
    └── local_samples/          # 本地私有验收样本（已 gitignore）
```

## 环境要求与快速启动

- Rust `>= 1.95`（推荐最新稳定版）
- 可选：`tshark`（`>= 3.4`，支持 4.x / 5.x；未安装时自动优雅降级）

```powershell
# 构建全部成员
cargo build

# 运行单元测试
cargo test

# 启动桌面 GUI
cargo run -p futilewire-gui

# 使用 CLI 快速检视抓包摘要与本机 tshark 状态
cargo run -p futilewire-cli -- env
cargo run -p futilewire-cli -- triage <path-to-capture.pcap>
```

## 当前进度

- **M1a**（进行中）：Workspace 骨架、紧凑索引与稀疏元数据、有界 IP/TCP/UDP 重组、`pcap-parser` + 轻量 `btsnoop` 读取、三栏 GUI（中文字体）、基础显示过滤与 `tshark` 动态 `-G fields` 探测。

完整设计与后续阶段（M1b → M4）见 [DESIGN.md](DESIGN.md)。
