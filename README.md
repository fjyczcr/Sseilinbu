# Sseilinbu

一款面向「某动漫游戏 / a certain anime game」的 Windows 模块化 dump 工具集。

每个模块都是可单独运行的 CLI 工具，可以脱离 GUI 使用；GUI 只是可选的编排层。

> 本项目仅用于本地学习与研究，不提供、不分发任何游戏客户端文件、密钥或资源。
> 使用前请自行确认行为符合当地法律与游戏服务条款。

## 模块

| 模块 | 技术栈 | 职责 | 状态 |
| --- | --- | --- | --- |
| `Sseilinbu.Core` | Rust | CLI 契约、错误码、产物清单与工作区布局 | 骨架完成 |
| `Sseilinbu.Il2CppDumper` | Rust | `dump.cs`、proto 的静态与运行时 dump | 待迁移（上游已有完整实现） |
| `Sseilinbu.Deobfuscator` | Rust | 生成 proto 名称映射 `nameTranslation.txt` | 研究中 |
| `Sseilinbu.ProtoTools` | Rust | 翻译 / 拆分 proto，生成 `PacketOpcodes.java` | 待移植 |
| `Sseilinbu.Gui` | C++/WinRT + WinUI 3 | 仅编排上述 CLI，不执行 dump 逻辑 | 规划中（unpackaged exe） |

## 工作流

```mermaid
flowchart LR
    GUI[GUI] -->|启动 CLI| L[Il2CppDumper Launcher]
    L -->|静态分析| D[dump.cs / proto]
    L -->|注入 DLL| R[Runtime Dump]
    R --> D
    D --> O[Deobfuscator]
    O --> N[nameTranslation.txt]
    N --> P[ProtoTools]
    P --> F[拆分后的 proto + PacketOpcodes.java]
```

所有模块通过 CLI 与统一的 JSON 响应契约通信，GUI 不链接任何 dump 逻辑。
GUI 只是可选的编排入口；跳过 GUI 直接运行单个 CLI，同样能完成对应步骤。
JSON Schema 见 [`schemas/`](schemas/)。内部开发文档不随仓库发布。

## 仓库结构

```text
Sseilinbu/
├─ Sseilinbu.Core/             # 共享契约库
├─ Sseilinbu.Il2CppDumper/
│  ├─ crates/                   # 占位；P1 按上游实际结构调整
│  └─ configs/                  # 每个版本一份 JSON 配置
├─ Sseilinbu.Deobfuscator/
├─ Sseilinbu.ProtoTools/
├─ Sseilinbu.Gui/              # P6 生成 unpackaged 工程
├─ schemas/                    # JSON Schema
└─ scripts/                    # 开发与测试辅助脚本
```

## 构建

需要 Windows x64 与 Rust 1.98+（MSVC toolchain）：

```powershell
cargo build --workspace
cargo test --workspace
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
```

GUI 采用 unpackaged 构建（直接输出 exe，不使用 MSIX），工程文件在 P6 生成。

## 文档

公开文档只有本 README 与后续的 `USER-GUIDE.md`。架构、契约、迁移与决策记录
属于本地开发资料，不随仓库发布。

## 许可证

[AGPL-3.0](LICENSE)。
