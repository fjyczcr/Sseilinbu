# Sseilinbu

一款面向「某动漫游戏 / a certain anime game」的 Windows 模块化 dump 工具集。

每个模块都是可单独运行的 CLI 工具，可以脱离 GUI 使用；GUI 只是可选的编排层。

> 本项目仅用于本地学习与研究，不提供、不分发任何游戏客户端文件、密钥或资源。
> 使用前请自行确认行为符合当地法律与游戏服务条款。

## 模块

| 模块 | 技术栈 | 职责 | 状态 |
| --- | --- | --- | --- |
| `Sseilinbu.Core` | Rust | CLI 契约、错误码、产物清单与工作区布局 | 完成 |
| `Sseilinbu.Il2CppDumper` | Rust | `dump.cs`、proto 的静态与运行时 dump | P1/P2 完成；P3 运行时验收通过（`CNRELWin7.2.0`） |
| `Sseilinbu.Deobfuscator` | Rust | 生成 proto 名称映射 `nameTranslation.txt` | 研究中 |
| `Sseilinbu.ProtoTools` | Rust | 翻译 / 拆分 proto，生成 `PacketOpcodes.java` | 待移植 |
| `Sseilinbu.Gui` | C++/WinRT + WinUI 3 | 仅编排上述 CLI，不执行 dump 逻辑 | 规划中（unpackaged exe） |

## 工作流

```mermaid
flowchart LR
    GUI[GUI] -->|启动 CLI| L[Il2CppDumper Launcher]
    L -->|静态分析| P[proto/raw]
    L -->|注入 DLL| R[Runtime Dump]
    R --> D[dump.cs / runtime proto]
    D --> O[Deobfuscator]
    P --> O
    O --> N[nameTranslation.txt]
    N --> T[ProtoTools]
    T --> F[拆分后的 proto + PacketOpcodes.java]
```

所有模块通过 CLI 与统一的 JSON 响应契约通信，GUI 不链接任何 dump 逻辑。
GUI 只是可选的编排入口；跳过 GUI 直接运行单个 CLI，同样能完成对应步骤。
JSON Schema 见 [`schemas/`](schemas/)。内部开发文档不随仓库发布。

## 仓库结构

```text
Sseilinbu/
├─ Sseilinbu.Core/             # 共享契约库
├─ Sseilinbu.Il2CppDumper/
│  ├─ launcher/                # 运行时 CLI、注入 DLL
│  ├─ config/ vm/ dumpcs/      # 配置、VM、dump.cs
│  ├─ proto/ static/           # proto、静态分析
│  └─ analyze/ dumper/         # 静态 DLL
├─ Sseilinbu.Deobfuscator/
├─ Sseilinbu.ProtoTools/
├─ Sseilinbu.Gui/              # P6 生成 unpackaged 工程
├─ configs/                    # 每个版本一份 JSON 配置
├─ schemas/                    # JSON Schema
└─ scripts/                    # 开发、测试与打包脚本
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

## 快速使用

先打包，产物在 `dist/`，每个 CLI 独占一个子目录，GUI 位于根：

```powershell
pwsh -File scripts/Pack-Release.ps1
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe info
```

常用命令（`--workspace` 必须是独立目录，不能位于游戏目录内）：

```powershell
# 静态 proto
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe static `
  --game "<游戏目录>" --workspace "G:\workspace\run1" `
  --config "dist\Sseilinbu.Il2CppDumper\configs\CNRELWin7.2.0.json"

# 运行时 dump.cs / proto（需要管理员权限）
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe dump `
  --game "<游戏目录>" --workspace "G:\workspace\run2" `
  --config "dist\Sseilinbu.Il2CppDumper\configs\CNRELWin7.2.0.json" `
  --dump-cs --proto
```

结果写入工作区的 `dump/`、`runtime/`、`proto/raw/` 等目录，并生成
`manifest.json`。stdout 始终是单个 JSON 信封；阶段进度、耗时与静态度量写
stderr，日志在 `logs/`，因此在终端可直接看到分析进度。运行时游戏自身的
stdout/stderr 隔离到 `logs/game-stdout.log`、`logs/game-stderr.log`，终端只显示
统一前缀的 `[runtime]` 事件；GUI 可直接消费 `logs/runtime.events.jsonl`
（每行一个 JSON 对象，含 `ts`、`level`、`message`）。

> 静态路径只产出 proto；`dump.cs` 依赖运行时反射，必须用 `dump`/`full --launch`
> 注入 DLL 才能生成。

## 文档

公开文档只有本 README 与后续的 `USER-GUIDE.md`。架构、契约、迁移与决策记录
属于本地开发资料，不随仓库发布。

## 许可证

[AGPL-3.0](LICENSE)。
