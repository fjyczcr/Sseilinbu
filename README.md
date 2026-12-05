<div align="center">

# Sseilinbu

某动漫游戏 Windows 客户端的本地 IL2CPP dump 工具集。<br>
目前真正能用的只有 Il2CppDumper；Deobfuscator、ProtoTools 和 GUI 都还没跟上。

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)

</div>

## 先说清楚

这个仓库解决的是“从客户端里把 IL2CPP 的类型信息拿出来”这一段：生成 `dump.cs`，
静态或运行时提取 proto，再把结果落成一个带清单的工作区。

它不是一个装好就能双击的成品工具。你需要自己准备游戏客户端、对应版本的配置文件
和输出目录；运行时 dump 还需要管理员权限。仓库里的每个模块都是独立 CLI，GUI
只是以后可能加的编排层，不会链接任何 dump 逻辑。

> 仅用于本地学习与研究。仓库不提供、不分发游戏客户端、密钥或游戏资源；使用前请
> 自行确认行为符合当地法律和游戏服务条款。

## 现在能做什么

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| [Sseilinbu.Il2CppDumper](Sseilinbu.Il2CppDumper/README.md) | 可用 | 静态 proto、运行时 `dump.cs` / proto、静态+运行时合并；在 `CNRELWin7.2.0` 上实测通过 |
| [Sseilinbu.Deobfuscator](Sseilinbu.Deobfuscator/README.md) | 骨架 | 只有 `info` 能返回数据；`map` 返回 `NOT_IMPLEMENTED` |
| [Sseilinbu.ProtoTools](Sseilinbu.ProtoTools/README.md) | 骨架 | `translate`/`split`/`opcodes` 参数已定，逻辑未移植 |
| [Sseilinbu.Gui](Sseilinbu.Gui/README.md) | 未开工 | WinUI 3 工程要到 GUI 轮才建 |

## 快速开始

要求 Windows x64、Rust 1.98+（MSVC toolchain）、PowerShell 7+。

```powershell
# 在仓库根执行
cargo build --workspace
pwsh -File scripts/Pack-Release.ps1

# 确认 CLI 能跑
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe info
```

打包后的目录是：

```text
dist/
├─ Sseilinbu.exe                         # 将来的 GUI；现在没有
├─ Sseilinbu.Il2CppDumper/
│  ├─ Sseilinbu.Il2CppDumper.exe
│  ├─ Sseilinbu.Il2CppDumper.Runtime.dll
│  ├─ Sseilinbu.Il2CppDumper.Analyze.dll
│  ├─ Sseilinbu.Il2CppDumper.Dumper.dll
│  └─ configs/CNRELWin7.2.0.json
├─ Sseilinbu.Deobfuscator/Sseilinbu.Deobfuscator.exe
└─ Sseilinbu.ProtoTools/Sseilinbu.ProtoTools.exe
```

### 静态提 proto

```powershell
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe static `
  --game "<游戏目录>" `
  --workspace "G:\workspace\static-1" `
  --config "dist\Sseilinbu.Il2CppDumper\configs\CNRELWin7.2.0.json"
```

不启动游戏，产出 `proto/raw/dump.proto`、`dump/analyze.tsv` 和 `manifest.json`。
适合先看版本对不对、metadata 能不能读。

### 运行时拿 dump.cs 和 proto

```powershell
# 需要管理员权限；会启动客户端并注入 DLL
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe dump `
  --game "<游戏目录>" `
  --workspace "G:\workspace\runtime-1" `
  --config "dist\Sseilinbu.Il2CppDumper\configs\CNRELWin7.2.0.json" `
  --dump-cs --proto
```

`dump` 至少要给 `--dump-cs` 或 `--proto` 之一。运行时路径慢，冷启动通常要几分钟；
默认超时 2400 秒。

### 先静态、再让运行时补缺口

```powershell
dist\Sseilinbu.Il2CppDumper\Sseilinbu.Il2CppDumper.exe full `
  --game "<游戏目录>" `
  --workspace "G:\workspace\full-1" `
  --config "dist\Sseilinbu.Il2CppDumper\configs\CNRELWin7.2.0.json" `
  --launch
```

`full` 先做静态 seed，把没能确定字段号的消息写进 unresolved 清单；如果还有缺口，
再启动客户端只探这些消息，合并后输出 `proto/patched/dump.proto`。不传 `--launch`
就只做静态部分。

> `dump.cs` 只能从运行时反射拿到；静态命令不会生成它。

## 工作区与产物

`--workspace` 必须是独立目录，不能放在游戏目录里面。每次运行都会写：

```text
<workspace>/
├─ dump/
│  ├─ dump.cs                 # 仅运行时
│  └─ analyze.tsv             # 静态分析摘要
├─ runtime/
│  ├─ dump.proto              # 仅运行时
│  └─ dump.tags               # proto 探针 journal
├─ proto/
│  ├─ raw/
│  │  ├─ dump.proto
│  │  └─ dump.unresolved.txt
│  └─ patched/
│     ├─ dump.proto
│     └─ dump.unresolved.txt
├─ logs/
│  ├─ launcher.log
│  ├─ runtime.events.jsonl    # 仅 launch 时
│  ├─ game-stdout.log
│  └─ game-stderr.log
├─ tmp/keys.json
└─ manifest.json
```

不是每次都会生成全部文件：`static` 默认只有 `dump/analyze.tsv` 和 `proto/raw/`，
带 `--runtime` 时会直接合并一份已有 proto；`dump` 只有运行时产物，没有静态的
`proto/raw/`；`full` 不启动游戏且缺口未补齐时不会生成 `proto/patched/`。
`manifest.json` 会列出本次实际产出的文件、大小和 SHA-256，状态是 `success` /
`partial` / `failed`，Schema 在
[`schemas/artifact-manifest.schema.json`](schemas/artifact-manifest.schema.json)。

## CLI 约定

所有 CLI 共用一套输出约定，GUI 和脚本都按这个解析：

- stdout 只有一个 JSON 信封，成功和失败都一样；`--pretty` 只影响缩进；
- 进度、耗时、告警写 stderr，不混进 stdout；
- 参数解析失败时 `command` 是 `"parse"`，错误码 `USAGE`，退出码 2；
- 退出码：0 成功，2 参数错误，3 配置/目标不存在，4 环境问题（未运行、注入失败），
  5 执行失败，130 用户中断。

信封字段、错误码和 Schema 见 [`schemas/cli-envelope.schema.json`](schemas/cli-envelope.schema.json)。

## 版本配置

每个客户端 build 一份配置：

```text
configs/
└─ CNRELWin7.2.0.json
```

文件名必须等于配置里的 `version`，也必须和客户端 PE 的 build 字符串一致；启动器
加载时会同时校验。配置里放的是函数 RVA、结构偏移、混淆盐、proto 类名/槽位这些
会随版本变化的东西，不放本机绝对路径。当前只提供 `CNRELWin7.2.0`；换服或换版本
需要新的配置，不能直接复用。

配置规则见 [`configs/README.md`](configs/README.md)，字段定义见
[`schemas/config.schema.json`](schemas/config.schema.json)。

## 仓库结构

```text
Sseilinbu/
├─ Sseilinbu.Core/                 # JSON 信封、错误码、manifest、工作区布局
├─ Sseilinbu.Il2CppDumper/
│  ├─ launcher/                    # CLI + 注入 DLL
│  ├─ config/ vm/ dumpcs/          # 版本配置、IL2CPP VM、dump.cs
│  ├─ proto/ static/               # proto 探针、静态分析
│  └─ analyze/ dumper/             # 静态分析/导出 DLL
├─ Sseilinbu.Deobfuscator/         # 反混淆 CLI（占位）
├─ Sseilinbu.ProtoTools/           # proto 工具 CLI（占位）
├─ Sseilinbu.Gui/                  # WinUI 3（未开工）
├─ configs/                        # 每个 build 一份配置
├─ schemas/                        # JSON Schema
├─ scripts/                        # 检查、测试工作区、打包
└─ dist/                           # 打包产物，不提交
```

## 构建与检查

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```

单元测试不依赖游戏客户端；真实客户端的静态/运行时验收是手工步骤，不会在 CI 里跑。
提交前的完整检查也可以直接跑：

```powershell
pwsh -File scripts/Invoke-Checks.ps1
```

## 文档

- [Il2CppDumper](Sseilinbu.Il2CppDumper/README.md)：命令、参数、产物、配置和已知边界
- [Deobfuscator](Sseilinbu.Deobfuscator/README.md)：现在只有占位命令
- [ProtoTools](Sseilinbu.ProtoTools/README.md)：计划中的 translate/split/opcodes
- [GUI](Sseilinbu.Gui/README.md)：为什么现在还没有工程
- [配置](configs/README.md) / [脚本](scripts/README.md)

架构、契约、迁移记录和 ADR 属于本地开发资料，不随仓库发布。

## 致谢

本项目的迁移和格式研究参考了以下项目：

- [Akiko97](https://github.com/Akiko97) 的 BinaryParallax
- [nahida-mouo](https://github.com/nahida-mouo) 的 Il2cppRuntimeDumper
- [capyb2222](https://github.com/capyb2222) 的 [CapyDumper](https://github.com/capyb2222/CapyDumper)

## 许可证

[AGPL-3.0](LICENSE)。
