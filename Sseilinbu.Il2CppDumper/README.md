<div align="center">

# Sseilinbu.Il2CppDumper

从某动漫游戏的 IL2CPP 客户端里拿 `dump.cs` 和 proto。<br>
静态分析不需要启动游戏；运行时 dump 需要管理员权限。

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](../LICENSE)
![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)

</div>

## 这个工具做什么

它把客户端里的类型、字段、方法、字符串和 proto 描述重新组织成可读文件：

- `dump/analyze.tsv`：静态分析摘要，先判断 metadata 能不能读、版本对不对；
- `dump/dump.cs`：运行时反射出来的 C# 类型定义，只有启动游戏才能拿到；
- `proto/raw/dump.proto`：静态重建的 proto，字段号不确定的地方会留注释或 `?`；
- `proto/patched/dump.proto`：静态结果与运行时探针合并后的 proto；
- `manifest.json`：本次产出的文件、大小和 SHA-256。

命令分四种，按“要不要启动游戏”和“要不要合并”来选：

| 命令 | 启动游戏 | 产物 | 典型用途 |
| --- | --- | --- | --- |
| `info` | 否 | JSON | 确认工具版本和契约状态 |
| `static` | 否 | `proto/raw/`、`dump/analyze.tsv` | 先看版本、metadata、静态 proto |
| `dump` | 是 | `dump/dump.cs`、`runtime/dump.proto` | 拿 `dump.cs`，或只做运行时 proto |
| `full` | 可选 | `proto/raw/`（无 `--runtime` 时）、`proto/patched/` | 静态为主，运行时补缺口 |

## 准备

- Windows x64，Rust 1.98+（MSVC toolchain）；
- 一份能正常启动的客户端目录，目录里能看到游戏 exe 和
  `*_Data/Managed/Metadata/global-metadata.dat`；
- 与客户端 build 对应的配置文件，例如 `configs/CNRELWin7.2.0.json`；
- 一个独立的工作区目录，不能放在游戏目录里面；
- 运行时命令需要管理员权限。

游戏目录长这样即可，不需要 `GameAssembly.dll`：

```text
<游戏目录>/
├─ Game.exe
└─ Game_Data/
   └─ Managed/
      └─ Metadata/
         └─ global-metadata.dat
```

`--game` 可以给目录，也可以直接给 exe。给目录时工具会自己找
`*_Data/Managed/Metadata/global-metadata.dat`；国际服同理，只是 exe 名字不同。

## 构建

```powershell
cargo build -p sseilinbu-il2cpp --release
```

要得到可直接分发的目录，在仓库根跑打包脚本：

```powershell
pwsh -File scripts/Pack-Release.ps1
```

打包后 CLI 和三个 DLL 在同一个目录：

```text
dist/Sseilinbu.Il2CppDumper/
├─ Sseilinbu.Il2CppDumper.exe
├─ Sseilinbu.Il2CppDumper.Runtime.dll
├─ Sseilinbu.Il2CppDumper.Analyze.dll
├─ Sseilinbu.Il2CppDumper.Dumper.dll
└─ configs/CNRELWin7.2.0.json
```

运行时 DLL 必须和 exe 放在一起；也可以用 `--runtime-dll` 单独指定。

## 用法

### 先确认工具能跑

```powershell
Sseilinbu.Il2CppDumper.exe info
Sseilinbu.Il2CppDumper.exe info --pretty
```

### 静态分析

```powershell
Sseilinbu.Il2CppDumper.exe static `
  --game "<游戏目录>" `
  --workspace "G:\workspace\static-1" `
  --config "configs\CNRELWin7.2.0.json"
```

不启动游戏。流程是：从 PE 和 metadata 派生 keys → 调 `Sseilinbu.Il2CppDumper.Analyze.dll`
生成分析报告 → 调 `Sseilinbu.Il2CppDumper.Dumper.dll` 重建 proto。

`--keys` 可以复用之前生成的 keys JSON；不给就每次重新派生。

### 运行时 dump

```powershell
# 管理员权限
Sseilinbu.Il2CppDumper.exe dump `
  --game "<游戏目录>" `
  --workspace "G:\workspace\runtime-1" `
  --config "configs\CNRELWin7.2.0.json" `
  --dump-cs --proto
```

`dump` 至少给 `--dump-cs` 或 `--proto` 之一。它用挂起方式启动游戏，注入
`Sseilinbu.Il2CppDumper.Runtime.dll`，等 IL2CPP 初始化完成后由 DLL 生成文件。

冷启动通常要几分钟：客户端初始化、类型扫描、`dump.cs` 写盘都算在内。默认超时
2400 秒，可以用 `--timeout` 改。跑完之后 CLI 会结束游戏进程，不会把注入的客户端
留在后台。

### 静态 + 运行时补探

```powershell
# 管理员权限；只在静态结果还有缺口时才启动游戏
Sseilinbu.Il2CppDumper.exe full `
  --game "<游戏目录>" `
  --workspace "G:\workspace\full-1" `
  --config "configs\CNRELWin7.2.0.json" `
  --launch
```

`full` 先做静态 seed，把字段号或类型不确定的消息名写进
`proto/raw/dump.unresolved.txt`；如果清单不为空且传了 `--launch`，再启动游戏，只探
这些消息，最后合并成 `proto/patched/dump.proto`。

不传 `--launch` 就是纯静态，不会启动游戏；也可以传 `--runtime` 直接合并一份已有的
运行时 proto：

```powershell
Sseilinbu.Il2CppDumper.exe full `
  --game "<游戏目录>" `
  --workspace "G:\workspace\merge-1" `
  --config "configs\CNRELWin7.2.0.json" `
  --runtime "G:\workspace\runtime-1\runtime\dump.proto"
```

### 参数

| 参数 | 适用命令 | 说明 |
| --- | --- | --- |
| `--game <PATH>` | `dump` `static` `full` | 游戏目录或 exe |
| `--workspace <DIR>` | `dump` `static` `full` | 输出目录，必须独立于游戏目录 |
| `--config <PATH>` | `dump` `static` `full` | 版本配置；文件名必须等于 build 版本 |
| `--dump-cs` | `dump` | 生成 `dump/dump.cs` |
| `--proto` | `dump` | 生成 `runtime/dump.proto` |
| `--timeout <SECONDS>` | `dump` `full` | 等待运行时完成，默认 2400 |
| `--launch` | `full` | 静态有缺口时启动游戏补探 |
| `--runtime <PATH>` | `static` `full` | 直接合并已有的运行时 proto |
| `--keys <PATH>` | `static` `full` | 复用 keys JSON |
| `--pretty` | 全部 | 缩进 stdout 的 JSON，只影响可读性 |

`--analyze-dll`、`--dumper-dll`、`--runtime-dll` 可以覆盖 DLL 路径，一般不需要。

<details>
<summary>运行时 proto 的高级开关</summary>

这些开关只影响运行时 proto 探针，排查问题或做增量时才会用到：

| 参数 | 说明 |
| --- | --- |
| `--proto-stage <N>` | 只跑第 1–6 阶段 |
| `--proto-limit <N>` | 每阶段最多处理多少条消息 |
| `--proto-trace` | 打开逐条探针日志 |
| `--proto-nogc` | 跳过 GC 保护 |
| `--proto-noser` | 跳过序列化探针 |
| `--proto-noprobe` | 跳过探针，只做发现/输出 |
| `--proto-reset` | 清空 journal，从头开始 |
| `--proto-retry` | 重试 journal 里失败过的消息 |
| `--proto-skip <NAME>` | 跳过指定消息 |
| `--proto-only <PATH>` | 只探 unresolved 清单里的消息 |

</details>

## 工作区

每次运行都会往 `--workspace` 写一个自包含的目录：

```text
<workspace>/
├─ dump/
│  ├─ dump.cs                 # dump
│  └─ analyze.tsv             # static / full
├─ runtime/
│  ├─ dump.proto              # dump
│  └─ dump.tags               # 运行时探针 journal
├─ proto/
│  ├─ raw/
│  │  ├─ dump.proto
│  │  └─ dump.unresolved.txt
│  └─ patched/
│     ├─ dump.proto
│     └─ dump.unresolved.txt
├─ logs/
│  ├─ launcher.log
│  ├─ runtime.events.jsonl    # dump / full --launch
│  ├─ game-stdout.log
│  └─ game-stderr.log
├─ tmp/keys.json
└─ manifest.json
```

不是所有命令都会生成全部文件。`manifest.json` 的 `status` 是 `success` / `partial` /
`failed`；有 unresolved 时通常是 `partial`，不代表命令失败。

## 输出与日志

stdout 只有一个 JSON 信封，字段是 `schema_version`、`ok`、`command`、`tool`、`data`、
`error`、`warnings`。成功和失败都走 stdout，脚本直接解析即可。

进度和错误写 stderr：

```text
[static] game: ...
[static] keys: ...
[static] analyze: ...
[static] proto: ...
[dump] launching ...
[runtime] [proto] stage 2/6 ...
```

`runtime.events.jsonl` 是给 GUI 用的结构化事件流，每行一个 JSON 对象：

```json
{"ts":1767225600000,"level":"progress","message":"[proto] stage 2/6"}
```

游戏自己的 stdout/stderr 已经重定向到 `logs/game-stdout.log` 和 `logs/game-stderr.log`，
不会再和工具的进度混在控制台里。

退出码：0 成功，2 参数错误，3 配置/游戏不存在，4 环境问题（未运行、注入失败），
5 执行失败，130 用户中断。完整信封和错误码见
[`schemas/cli-envelope.schema.json`](../schemas/cli-envelope.schema.json)。

## 配置

一份 build 一份配置，文件名必须等于 `version`：

```text
configs/
└─ CNRELWin7.2.0.json
```

加载时会校验三件事：文件名、配置里的 `version`、客户端 PE 的 build 字符串。三者
不一致就直接报 `CONFIG`，不会拿错版本的 RVA 去读内存。

配置里是函数 RVA、结构偏移、混淆盐、proto 类名/槽位这些随版本变化的值，不放本机
路径。`sha256` 记录的是游戏 exe，不是 metadata。字段定义和编写规则见
[`configs/README.md`](../configs/README.md) 与
[`schemas/config.schema.json`](../schemas/config.schema.json)。

当前仓库只带 `CNRELWin7.2.0`。换区服或换版本需要单独做配置，不能直接改文件名复用。

## 已知边界

- `dump.cs` 只能运行时生成。`static` / `full` 不启动游戏时不会产出它。
- 静态 proto 在 `CNRELWin7.2.0` 上有 29 条消息无法确定字段号，会进入
  `dump.unresolved.txt`；`full --launch` 可以继续补。
- `bytes` 类型字段不会进入 unresolved 清单；部分 oneof 的 case 也不会被运行时追加。
  这是当前交叉补全的已知边界，改动前需要单独评估。
- 运行时路径需要管理员权限，且客户端更新后旧配置可能直接失效。
- 工作区不能放在游戏目录内；工具会在创建目录前检查。
- 仓库不包含游戏客户端、metadata、密钥或 dump 产物。

## 代码结构

```text
Sseilinbu.Il2CppDumper/
├─ launcher/      # CLI、进程启动/注入、工作区与 manifest
├─ config/        # 版本配置解析
├─ vm/            # IL2CPP VM/FFI、运行时事件日志
├─ dumpcs/        # 运行时 dump.cs 生成
├─ proto/         # 运行时 proto 探针
├─ static/        # 静态 PE/metadata 分析与 proto 重建
├─ analyze/       # 静态分析 DLL
└─ dumper/        # 静态导出/合并 DLL
```

CLI 只做编排；真正的分析在 `analyze` / `dumper` / `runtime` 三个 DLL 里。DLL 的 C ABI
保持稳定，GUI 以后也是通过 CLI 调它们，不直接链接。

## 测试

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

单元测试不需要游戏客户端。真实客户端的验收是手工步骤：用 `static` 确认 metadata
和版本，再用 `dump` / `full` 看运行时产物。仓库里不保存这些产物。

## 许可证

[AGPL-3.0](../LICENSE)。仅用于本地学习与研究。
