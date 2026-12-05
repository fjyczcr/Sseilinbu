<div align="center">

# Sseilinbu.ProtoTools

消费 `nameTranslation.txt`，把 dump 出来的 proto 翻译、拆开，再生成服务端用的
`PacketOpcodes.java`。<br>
目前是骨架：命令都注册好了，处理逻辑还没从 Python 版移植过来。

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](../LICENSE)
![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)
![Status](https://img.shields.io/badge/status-scaffolding-yellow.svg)

</div>

## 现在能做什么

```powershell
Sseilinbu.ProtoTools.exe info
```

返回 `phase: "scaffolding"`、`implemented: false`。三个业务命令都能解析参数，但都会
返回 `NOT_IMPLEMENTED`，不会写任何文件：

```powershell
Sseilinbu.ProtoTools.exe translate --in "G:\workspace\proto" --mapping "...\nameTranslation.txt" --out "...\proto_final"
Sseilinbu.ProtoTools.exe split --in "...\proto_final" --out "...\proto_split"
Sseilinbu.ProtoTools.exe opcodes --in "...\proto_split" --out "...\PacketOpcodes.java"
```

## 计划中的命令

### translate

按 `nameTranslation.txt` 把 proto 里的混淆名替换成真实名。映射缺失时默认保留原名
并记 warning；加 `--strict` 则遇到未映射名称直接失败。

| 参数 | 说明 |
| --- | --- |
| `--in <DIR>` | 待翻译 proto 目录 |
| `--mapping <FILE>` | `nameTranslation.txt` |
| `--out <DIR>` | 输出目录 |
| `--strict` | 有未映射名称就失败 |

### split

把一个大 proto 拆成每个 message 一个文件，方便后续按包/按模块处理。

| 参数 | 说明 |
| --- | --- |
| `--in <DIR>` | 待拆分 proto 目录 |
| `--out <DIR>` | 输出目录 |

### opcodes

从拆分后的 proto 生成 `PacketOpcodes.java`。命令号来源、命名规则和 Java 包名会在
移植时按契约定稿。

| 参数 | 说明 |
| --- | --- |
| `--in <DIR>` | 已拆分 proto 目录 |
| `--out <FILE>` | 输出 Java 文件 |
| `--package <NAME>` | 目标 Java 包名，可选 |

## 输入从哪来

典型链路是：

```text
Sseilinbu.Il2CppDumper static/full ──> proto/patched/dump.proto
Sseilinbu.Il2CppDumper dump       ──> dump/dump.cs
                                         │
                              Sseilinbu.Deobfuscator map
                                         │
                              deobf/nameTranslation.txt
                                         │
                       Sseilinbu.ProtoTools translate → split → opcodes
```

ProtoTools 不启动游戏，也不读内存；它只处理工作区里的文本产物。输入目录和输出目录
都由调用方显式给出，不猜默认路径。

## 构建

```powershell
cargo build -p sseilinbu-proto --release
pwsh -File scripts/Pack-Release.ps1
```

打包后的路径是 `dist/Sseilinbu.ProtoTools/Sseilinbu.ProtoTools.exe`。

## 输出约定

stdout 只有一个 JSON 信封，进度和日志走 stderr；成功退出 0，参数错误退出 2，
未实现或执行失败退出 5。信封 Schema 在
[`schemas/cli-envelope.schema.json`](../schemas/cli-envelope.schema.json)。

## 现状说明

Python 版的逻辑还没有逐行迁移。现在保留命令面和参数，是为了先把 CLI 契约、错误码
和 GUI 调用方式固定下来；在 `translate` / `split` / `opcodes` 真正实现之前，不要把
它们接进自动化流程。

## 许可证

[AGPL-3.0](../LICENSE)。仅用于本地学习与研究。
