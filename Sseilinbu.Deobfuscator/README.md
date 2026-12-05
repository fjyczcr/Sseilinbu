<div align="center">

# Sseilinbu.Deobfuscator

给 proto 和 `dump.cs` 里的混淆名找真实名字。<br>
目前只有 `info` 能用，`map` 还在研究阶段，不会凭空猜名字。

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](../LICENSE)
![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)
![Status](https://img.shields.io/badge/status-research-yellow.svg)

</div>

## 现在是什么状态

这个模块的边界已经定下来：读取一个工作区里已经 dump 出来的类型信息和 proto，结合
可选的旧版本参照，推断混淆名到真实名的映射，最后生成 `nameTranslation.txt`。

但推断算法还没定。当前执行：

```powershell
Sseilinbu.Deobfuscator.exe info
```

会返回：

```json
{
  "schema_version": 1,
  "ok": true,
  "command": "info",
  "tool": { "name": "sseilinbu-deobf", "version": "0.1.0" },
  "data": {
    "module": "Deobfuscator",
    "phase": "research",
    "implemented": false,
    "note": "反混淆算法尚未确定，当前仅登记模块边界"
  },
  "error": null,
  "warnings": []
}
```

`map` 也会解析参数，但不会写文件，直接返回 `NOT_IMPLEMENTED`：

```powershell
Sseilinbu.Deobfuscator.exe map --workspace "G:\workspace\static-1"
```

退出码是 5，错误码是 `NOT_IMPLEMENTED`。这是故意的，避免生成一份看起来能用、
实际上是猜的映射。

## 计划中的用法

```powershell
Sseilinbu.Deobfuscator.exe map `
  --workspace "G:\workspace\static-1" `
  --reference "G:\workspace\static-old" `
  --out "G:\workspace\static-1\deobf\nameTranslation.txt"
```

| 参数 | 必填 | 说明 |
| --- | --- | --- |
| `--workspace <PATH>` | 是 | 待处理的工作区，读取 `dump/`、`proto/` 和 `manifest.json` |
| `--reference <DIR>` | 否 | 旧版本工作区，用来对照类型/字段变化 |
| `--out <FILE>` | 否 | 输出路径，默认 `<workspace>/deobf/nameTranslation.txt` |
| `--pretty` | 否 | 缩进 stdout 的 JSON |

`nameTranslation.txt` 是后续 ProtoTools 的输入，一行一条映射，格式会在算法确定后
随契约一起定稿；现在不要依赖任何临时格式。

## 设计约束

- 只读工作区，不启动游戏，不注入客户端；
- 推断结果必须能追溯到证据（类型结构、字段号、proto 形状、旧版本对照），不能只靠
  字符串相似度硬猜；
- 映射文件是显式产物，写之前会校验目标路径在工作区内；
- 算法未定时，宁可不实现，也不输出低置信度映射。

## 构建

```powershell
cargo build -p sseilinbu-deobf --release
pwsh -File scripts/Pack-Release.ps1
```

打包后的路径是 `dist/Sseilinbu.Deobfuscator/Sseilinbu.Deobfuscator.exe`。

## 输出约定

和其他 CLI 一样：stdout 只有一个 JSON 信封，日志和进度走 stderr；成功退出 0，参数
错误退出 2，未实现或执行失败退出 5。信封 Schema 在
[`schemas/cli-envelope.schema.json`](../schemas/cli-envelope.schema.json)。

## 许可证

[AGPL-3.0](../LICENSE)。仅用于本地学习与研究。
