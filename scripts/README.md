# 脚本

所有脚本要求 PowerShell 7+，在仓库根执行。

| 脚本 | 用途 |
| --- | --- |
| `Initialize-TestWorkspace.ps1` | 在 `G:\workspace` 下创建一次干净的测试工作区 |
| `Reset-TestWorkspace.ps1` | 删除指定运行目录，或清空测试根目录 |
| `Invoke-Checks.ps1` | 提交前检查：fmt、clippy、test、build |

## 约定

- 测试根目录默认 `G:\workspace`，可用 `-Root` 覆盖，但脚本拒绝驱动器根目录与
  系统目录。
- `Reset-TestWorkspace.ps1` 必须显式给出 `-RunId` 或 `-All`，避免误删。
- 脚本不接触游戏安装目录，不启动游戏进程。
- 新增脚本必须在本表登记，并通过 `Invoke-Checks.ps1`。
