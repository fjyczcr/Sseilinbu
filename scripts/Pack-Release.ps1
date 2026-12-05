#Requires -Version 7.0
<#
.SYNOPSIS
    构建发布目录，按 Sseilinbu.Xxx(.Xxx) 规范重命名并摆放 CLI 与 DLL。

.DESCRIPTION
    cargo 的 target 名必须是合法 Rust 标识符（kebab-case），因此发布名统一在打包阶段
    映射：
      - GUI：dist/Sseilinbu.exe（根目录，由 -GuiExe 或 Sseilinbu.Gui 的构建产物提供）
      - 运行时 CLI：dist/Sseilinbu.Il2CppDumper/Sseilinbu.Il2CppDumper.exe
      - 注入/静态 DLL：Sseilinbu.Il2CppDumper.Runtime.dll / .Analyze.dll / .Dumper.dll
      - 其他 CLI：dist/Sseilinbu.Deobfuscator/、dist/Sseilinbu.ProtoTools/
    每个 CLI 独占一个子目录，DLL 与运行时 CLI 同目录。

.PARAMETER Configuration
    Cargo 构建配置，默认 Release。

.PARAMETER OutputRoot
    输出目录，默认仓库根下 dist；每次会先清空。

.PARAMETER GuiExe
    可选 GUI 可执行文件路径；缺省时尝试 Sseilinbu.Gui 的常见构建输出，
    找不到则跳过 GUI，仅打印提示。

.EXAMPLE
    pwsh -File scripts/Pack-Release.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$OutputRoot,
    [string]$GuiExe
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputRoot) { $OutputRoot = Join-Path $repoRoot 'dist' }

Push-Location $repoRoot
try {
    $cargoProfile = $Configuration.ToLower()
    Write-Host "==> cargo build --workspace ($cargoProfile)"
    $cargoArgs = @('build', '--workspace')
    if ($cargoProfile -eq 'release') { $cargoArgs += '--release' }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build 失败（退出码 $LASTEXITCODE）" }

    $target = Join-Path $repoRoot "target/$cargoProfile"
    if (Test-Path $OutputRoot) { Remove-Item -Recurse -Force $OutputRoot }
    New-Item -ItemType Directory -Path $OutputRoot | Out-Null

    function Copy-Artifact([string]$source, [string]$destination) {
        if (-not (Test-Path $source)) { throw "缺少构建产物: $source" }
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
        Copy-Item -LiteralPath $source -Destination $destination
    }

    $il2cppDir = Join-Path $OutputRoot 'Sseilinbu.Il2CppDumper'
    New-Item -ItemType Directory -Path $il2cppDir | Out-Null
    Copy-Artifact (Join-Path $target 'sseilinbu-il2cpp.exe') (Join-Path $il2cppDir 'Sseilinbu.Il2CppDumper.exe')
    Copy-Artifact (Join-Path $target 'sseilinbu_il2cpp_runtime.dll') (Join-Path $il2cppDir 'Sseilinbu.Il2CppDumper.Runtime.dll')
    Copy-Artifact (Join-Path $target 'sseilinbu_il2cpp_analyze.dll') (Join-Path $il2cppDir 'Sseilinbu.Il2CppDumper.Analyze.dll')
    Copy-Artifact (Join-Path $target 'sseilinbu_il2cpp_dumper.dll') (Join-Path $il2cppDir 'Sseilinbu.Il2CppDumper.Dumper.dll')
    Copy-Artifact (Join-Path $target 'sseilinbu-il2cpp-static.exe') (Join-Path $il2cppDir 'Sseilinbu.Il2CppDumper.Static.exe')

    $deobfDir = Join-Path $OutputRoot 'Sseilinbu.Deobfuscator'
    New-Item -ItemType Directory -Path $deobfDir | Out-Null
    Copy-Artifact (Join-Path $target 'sseilinbu-deobf.exe') (Join-Path $deobfDir 'Sseilinbu.Deobfuscator.exe')

    $protoDir = Join-Path $OutputRoot 'Sseilinbu.ProtoTools'
    New-Item -ItemType Directory -Path $protoDir | Out-Null
    Copy-Artifact (Join-Path $target 'sseilinbu-proto.exe') (Join-Path $protoDir 'Sseilinbu.ProtoTools.exe')

    $configSource = Join-Path $repoRoot 'configs'
    if (Test-Path $configSource) {
        $configTarget = Join-Path $il2cppDir 'configs'
        New-Item -ItemType Directory -Path $configTarget -Force | Out-Null
        Copy-Item -Path (Join-Path $configSource '*.json') -Destination $configTarget -Force
    }

    $license = Join-Path $repoRoot 'LICENSE'
    if (Test-Path $license) { Copy-Item $license (Join-Path $OutputRoot 'LICENSE') }

    if (-not $GuiExe) {
        $candidates = @(
            (Join-Path $repoRoot "Sseilinbu.Gui/bin/$Configuration/Sseilinbu.exe"),
            (Join-Path $repoRoot "Sseilinbu.Gui/bin/x64/$Configuration/Sseilinbu.exe"),
            (Join-Path $repoRoot "Sseilinbu.Gui/bin/$Configuration/net8.0-windows10.0.19041.0/Sseilinbu.exe")
        )
        $GuiExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if ($GuiExe) {
        Copy-Artifact $GuiExe (Join-Path $OutputRoot 'Sseilinbu.exe')
    } else {
        Write-Warning '未找到 GUI 可执行文件（Sseilinbu.Gui 尚无工程），本次发布只包含 CLI。'
    }

    Write-Host "发布目录已生成: $OutputRoot" -ForegroundColor Green
    Get-ChildItem -Recurse -File $OutputRoot | ForEach-Object {
        $_.FullName.Substring($OutputRoot.Length + 1)
    }
}
finally {
    Pop-Location
}
