#Requires -Version 7.0
<#
.SYNOPSIS
    在测试根目录下创建一次干净的测试工作区。

.DESCRIPTION
    默认在 G:\workspace 下创建以时间戳命名的运行目录，并按工作区契约建立标准
    子目录。不会触碰游戏安装目录。

.PARAMETER Root
    测试根目录，默认 G:\workspace。

.PARAMETER RunId
    运行标识，默认当前时间 yyyyMMdd-HHmmss。

.EXAMPLE
    pwsh -File scripts/Initialize-TestWorkspace.ps1
#>
[CmdletBinding()]
param(
    [string]$Root = 'G:\workspace',
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss')
)

$ErrorActionPreference = 'Stop'

function Assert-SafeRoot {
    param([string]$Path)

    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $pathRoot = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -eq $pathRoot) {
        throw "拒绝把驱动器根目录用作测试工作区: $full"
    }

    $blocked = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:USERPROFILE) |
        Where-Object { $_ } |
        ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/') }

    foreach ($item in $blocked) {
        if ($full -eq $item -or $full.StartsWith($item + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "拒绝在系统目录下创建测试工作区: $full"
        }
    }

    return $full
}

$rootFull = Assert-SafeRoot -Path $Root
if (-not (Test-Path -LiteralPath $rootFull)) {
    New-Item -ItemType Directory -Path $rootFull -Force | Out-Null
}

if ($RunId -notmatch '^[A-Za-z0-9._-]+$') {
    throw "RunId 只允许字母、数字、点、下划线与连字符: $RunId"
}

$runRoot = Join-Path $rootFull $RunId
if (Test-Path -LiteralPath $runRoot) {
    throw "运行目录已存在: $runRoot"
}

$directories = @(
    'dump',
    'runtime',
    'proto/raw',
    'proto/patched',
    'deobf',
    'proto_final',
    'java',
    'logs',
    'tmp'
)

foreach ($relative in $directories) {
    New-Item -ItemType Directory -Path (Join-Path $runRoot $relative) -Force | Out-Null
}

Write-Host "测试工作区已准备: $runRoot"
Write-Output $runRoot
