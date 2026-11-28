#Requires -Version 7.0
<#
.SYNOPSIS
    清理测试工作区。

.DESCRIPTION
    只允许清理测试根目录（默认 G:\workspace）下的内容。使用 -RunId 删除单次
    运行目录；使用 -All 清空测试根目录下的全部内容。两种模式都必须显式指定。

.PARAMETER Root
    测试根目录，默认 G:\workspace。

.PARAMETER RunId
    要删除的运行目录名。

.PARAMETER All
    清空测试根目录下的全部内容（保留根目录本身）。

.EXAMPLE
    pwsh -File scripts/Reset-TestWorkspace.ps1 -RunId 20261129-014500

.EXAMPLE
    pwsh -File scripts/Reset-TestWorkspace.ps1 -All -Force
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Root = 'G:\workspace',
    [string]$RunId,
    [switch]$All,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
$pathRoot = [System.IO.Path]::GetPathRoot($rootFull).TrimEnd('\', '/')
if ($rootFull -eq $pathRoot) {
    throw "拒绝清理驱动器根目录: $rootFull"
}

if (-not (Test-Path -LiteralPath $rootFull)) {
    Write-Host "测试根目录不存在，无需清理: $rootFull"
    return
}

if ($All) {
    $targets = @(Get-ChildItem -LiteralPath $rootFull -Force | Select-Object -ExpandProperty FullName)
}
elseif ($RunId) {
    if ($RunId -notmatch '^[A-Za-z0-9._-]+$') {
        throw "RunId 只允许字母、数字、点、下划线与连字符: $RunId"
    }
    $target = Join-Path $rootFull $RunId
    if (-not (Test-Path -LiteralPath $target)) {
        Write-Host "运行目录不存在: $target"
        return
    }
    $targets = @($target)
}
else {
    throw "必须指定 -RunId 或 -All；为避免误删，脚本不会默认清理。"
}

foreach ($target in $targets) {
    $resolved = [System.IO.Path]::GetFullPath($target)
    $prefix = $rootFull + '\'
    if (-not $resolved.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "目标不在测试根目录内，拒绝删除: $resolved"
    }

    if ($PSCmdlet.ShouldProcess($resolved, '删除测试产物')) {
        if ($Force) {
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
        }
        else {
            Remove-Item -LiteralPath $resolved -Recurse -Force -Confirm:$false -ErrorAction Stop
        }
        Write-Host "已删除: $resolved"
    }
}

Write-Host "清理完成。"
