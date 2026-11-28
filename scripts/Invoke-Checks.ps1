#Requires -Version 7.0
<#
.SYNOPSIS
    执行提交前检查：fmt、clippy、test、build。

.DESCRIPTION
    在仓库根目录依次运行 Cargo 检查，任一步失败立即返回非零退出码。
    CI 与本机使用同一脚本，保证结果一致。

.PARAMETER SkipBuild
    跳过最后的 cargo build（其余三项仍执行）。

.EXAMPLE
    pwsh -File scripts/Invoke-Checks.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $steps = @(
        @{ Name = 'fmt'; Args = @('fmt', '--all', '--check') },
        @{ Name = 'clippy'; Args = @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings') },
        @{ Name = 'test'; Args = @('test', '--workspace') }
    )

    if (-not $SkipBuild) {
        $steps += @{ Name = 'build'; Args = @('build', '--workspace') }
    }

    $failed = @()
    foreach ($step in $steps) {
        Write-Host "==> cargo $($step.Args -join ' ')"
        & cargo @($step.Args)
        if ($LASTEXITCODE -ne 0) {
            Write-Host "!! $($step.Name) 失败（退出码 $LASTEXITCODE）" -ForegroundColor Red
            $failed += $step.Name
        }
    }

    if ($failed.Count -gt 0) {
        Write-Host "检查未通过: $($failed -join ', ')" -ForegroundColor Red
        exit 1
    }

    Write-Host "全部检查通过。" -ForegroundColor Green
}
finally {
    Pop-Location
}
