#!/usr/bin/env pwsh
# Run only on a clean Windows CI worker. Verify Setup launches the correct MSI
# and that Burn uninstalls it. Do not configure or start any tunnels.

[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string]$Target,
    [Parameter(Mandatory)]
    [string]$Setup
)

. "$PSScriptRoot/../build/_common.ps1"

$Setup = (Resolve-Path -LiteralPath $Setup).Path
$bin = Get-BinaryForTarget $Target
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$installedExe = Join-Path $programFiles 'spt/spt.exe'
if (Test-Path -LiteralPath $installedExe) {
    throw "Setup smoke test requires a clean runner; found $installedExe."
}
$logDir = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }

function Invoke-Setup([string]$Action) {
    $log = Join-Path $logDir "spt-setup-$Action.log"
    $process = Start-Process -FilePath $Setup `
        -ArgumentList "-$Action -quiet -norestart -log `"$log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Setup $Action failed ($($process.ExitCode)); see $log" }
}

try {
    Invoke-Setup 'install'
    if ((Get-FileHash -LiteralPath $installedExe).Hash -ne (Get-FileHash -LiteralPath $bin).Hash) {
        throw 'Setup did not install the exact matching release binary.'
    }
    & $installedExe --version
    if ($LASTEXITCODE -ne 0) { throw "Installed spt --version failed: $LASTEXITCODE" }

    Invoke-Setup 'uninstall'
    if (Test-Path -LiteralPath $installedExe) { throw 'Setup uninstall left spt.exe installed.' }
    Write-Info "$Target Setup install and uninstall verified."
} finally {
    if (Test-Path -LiteralPath $installedExe) {
        try { Invoke-Setup 'uninstall' } catch { Write-Warn "Setup cleanup failed: $_" }
    }
}
