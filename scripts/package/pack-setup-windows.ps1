#!/usr/bin/env pwsh
# Build an offline WiX Burn setup EXE around the already-built, target-specific MSI.

[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string]$Target,
    [switch]$DryRun
)

. "$PSScriptRoot/../build/_common.ps1"

$root = Get-RepoRoot
$version = Get-VersionFromCargo
$dist = Get-DistDir
$msi = Join-Path $dist "spt-$version-$Target.msi"
$arch = if ($Target -eq 'aarch64-pc-windows-msvc') { 'arm64' } else { 'x64' }

# Deliberately omit the Rust target triple from the setup filename: released
# updater versions choose a replacement binary by substring on that triple.
# The setup program must never be treated as a self-update payload.
$name = "spt-$version-windows-$arch-setup.exe"
$out = Join-Path $dist $name
Write-Info "setup: $out (embeds $msi)"
if ($DryRun) { return }
if (-not (Test-Path -LiteralPath $msi -PathType Leaf)) { Stop-Die "missing MSI: $msi" }

function Get-Wix3Tool([string]$Tool) {
    $cmd = Get-Command "$Tool.exe" -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    if ($env:WIX) {
        $path = Join-Path $env:WIX "bin/$Tool.exe"
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    throw "WiX 3 tool $Tool.exe not found in PATH or WIX/bin."
}

$candle = Get-Wix3Tool 'candle'
$light = Get-Wix3Tool 'light'
$temp = Join-Path ([IO.Path]::GetTempPath()) "spt-wix-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $obj = Join-Path $temp 'spt-setup.wixobj'
    $setup = Join-Path $temp $name
    $wxs = Join-Path $root 'packaging/setup/spt-setup.wxs'
    $icon = Join-Path $root 'assets/icon.ico'

    # WiX 3 uses its x86 Burn launcher on both runners. The embedded Windows
    # Installer package, not the launcher, determines the app's architecture.
    & $candle -nologo -arch x86 -ext WixBalExtension "-dVersion=$version" `
        "-dSptMsi=$msi" "-dBundleIcon=$icon" -out $obj $wxs | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "WiX candle failed: $LASTEXITCODE" }
    & $light -nologo -ext WixBalExtension -out $setup $obj | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "WiX light failed: $LASTEXITCODE" }
    Copy-Item -LiteralPath $setup -Destination $out -Force
    Write-Info "produced: $out"
    Write-Output $out
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
