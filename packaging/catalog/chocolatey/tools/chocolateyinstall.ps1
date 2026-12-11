$ErrorActionPreference = 'Stop'
# Read the OS architecture, not that of the possibly emulated PowerShell host.
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$native = (Get-ItemProperty -LiteralPath $key -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
switch ($native) {
    'AMD64' { $url = 'https://github.com/supermarsx/ssh-perma-tunnel/releases/download/26.59/spt-0.26.59-x86_64-pc-windows-msvc.msi'; $sha256 = '54e533792ebc4ad999a249314f86a1b9551b19b115661d5b908b3726d3824da6' }
    'ARM64' { $url = 'https://github.com/supermarsx/ssh-perma-tunnel/releases/download/26.59/spt-0.26.59-aarch64-pc-windows-msvc.msi'; $sha256 = '5028ee7343f6863e17d24c30aa8e6964f2185276f1731e32b2d0bbd0cbd757da' }
    default { throw "SPT does not ship an MSI for $native." }
}
Install-ChocolateyPackage -PackageName 'spt' -FileType 'msi' -Url $url `
    -Checksum $sha256 -ChecksumType 'sha256' -SilentArgs '/qn /norestart' `
    -ValidExitCodes @(0, 1641, 3010)
