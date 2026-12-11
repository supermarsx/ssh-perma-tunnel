$ErrorActionPreference = 'Stop'
# Read the OS architecture, not that of the possibly emulated PowerShell host.
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$native = (Get-ItemProperty -LiteralPath $key -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
switch ($native) {
    'AMD64' { $url = 'https://github.com/supermarsx/ssh-perma-tunnel/releases/download/26.58/spt-0.26.58-x86_64-pc-windows-msvc.msi'; $sha256 = '0e62ed118aeab49823ea6601b93de3dd2aecaec929eab82af8b5b50f38f20127' }
    'ARM64' { $url = 'https://github.com/supermarsx/ssh-perma-tunnel/releases/download/26.58/spt-0.26.58-aarch64-pc-windows-msvc.msi'; $sha256 = 'a8f28909ae5ad93cfa52e40d59a2762a80a2270f9e99e5d1a51cbde11733a50e' }
    default { throw "SPT does not ship an MSI for $native." }
}
Install-ChocolateyPackage -PackageName 'spt' -FileType 'msi' -Url $url `
    -Checksum $sha256 -ChecksumType 'sha256' -SilentArgs '/qn /norestart' `
    -ValidExitCodes @(0, 1641, 3010)
