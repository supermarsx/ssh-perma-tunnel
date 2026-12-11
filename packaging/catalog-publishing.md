# Project-owned Windows package sources

The catalog is published from this Git repository. It consumes only stable
public releases from the project allowlist and uses the exact GitHub asset URL
and SHA-256 digest. The Pages workflow refreshes it when this repo's trusted CI
finishes, and every two hours to pick up releases from the other repos. It does
not need a personal access token or a Chocolatey Community API key.

| Package | Windows distribution |
|---------|----------------------|
| `Mariana.DeskSwitcheroo` | x64 per-user MSI |
| `Mariana.SynologyDriveSync` | Native x64 and ARM64 portable Windows CLI |
| `Mariana.sortOfRemoteNG` | Native x64 and ARM64 machine-wide MSI |
| `Mariana.spt` | Native x64 and ARM64 machine-wide MSI |
| Mailwoman | Not indexed until a supported Windows desktop release exists |

## Chocolatey 2.0+

In an elevated shell as the intended Windows user, add the project's
[NuGet v3 feed](https://supermarsx.github.io/ssh-perma-tunnel/package-feed/chocolatey/index.json):

```powershell
$feed = 'https://supermarsx.github.io/ssh-perma-tunnel/package-feed/chocolatey/index.json'
choco source add --name=mariana --source=$feed
choco search mariana.spt --exact --source=$feed
choco install mariana.spt --source=$feed
choco upgrade mariana.spt --source=$feed
```

Namespaced package IDs have the same spelling as above, ignoring case. To use
a Chocolatey folder source, download the matching package from the feed's
`nupkg/` directory and configure a local directory containing the `.nupkg`
files instead. No Chocolatey Community account is involved.

## WinGet

WinGet cannot add a raw Git URL or static manifest folder as a package source.
[The read-only REST Worker](feed/worker.mjs) translates the same GitHub Pages
[catalog JSON](https://supermarsx.github.io/ssh-perma-tunnel/package-feed/catalog.json)
into the WinGet protocol. It reads public JSON only, and clients need no key.
Install using the HTTPS gateway, not the GitHub clone URL.

```powershell
winget source add --name mariana --type Microsoft.Rest --arg https://<gateway-host>
winget search --source mariana
winget install --id Mariana.spt --exact --source mariana
winget upgrade --id Mariana.spt --exact --source mariana
```

The Windows clients control when they install an available upgrade. GitHub
Releases still provide standalone installers. Signed APT and DNF repositories
are outside this Windows feed.
