# SPT’s Windows package feeds

The SPT catalog contains only SPT’s stable Windows x64 and ARM64 releases. No external catalog keys are needed. The Pages workflow follows GitHub releases and pins each asset by its SHA-256 digest.

The older multi-project URL is a **temporary migration feed** for existing clients. New installs should use their project's own source.

## Chocolatey 2.0+

In an elevated shell as the intended Windows user, add the project's
[NuGet v3 feed](https://supermarsx.github.io/ssh-perma-tunnel/windows-packages/chocolatey/index.json):

```powershell
$feed = 'https://supermarsx.github.io/ssh-perma-tunnel/windows-packages/chocolatey/index.json'
choco source add --name=mariana-spt --source=$feed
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
[catalog JSON](https://supermarsx.github.io/ssh-perma-tunnel/windows-packages/catalog.json)
into the WinGet protocol. It reads public JSON only, and clients need no key.
Install using the HTTPS gateway, not the GitHub clone URL.

```powershell
winget source add --name mariana-spt --type Microsoft.Rest --arg https://<gateway-host>
winget search --source mariana-spt
winget install --id Mariana.spt --exact --source mariana-spt
winget upgrade --id Mariana.spt --exact --source mariana-spt
```

The Windows clients control when they install an available upgrade. GitHub
Releases still provide standalone installers. Signed APT and DNF repositories
are outside this Windows feed.
