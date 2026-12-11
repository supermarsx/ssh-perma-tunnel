# Packaging

This directory holds every distribution-format definition for `spt`. Each
sub-directory is a self-contained manifest/template; the existing OS-native
formats (`deb/`, `rpm/`, `msi/`, `pkg/`, plus service units under
`systemd/`, `launchd/`, `openrc/`, `sysv/` and man pages under `man/`) are
produced by CI from the metadata in
`crates/spt-bin/Cargo.toml`. Generated man pages and shell completions are
committed under `man/` and `completions/` so every package can ship the same
CLI surface. The newer entries (homebrew, scoop, AUR, snap, flatpak, winget,
nix) are templated manifests that a release script fills in after artifacts
have been uploaded.

## What users can install

| Channel | Location | Availability |
|---------|----------|--------------|
| Debian / Ubuntu and Fedora / RHEL-family | GitHub Releases | Download the correct `.deb` or `.rpm`, then install with `apt` or `dnf`. No distro repo. |
| MSI, Setup EXE, ZIP and macOS PKG | GitHub Releases | Download the matching artifact where listed. |
| Homebrew | [Formula/spt.rb](../Formula/spt.rb) | Project tap, macOS Apple Silicon. Not Homebrew Core. |
| Scoop | [bucket/spt.json](../bucket/spt.json) | Project bucket, Windows x64 and ARM64. Not Scoop Main. |
| Chocolatey | [catalog/chocolatey](catalog/chocolatey) | Run `choco pack` locally. Not listed in the community catalog. |
| WinGet | [catalog/winget](catalog/winget) | Local manifests for x64 and ARM64. Not listed in Microsoft’s catalog. |
| AUR, Snap, Flatpak and Nix | In-tree source recipes | Not verified as public SPT listings. The AUR name `spt` is already used by another project. |

See the [installation guide](https://supermarsx.github.io/ssh-perma-tunnel/installation.html#package-managers)
for commands. Release CI uses [the release renderer](../scripts/release/render-package-managers.py)
to refresh the tap, bucket, and local inputs from checksummed native packages.
For automated registry submissions see [catalog publishing](catalog-publishing.md).
The source definitions below are maintainer inputs and legacy templates, not
installable catalog entries.

## Placeholders

All templated manifests use the same set of placeholder tokens. A single
release script (see `scripts/release/`) is responsible for substituting
them after uploading artifacts to a GitHub Release.

| Placeholder            | Where it lives                                                   | How to compute                                                             |
|------------------------|------------------------------------------------------------------|----------------------------------------------------------------------------|
| `<VERSION>`            | every manifest                                                   | release tag without the leading `v`                                        |
| `<RELEASE_DATE>`       | flatpak metainfo (as `@RELEASE_DATE@`), winget                   | `date -u +%Y-%m-%d`                                                        |

> The Flatpak AppStream metainfo XML uses `@VERSION@` and `@RELEASE_DATE@`
> instead of the `<VERSION>` / `<RELEASE_DATE>` form because the angle-
> bracket form is not well-formed inside XML attributes. The release script
> must substitute both spellings.
| `<SHA256_LINUX_AMD64>` | homebrew, AUR-bin                                                | `sha256sum spt-<VERSION>-x86_64-unknown-linux-gnu.tar.gz`                  |
| `<SHA256_LINUX_ARM64>` | homebrew, AUR-bin                                                | `sha256sum spt-<VERSION>-aarch64-unknown-linux-gnu.tar.gz`                 |
| `<SHA256_MACOS_AMD64>` | homebrew                                                         | `shasum -a 256 spt-<VERSION>-x86_64-apple-darwin.tar.gz`                   |
| `<SHA256_MACOS_ARM64>` | homebrew                                                         | `shasum -a 256 spt-<VERSION>-aarch64-apple-darwin.tar.gz`                  |
| `<SHA256_WIN_AMD64>`   | scoop, winget                                                    | `sha256sum spt-<VERSION>-x86_64-pc-windows-msvc.{zip,msi}`                 |
| `<SHA256_WIN_ARM64>`   | scoop, winget                                                    | `sha256sum spt-<VERSION>-aarch64-pc-windows-msvc.{zip,msi}`                |
| `<SHA256_SRC_TAR>`     | AUR (source), flatpak                                            | `sha256sum v<VERSION>.tar.gz` (GitHub source archive)                      |
| `<NIX_HASH>`           | nix                                                              | `nix-prefetch-github Mariana ssh-perma-tunnel --rev v<VERSION>`            |

> **Remaining template work:** the release renderer produces separate Homebrew,
> Scoop, Chocolatey and WinGet catalog files. It does not publish to external
> package indexes or render the AUR, Snap, Flatpak or Nix templates. A future
> publisher for those managers would, after the release is created:
>
> 1. Downloads SHA256SUMS from the Release.
> 2. Runs `sed`/`yq` substitutions against each templated file in
>    `packaging/`.
> 3. Pushes the updated manifest to the appropriate registry (tap, bucket,
>    AUR, Flathub, snapcraft, winget-pkgs, nixpkgs) — see "Submission" below.
> 4. For AUR, regenerates `.SRCINFO` via `makepkg --printsrcinfo`.

## Submission to upstream registries

### Homebrew
- **Now:** publish to a personal tap (`Mariana/homebrew-tap`); users add
  it via `brew tap Mariana/tap`.
- **Later:** open a PR against `Homebrew/homebrew-core` once the project
  meets the [acceptable-formula](https://docs.brew.sh/Acceptable-Formulae)
  criteria (notable, stable, ≥30 days since first release, etc.).

### Scoop
- **Now:** publish to a bucket repo (`Mariana/scoop-spt`).
- **Later:** open a PR to `ScoopInstaller/Main` once usage is established.

### AUR
- One-time: create the AUR accounts `spt` and `spt-bin`, push the
  PKGBUILD + `.SRCINFO`. Subsequent releases are `git push` updates.
- Reference: <https://wiki.archlinux.org/title/AUR_submission_guidelines>.

### winget
- Fork [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs).
- Place the manifest at `manifests/m/Mariana/spt/<VERSION>/`. The
  singleton form in this repo is a starting point; convert to the
  multi-file form (`Mariana.spt.installer.yaml`,
  `Mariana.spt.locale.en-US.yaml`, `Mariana.spt.yaml`) before opening
  the PR. `wingetcreate` automates this.
- Validate with `winget validate --manifest <path>` and
  `winget install --manifest <path>` before submitting.

### Flathub
- Fork [`flathub/flathub`](https://github.com/flathub/flathub) (the
  `new-pr` branch) with `io.spt.spt.yaml` + `io.spt.spt.metainfo.xml`.
- Validate locally:
  `flatpak-builder --force-clean build-dir packaging/flatpak/io.spt.spt.yaml`.
- AppStream: `appstream-util validate-relax io.spt.spt.metainfo.xml`.

### Snapcraft
- `snapcraft register spt` (one-time, requires Ubuntu One account).
- `snapcraft` (build), `snapcraft upload --release=stable spt_*.snap`.

### nixpkgs
- Fork [`NixOS/nixpkgs`](https://github.com/NixOS/nixpkgs).
- Add `pkgs/by-name/sp/spt/package.nix` re-exporting this `default.nix`
  (or copy and inline). Add a `meta.maintainers` entry.
- Validate: `nix-build -A spt` from your nixpkgs checkout.

## Maintainer workflow per release

1. Tag a release; CI builds and uploads artifacts to GitHub Releases.
2. Run `scripts/release/update-packaging.sh <VERSION>` (see gap note
   above — add this script if it does not exist yet). It:
   - Computes every SHA referenced in the placeholder table.
   - `sed`-substitutes placeholders into the templated manifests.
   - Regenerates `packaging/aur/.SRCINFO`.
   - Commits the updated manifests on a release branch.
3. For each registry: open the corresponding PR / push to the AUR / run
   `snapcraft upload`. The script can do this automatically if the
   appropriate credentials are present in the CI environment.

## Files in this directory

```
packaging/
├── deb/                     existing — cargo-deb maintainer scripts
├── rpm/                     existing — cargo-generate-rpm metadata
├── msi/                     existing — cargo-wix templates
├── pkg/                     existing — macOS .pkg scaffolding
├── systemd/                 existing — spt.service unit
├── launchd/                 existing — io.spt.spt.plist
├── openrc/                  existing — OpenRC init script
├── sysv/                    existing — SysV init script
├── man/                     existing — generated man pages
├── completions/             existing — generated bash/zsh/fish/PowerShell/Elvish completions
├── homebrew/spt.rb          new      — Homebrew formula
├── scoop/spt.json           new      — Scoop manifest
├── aur/PKGBUILD             new      — AUR source-build PKGBUILD
├── aur/PKGBUILD-bin         new      — AUR pre-built binary PKGBUILD
├── aur/.SRCINFO             new      — AUR metadata (generated)
├── snap/snapcraft.yaml      new      — Snap manifest
├── flatpak/io.spt.spt.yaml  new      — Flatpak manifest
├── flatpak/io.spt.spt.metainfo.xml  new — AppStream metainfo
├── winget/spt.yaml          new      — winget singleton manifest
├── nix/default.nix          new      — Nix package
├── signing.md               existing — release signing process
└── readme.md                this file
```
