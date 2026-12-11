# Publishing SPT to package managers

The source of truth is the latest **published, non-prerelease** GitHub Release.
The package version is the full Rust/MSI version, e.g. `0.26.58` for tag
`26.58`. The catalog publisher checks GitHub's SHA-256 digest for every native
asset before it creates any submission inputs. It does not publish binaries
built from a branch or from a pull request.

| Manager | What changes on a release | How an installed copy upgrades |
|---------|---------------------------|--------------------------------|
| Homebrew | Release CI commits the new formula to the project tap. | `brew update && brew upgrade supermarsx/spt/spt` |
| Scoop | Release CI commits the new manifest to the project bucket. | `scoop update; scoop update spt` |
| WinGet | The **Package catalogs** workflow opens one versioned PR in Microsoft's catalog. | After Microsoft merges it: `winget upgrade --id Mariana.spt --exact --source winget` |
| Chocolatey | **Package catalogs** packs and submits the native MSI wrapper for moderation. | After Chocolatey lists it: `choco upgrade spt` |
| APT / DNF | New `.deb` and `.rpm` assets ship on GitHub Releases. | Download and install the new package. No signed APT or DNF repository is configured. |

Catalog refresh is automatic once publishing is enabled. Users still control
when their computers install an update. Do not mix the application's own
self-updater with a package-manager-owned install.

## One-time maintainer setup

In [this repository's Actions secrets](https://github.com/supermarsx/ssh-perma-tunnel/settings/secrets/actions),
set these two repository secrets. Never paste either value into an issue, a PR,
or a chat.

- `WINGET_CREATE_GITHUB_TOKEN`: a [GitHub classic personal access token](https://github.com/microsoft/winget-create/blob/main/doc/token.md)
  with the `public_repo` scope, from the account that will maintain a fork
  and submit PRs to `microsoft/winget-pkgs`. Don't use a private-repository
  scope or the workflow's repository-only default token.
- `CHOCOLATEY_API_KEY`: the Chocolatey community account's
  [maintainer API key](https://docs.chocolatey.org/en-us/create/commands/push/).
  The account must own or be permitted to publish under the package ID `spt`.

After adding the secrets, open the repository's **Package catalogs** workflow
on `main` and choose **Run workflow**. Leave the tag empty for the latest
stable release, or enter an already published tag to retry that release.
Thereafter the workflow runs when main-branch CI finishes. The catalog jobs
are independent of each other and cannot stop a GitHub Release from shipping.
WinGet's existing catalog entry and pending PR are checked before submitting.
Chocolatey may reject repeats while a package is in moderation: check the
maintainer queue, then retry after review rather than ignoring the error.

## Confirm listing

A successful submission is not the same as a live catalog listing.

- WinGet: `winget show --id Mariana.spt --exact --source winget --version 0.26.58`
- Chocolatey: `choco search spt --exact --all-versions --source https://community.chocolatey.org/api/v2/`

Substitute the release version, then test installing and upgrading with the
native manager. For Linux repository-backed automatic updates, a signed APT or
DNF index and hosting/trust configuration are still required.
