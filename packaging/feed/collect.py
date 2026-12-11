#!/usr/bin/env python3
"""Read only pinned public release identities; never execute downloaded code."""
import argparse
import concurrent.futures
import html
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

OWNER = "supermarsx"
GITHUB = f"https://github.com/{OWNER}"
ARCHES = ("x64", "arm64")
PROJECTS = {
    "desk-switcheroo": ("DeskSwitcheroo", "Desk Switcheroo", "Keyboard-driven Windows desktop switching."),
    "synology-drive-sync": ("SynologyDriveSync", "Synology Drive Sync", "One-way Synology File Station sync CLI."),
    "sortOfRemoteNG": ("sortOfRemoteNG", "sortOfRemoteNG", "Multi-protocol remote connection manager."),
    "ssh-perma-tunnel": ("spt", "SPT", "SSH/SSH3 tunnel supervisor with automatic reconnect."),
    "mailwoman": ("Mailwoman", "Mailwoman", "Mailwoman desktop client."),
}
SHA256 = re.compile(r"sha256:([a-f0-9]{64})")


def get_release(repo):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "supermarsx-package-feed"}
    if repo == "ssh-perma-tunnel" and (token := os.getenv("GH_TOKEN")):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"https://api.github.com/repos/{OWNER}/{repo}/releases/latest", headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404 and repo == "mailwoman":
            return None
        raise


def normalize(repo, release):
    package, name, description = PROJECTS[repo]
    if release is None and repo == "mailwoman":
        return None, {"name": name, "reason": "No public Windows desktop release yet."}
    if not isinstance(release, dict):
        raise ValueError(f"{repo}: release unavailable")
    tag = release.get("tag_name", "")
    match = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?", tag)
    if release.get("draft") is not False or release.get("prerelease") is not False or not release.get("published_at") or not match:
        raise ValueError(f"{repo}: not a published stable release: {tag!r}")
    major, minor, edit = match.groups()
    pair = f"{major}.{minor}"
    long = f"{pair}.{edit or '0'}"
    paths = {}
    if repo == "desk-switcheroo":
        version = f"{major}.0.{minor}" if not edit else long
        paths["x64"] = ("DeskSwitcheroo_Setup.msi", "msi", "user", None)
    elif repo == "sortOfRemoteNG":
        version = long
        for arch, suffix in (("x64", "x86_64"), ("arm64", "aarch64")):
            paths[arch] = (f"sortOfRemoteNG_{version}_windows-{suffix}.msi", "msi", "machine", None)
    elif repo == "ssh-perma-tunnel":
        version = f"0.{pair}"
        for arch, suffix in (("x64", "x86_64"), ("arm64", "aarch64")):
            paths[arch] = (f"spt-{version}-{suffix}-pc-windows-msvc.msi", "msi", "machine", None)
    elif repo == "synology-drive-sync":
        version = pair if not edit else long
        # The exact naming convention is also documented by the upstream Windows install script.
        for arch, suffix in (("x64", "x86_64"), ("arm64", "aarch64")):
            stem = f"synology-drive-sync-{tag}-windows-{suffix}"
            paths[arch] = (f"{stem}.zip", "zip", "user", f"{stem}/synology-drive-sync.exe")
    else:
        return None, {"name": name, "reason": "No verified production Windows installer is configured."}
    assets = {}
    for asset in release.get("assets", []):
        filename = asset.get("name")
        if filename in assets:
            raise ValueError(f"{repo}: duplicate asset: {filename!r}")
        assets[filename] = asset
    installers = []
    for arch, (filename, kind, scope, nested) in paths.items():
        asset = assets.get(filename, {})
        digest = SHA256.fullmatch(asset.get("digest") or "")
        url = f"{GITHUB}/{repo}/releases/download/{tag}/{filename}"
        if (not digest or asset.get("browser_download_url") != url
                or asset.get("state") != "uploaded" or asset.get("size", 0) <= 0):
            raise ValueError(f"{repo}: required verified {arch} asset missing: {filename}")
        item = {"architecture": arch, "url": url, "sha256": digest[1], "type": kind, "scope": scope}
        if nested:
            item |= {"nestedFile": nested, "nestedAlias": "synology-drive-sync"}
        installers.append(item)
    return {
        "id": f"Mariana.{package}", "name": name, "publisher": "Mariana",
        "description": description, "version": version, "homepage": f"{GITHUB}/{repo}",
        "license": "MIT", "licenseUrl": f"{GITHUB}/{repo}/blob/main/license.md",
        "releaseUrl": f"{GITHUB}/{repo}/releases/tag/{tag}", "installers": installers,
    }, None


def landing(catalog, base_url, title):
    e = html.escape
    packages = "".join(
        f"<li><strong>{e(p['name'])}</strong> {e(p['version'])} "
        f"({e(', '.join(a['architecture'] for a in p['installers']))}) "
        f"<a href=\"{e(p['releaseUrl'], quote=True)}\">Release</a></li>"
        for p in catalog["packages"]
    )
    unavailable = "".join(f"<li>{e(p['name'])}: {e(p['reason'])}</li>" for p in catalog["unavailable"])
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>body{{font:1rem/1.6 system-ui,sans-serif;max-width:48rem;margin:auto;padding:2rem;color:#172135;background:#f8fafc}}
a{{color:#1149a5}}pre{{overflow:auto;padding:1rem;background:#edf2f7;border-radius:.4rem}}li{{margin:.45rem 0}}</style>
<h1>{e(title)}</h1>
<p>Built from public GitHub releases. Native downloads are pinned to their release SHA-256 digests.</p>
<h2>Chocolatey 2.0+</h2>
<pre>choco source add --name=mariana --source={e(base_url)}/chocolatey/index.json</pre>
<p>Install with <code>choco install &lt;package-id&gt; --source={e(base_url)}/chocolatey/index.json</code>.
See the project repository for exact package names and WinGet source deployment.</p>
<h2>Available releases</h2><ul>{packages}</ul>
{("<h2>Not yet published</h2><ul>" + unavailable + "</ul>") if unavailable else ""}
<p><a href="catalog.json">Machine-readable catalog</a></p></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--spt-only", action="store_true", help="Limit the catalog to SPT")
    parser.add_argument("--fixtures", type=Path, help="Local GitHub release JSON named by repo")
    args = parser.parse_args()
    packages, unavailable = [], []
    def fetch(repo):
        if not args.fixtures:
            return get_release(repo)
        file = args.fixtures / f"{repo}.json"
        return json.loads(file.read_text())
    try:
        projects = ("ssh-perma-tunnel",) if args.spt_only else PROJECTS
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            for repo, release in zip(projects, pool.map(fetch, projects), strict=True):
                package, pending = normalize(repo, release)
                if package:
                    packages.append(package)
                else:
                    unavailable.append(pending)
        catalog = {"packages": packages, "unavailable": unavailable}
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "catalog.json").write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        slug = "windows-packages" if args.spt_only else "package-feed"
        title = "SPT Windows packages" if args.spt_only else "Mariana’s Windows packages (legacy)"
        (args.out / "index.html").write_text(landing(
            catalog, f"https://supermarsx.github.io/ssh-perma-tunnel/{slug}", title
        ), encoding="utf-8")
    except (ValueError, OSError) as exc:
        sys.exit(f"Feed not refreshed: {exc}")


if __name__ == "__main__":
    main()
