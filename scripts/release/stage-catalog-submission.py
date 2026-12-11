#!/usr/bin/env python3
"""Verify published assets and stage SPT manifests for catalog publishers."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = "supermarsx/ssh-perma-tunnel"
ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_SUFFIXES = (
    "aarch64-apple-darwin.tar.gz",
    "x86_64-pc-windows-msvc.msi",
    "aarch64-pc-windows-msvc.msi",
    "x86_64-pc-windows-msvc.zip",
    "aarch64-pc-windows-msvc.zip",
)


def published_assets(release, requested_tag=""):
    tag = release.get("tag_name", "")
    if (release.get("draft") is not False or release.get("prerelease") is not False
            or not release.get("published_at") or not re.fullmatch(r"[0-9]+\.[0-9]+", tag)
            or (requested_tag and requested_tag != tag)):
        raise ValueError("not a matching published stable SPT release")
    version = f"0.{tag}"
    names = {f"spt-{version}-{suffix}" for suffix in ARTIFACT_SUFFIXES}
    assets = {}
    for asset in release.get("assets", []):
        name = asset.get("name")
        if name not in names:
            continue
        digest = asset.get("digest") or ""
        url = f"https://github.com/{REPO}/releases/download/{tag}/{name}"
        if (name in assets or asset.get("state") != "uploaded" or asset.get("size", 0) <= 0
                or asset.get("browser_download_url") != url or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
            raise ValueError(f"unverifiable published asset: {name}")
        assets[name] = digest.removeprefix("sha256:")
    if missing := names - assets.keys():
        raise ValueError(f"missing published assets: {', '.join(sorted(missing))}")
    return tag, version, assets


def stage(release, requested_tag, assets_dir, output):
    tag, version, assets = published_assets(release, requested_tag)
    for name, expected in assets.items():
        path = assets_dir / name
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise ValueError(f"published SHA-256 mismatch: {name}")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle = tmp / "manifests.zip"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/release/render-package-managers.py"),
             "--tag", tag, "--version", version, "--dist", str(assets_dir.resolve()),
             "--catalog-root", str(tmp), "--bundle", str(bundle)], check=True,
        )
        with zipfile.ZipFile(bundle) as archive:
            # Paths come from our renderer, not from externally supplied ZIP bytes.
            archive.extractall(output)
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="", help="Specific stable tag, or latest")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--release-json", type=Path, help="Offline fixture: saved GitHub release response")
    parser.add_argument("--assets", type=Path, help="Offline fixture: previously downloaded native packages")
    args = parser.parse_args()
    if args.tag and not re.fullmatch(r"[0-9]+\.[0-9]+", args.tag):
        parser.error("--tag must be YY.N")
    if bool(args.release_json) != bool(args.assets):
        parser.error("--release-json and --assets must be supplied together")
    try:
        if args.release_json:
            release = json.loads(args.release_json.read_text(encoding="utf-8"))
            version = stage(release, args.tag, args.assets, args.output)
        else:
            endpoint = f"tags/{args.tag}" if args.tag else "latest"
            release = json.loads(subprocess.check_output(
                ["gh", "api", f"repos/{REPO}/releases/{endpoint}"], text=True
            ))
            tag, _, assets = published_assets(release, args.tag)
            with tempfile.TemporaryDirectory() as tmp:
                patterns = [arg for name in sorted(assets) for arg in ("--pattern", name)]
                subprocess.run(
                    ["gh", "release", "download", tag, "--repo", REPO, "--dir", tmp, *patterns],
                    check=True,
                )
                version = stage(release, args.tag, Path(tmp), args.output)
        print(version)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"catalog staging failed: {exc}\n")


if __name__ == "__main__":
    main()
