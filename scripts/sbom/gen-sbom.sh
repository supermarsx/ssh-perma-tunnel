#!/usr/bin/env bash
# Generate the locked spt-bin dependency inventory, not a scan of installed binaries.
set -euo pipefail

# shellcheck source=../build/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../build/_common.sh"

usage() {
  cat <<'HELP'
Usage: scripts/sbom/gen-sbom.sh [--no-install]
Generate release CycloneDX 1.5 JSON/XML, SPDX JSON, and per-target
CycloneDX JSON files in dist/<version>/. Missing or invalid BOMs fail the run.
Set CYCLONEDX_CLI to use a locally installed CycloneDX CLI instead of downloading
the pinned, SHA-256-verified Linux x64 build.
HELP
  print_help_footer
}

no_install=0
while [[ $# -gt 0 ]]; do
  case $1 in
    -h|--help) usage; exit 0 ;;
    --no-install) no_install=1; shift ;;
    *) die "unknown flag: $1" ;;
  esac
done
if ! cargo cyclonedx --version >/dev/null 2>&1; then
  (( no_install == 0 )) || die "cargo-cyclonedx missing"
  cargo install --locked cargo-cyclonedx@0.5.7
fi

root=$(repo_root)
dist=$(ensure_dist_dir)
cd "$root"
work=$(mktemp -d)
stem="spt-release-bom-${work##*.}"
cleanup() {
  # cargo-cyclonedx can visit workspace members even with a member manifest.
  find "$root/crates" "$root/tests" -maxdepth 2 -name "$stem.json" -type f -delete
  rm -rf "$work"
}
trap cleanup EXIT

cli=${CYCLONEDX_CLI:-}
if [[ -n "$cli" ]]; then
  cli=$(command -v "$cli") || die "CYCLONEDX_CLI not found"
else
  (( no_install == 0 )) || die "set CYCLONEDX_CLI when using --no-install"
  [[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || die "install CycloneDX CLI and set CYCLONEDX_CLI for this machine"
  cli="$work/cyclonedx"
  curl --fail --silent --show-error --location --retry 3 \
    https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-linux-x64 -o "$cli"
  printf '%s  %s\n' bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746 "$cli" \
    | sha256sum --check --status || die "CycloneDX CLI checksum mismatch"
  chmod u+x "$cli"
fi

fingerprint() { git hash-object Cargo.lock; }
lock_before=$(fingerprint)
version=$(version_from_cargo)

make_bom() {
  local platform=$1 output=$2 file="crates/spt-bin/$stem.json"
  rm -f "$file"
  cargo cyclonedx --format json --spec-version 1.5 --all --target "$platform" \
    --override-filename "$stem" --manifest-path crates/spt-bin/Cargo.toml
  [[ -s "$file" ]] || die "missing SBOM for $platform"
  mv "$file" "$output"
  python3 scripts/sbom/spdx-from-cdx.py "$output" --normalise-root "$root"
  "$cli" validate --input-file "$output" --input-format json --input-version v1_5 --fail-on-errors
}

make_bom all "$work/sbom.json"
while read -r platform label; do
  make_bom "$platform" "$work/sbom-$label.cdx.json"
done <<'TARGETS'
x86_64-unknown-linux-gnu linux-x64
aarch64-unknown-linux-gnu linux-arm64
aarch64-apple-darwin macos-arm64
x86_64-pc-windows-msvc windows-x64
aarch64-pc-windows-msvc windows-arm64
TARGETS

"$cli" convert --input-file "$work/sbom.json" --input-format json \
  --output-file "$work/sbom.xml" --output-format xml --output-version v1_5
"$cli" validate --input-file "$work/sbom.xml" --input-format xml --input-version v1_5 --fail-on-errors
python3 scripts/sbom/spdx-from-cdx.py "$work/sbom.json" --output "$work/sbom.spdx.json"
python3 scripts/sbom/verify-release-sboms.py "$work" "$version"
[[ "$(fingerprint)" == "$lock_before" ]] || die "SBOM generation changed Cargo.lock"

for file in "$work"/sbom*.json "$work/sbom.xml"; do
  install -m 0644 "$file" "$dist/${file##*/}"
done
info "validated 8 release SBOMs in $dist"
