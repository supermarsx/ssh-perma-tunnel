#!/usr/bin/env python3
"""Check that release SBOMs identify the intended source graph and aren't empty."""

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path


TARGETS = {
    "linux-x64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "macos-arm64": "aarch64-apple-darwin",
    "windows-x64": "x86_64-pc-windows-msvc",
    "windows-arm64": "aarch64-pc-windows-msvc",
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify(directory, version, *, integrity=False):
    def read(name):
        return json.loads((directory / name).read_text(encoding="utf-8"))

    def check_cdx(name, target=None):
        data = read(name)
        require(
            data.get("bomFormat") == "CycloneDX" and data.get("specVersion") == "1.5",
            f"{name}: expected CycloneDX version 1.5",
        )
        metadata = data["metadata"]
        root = metadata["component"]
        require(root["name"] == "spt-bin" and root["version"] == version, f"{name}: wrong root")
        require(data.get("components") and data.get("dependencies"), f"{name}: empty graph")
        if target:
            require(
                any(item["value"] == target for item in metadata.get("properties", [])),
                f"{name}: missing target {target}",
            )
        return data

    cdx = check_cdx("sbom.json")
    for label, platform in TARGETS.items():
        check_cdx(f"sbom-{label}.cdx.json", platform)
    ns = {"cdx": "http://cyclonedx.org/schema/bom/1.5"}
    xml = ET.parse(directory / "sbom.xml")
    require(
        xml.findtext("cdx:metadata/cdx:component/cdx:version", namespaces=ns) == version
        and len(xml.findall("cdx:components/cdx:component", ns)) == len(cdx["components"]),
        "sbom.xml: inconsistent release version or component count",
    )
    spdx = read("sbom.spdx.json")
    require(spdx.get("spdxVersion") == "SPDX-2.3", "sbom.spdx.json: expected SPDX 2.3")
    packages = spdx.get("packages", [])
    require(
        any(p["name"] == "spt-bin" and p.get("versionInfo") == version for p in packages),
        "sbom.spdx.json: missing release package",
    )
    expected = {(c["name"], c.get("version")) for c in cdx["components"]}
    actual = {(p["name"], p.get("versionInfo")) for p in packages}
    require(expected <= actual, "sbom.spdx.json: packages lost during conversion")
    def package_id(ref):
        return "SPDXRef-" + hashlib.sha256(ref.encode()).hexdigest()

    expected_edges = {
        (package_id(d["ref"]), package_id(child))
        for d in cdx["dependencies"] for child in d.get("dependsOn", [])
    }
    actual_edges = {
        (r["spdxElementId"], r["relatedSpdxElement"])
        for r in spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"
    }
    require(expected_edges and expected_edges == actual_edges, "SPDX dependency graph does not match CycloneDX")
    require(
        any(
            r["relationshipType"] == "DESCRIBES"
            and r["spdxElementId"] == "SPDXRef-DOCUMENT"
            and r["relatedSpdxElement"] == package_id(cdx["metadata"]["component"]["bom-ref"])
            for r in spdx["relationships"]
        ),
        "SPDX does not describe the release root",
    )

    if integrity:
        names = {"sbom.json", "sbom.xml", "sbom.spdx.json"}
        names.update(f"sbom-{label}.cdx.json" for label in TARGETS)
        by_name = {item["name"]: item for item in read("release-manifest.json")["artifacts"]}
        sums = {}
        for alg, fname in [("sha256", "SHA256SUMS"), ("sha512", "SHA512SUMS")]:
            sums[alg] = {
                name.lstrip("*"): digest
                for digest, name in (
                    line.split(maxsplit=1)
                    for line in (directory / fname).read_text(encoding="utf-8").splitlines()
                )
            }
        for name in sorted(names):
            data = (directory / name).read_bytes()
            row = by_name.get(name)
            require(row and row["kind"] == "sbom", f"{name}: missing SBOM manifest entry")
            for alg, entries in sums.items():
                digest = hashlib.new(alg, data).hexdigest()
                require(
                    entries.get(name) == digest and row.get(alg) == digest,
                    f"{name}: {alg} mismatch in manifest or checksum file",
                )
        for label, platform in TARGETS.items():
            name = f"sbom-{label}.cdx.json"
            require(by_name[name].get("target") == platform, f"{name}: wrong manifest target")
        pointers = read("release-manifest.json")["sbom"]
        require(
            pointers == {
                "cyclonedx_json": "sbom.json",
                "cyclonedx_xml": "sbom.xml",
                "spdx_json": "sbom.spdx.json",
            },
            "release manifest: wrong aggregate SBOM pointers",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("--integrity", action="store_true")
    args = parser.parse_args()
    verify(args.directory, args.version, integrity=args.integrity)
    print("Verified CycloneDX and SPDX release SBOMs")
