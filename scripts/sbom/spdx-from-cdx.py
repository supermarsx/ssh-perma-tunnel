#!/usr/bin/env python3
"""Preserve the CycloneDX root, package checksums and edges in SPDX 2.3 JSON."""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qsl, urlencode


def normalise(value, root_uri):
    if isinstance(value, dict):
        return {key: normalise(item, root_uri) for key, item in value.items()}
    if isinstance(value, list):
        return [normalise(item, root_uri) for item in value]
    if not isinstance(value, str):
        return value
    if value.startswith("pkg:") and "?" in value:
        before, _, suffix = value.partition("?")
        query, fragment, subpath = suffix.partition("#")
        qualifiers = [
            (key, val)
            for key, val in parse_qsl(query, keep_blank_values=True)
            if not (key == "download_url" and val.startswith("file:"))
        ]
        return before + ("?" + urlencode(qualifiers) if qualifiers else "") + fragment + subpath
    return value.replace(root_uri + "/", "workspace:/")


def spdx_id(component_ref):
    return "SPDXRef-" + hashlib.sha256(component_ref.encode()).hexdigest()


def make_spdx(bom):
    root = bom["metadata"]["component"]
    packages = {}
    relationships = set()

    def add(component):
        ref = component["bom-ref"]
        identifier = spdx_id(ref)
        component_type = component.get("type")
        license_choices = component.get("licenses", [])
        expression = license_choices[0].get("expression") if len(license_choices) == 1 else None
        if not expression and len(license_choices) == 1:
            expression = license_choices[0].get("license", {}).get("id")
        package = {
            "SPDXID": identifier,
            "name": component["name"],
            "versionInfo": component["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": expression if expression and "LicenseRef-" not in expression else "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": (
                "APPLICATION" if component_type == "application"
                else "LIBRARY" if component_type == "library"
                else "OTHER"
            ),
        }
        if component.get("description"):
            package["description"] = component["description"]
        if component.get("purl"):
            package["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component["purl"],
            }]
        hashes = {"SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512", "MD5": "MD5"}
        if entries := [
            {"algorithm": hashes[entry["alg"]], "checksumValue": entry["content"]}
            for entry in component.get("hashes", []) if entry["alg"] in hashes
        ]:
            package["checksums"] = entries
        if ref in packages and packages[ref] != package:
            raise ValueError(f"duplicate component reference: {ref}")
        packages[ref] = package
        for child in component.get("components", []):
            child_ref = add(child)
            relationships.add((identifier, "CONTAINS", spdx_id(child_ref)))
        return ref

    root_ref = add(root)
    for component in bom["components"]:
        add(component)
    for edge in bom["dependencies"]:
        parent = packages[edge["ref"]]["SPDXID"]
        for child_ref in edge.get("dependsOn", []):
            relationships.add((parent, "DEPENDS_ON", packages[child_ref]["SPDXID"]))
    relationships.add(("SPDXRef-DOCUMENT", "DESCRIBES", spdx_id(root_ref)))
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).hexdigest()
    timestamp = datetime.fromisoformat(bom["metadata"]["timestamp"]).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f'{root["name"]}-{root["version"]}',
        "documentNamespace": f"https://github.com/supermarsx/ssh-perma-tunnel/sbom/{digest}",
        "creationInfo": {
            "created": timestamp,
            "creators": ["Tool: cargo-cyclonedx", "Tool: spt-spdx-export"],
        },
        "packages": sorted(packages.values(), key=lambda p: (p["name"], p["versionInfo"], p["SPDXID"])),
        "relationships": [
            {"spdxElementId": src, "relationshipType": kind, "relatedSpdxElement": dst}
            for src, kind, dst in sorted(relationships)
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cyclonedx", type=Path)
    parser.add_argument("--normalise-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    bom = json.loads(args.cyclonedx.read_text(encoding="utf-8"))
    if args.normalise_root:
        bom = normalise(bom, args.normalise_root.resolve().as_uri())
        args.cyclonedx.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    if args.output:
        args.output.write_text(json.dumps(make_spdx(bom), indent=2) + "\n", encoding="utf-8")
