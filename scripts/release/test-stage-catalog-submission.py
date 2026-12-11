#!/usr/bin/env python3
"""Offline regression tests for catalog publishing's release trust boundary."""
import copy
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("catalog_stage", HERE / "stage-catalog-submission.py")
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)
VERSION = "0.26.58"
TAG = "26.58"
RELEASE = {
    "draft": False,
    "prerelease": False,
    "published_at": "2026-12-11T00:00:00Z",
    "tag_name": TAG,
    "assets": [
        {
            "name": name,
            "state": "uploaded",
            "size": len(name),
            "browser_download_url": f"https://github.com/{stage.REPO}/releases/download/{TAG}/{name}",
            "digest": "sha256:" + hashlib.sha256(name.encode()).hexdigest(),
        }
        for suffix in stage.ARTIFACT_SUFFIXES
        for name in (f"spt-{VERSION}-{suffix}",)
    ],
}


class CatalogStage(unittest.TestCase):
    def test_exact_published_assets(self):
        self.assertEqual(len(stage.published_assets(RELEASE, TAG)[2]), 5)

    def test_reject_unpublished_or_wrong_tag(self):
        for delta in [{"prerelease": True}, {"draft": True}, {"published_at": None}, {"tag_name": "v26.58"}]:
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                stage.published_assets(RELEASE | delta)
        with self.assertRaises(ValueError):
            stage.published_assets(RELEASE, "26.57")

    def test_reject_missing_duplicate_or_unverifiable_digest(self):
        def changed(**kw):
            release = copy.deepcopy(RELEASE)
            release["assets"][0].update(kw)
            return release
        for release in [
            changed(digest=None), changed(size=0), changed(state="new"),
            changed(browser_download_url="https://elsewhere.invalid/file"),
            RELEASE | {"assets": RELEASE["assets"][1:]},
            RELEASE | {"assets": RELEASE["assets"] + [RELEASE["assets"][0]]},
        ]:
            with self.subTest(release=release), self.assertRaises(ValueError):
                stage.published_assets(release)

    def test_stage_rejects_tampering_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for asset in RELEASE["assets"]:
                name = asset["name"]
                (root / name).write_bytes(name.encode())
            self.assertEqual(stage.stage(RELEASE, TAG, root, root / "valid"), VERSION)
            self.assertTrue((root / "valid/winget/Mariana.spt.installer.yaml").is_file())
            (root / RELEASE["assets"][1]["name"]).write_text("different bytes")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                stage.stage(RELEASE, TAG, root, root / "tampered")
            self.assertFalse((root / "tampered").exists())


if __name__ == "__main__":
    unittest.main()
