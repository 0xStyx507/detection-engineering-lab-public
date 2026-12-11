import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from detection_lab.bundle import ARCHIVE, ASSETS, MANIFEST, build_bundle
from detection_lab.demo import export_demo


class BundleTests(unittest.TestCase):
    def test_archive_and_manifest_are_reproducible_and_allowlisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second, plain = (root / name for name in ("first", "second", "plain"))
            build_bundle(first)
            build_bundle(second)
            export_demo(plain)
            before = (first / ARCHIVE).read_bytes()
            self.assertEqual(before, (second / ARCHIVE).read_bytes())
            manifest = (first / MANIFEST).read_text(encoding="ascii")
            self.assertTrue(re.fullmatch(r"[a-f0-9]{64}  demo\.zip\n", manifest))
            self.assertEqual(manifest, (second / MANIFEST).read_text(encoding="ascii"))
            self.assertEqual(manifest.split()[0], hashlib.sha256(before).hexdigest())
            self.assertNotEqual(manifest.split()[0], hashlib.sha256(before + b"fixture mismatch").hexdigest())
            with ZipFile(first / ARCHIVE) as archive:
                self.assertEqual(archive.namelist(), list(ASSETS))
                for item in archive.infolist():
                    self.assertEqual(item.date_time, (1980, 1, 1, 0, 0, 0))
                    self.assertEqual(archive.read(item), (plain / item.filename).read_bytes())
