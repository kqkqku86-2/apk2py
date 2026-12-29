"""Uji untuk modul ekstraksi APK."""

from __future__ import annotations

import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from apk2py.exceptions import CorruptApkError
from apk2py.extractor import ApkExtractor

from tests.helpers import build_minimal_apk, build_minimal_dex, MANIFEST_XML


class TestApkExtractor(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="apk2py_test_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_extract_valid_apk(self):
        apk = build_minimal_apk(self.tmp)
        archive = ApkExtractor().extract(apk)
        self.assertIn("AndroidManifest.xml", archive.files)
        self.assertIn("classes.dex", archive.files)
        self.assertEqual(archive.files["classes.dex"], build_minimal_dex())
        self.assertIsNotNone(archive.manifest)
        self.assertEqual(archive.manifest.package, "com.example.foo")
        self.assertEqual(len(archive.dex_files), 1)
        self.assertEqual(archive.dex_files[0].version, "037")

    def test_manifest_info(self):
        apk = build_minimal_apk(self.tmp)
        archive = ApkExtractor().extract(apk)
        manifest = archive.manifest
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest.version_code, 7)
        self.assertEqual(manifest.version_name, "2.1.0")
        self.assertIn("android.permission.INTERNET", manifest.permissions)
        self.assertIn("android.permission.CAMERA", manifest.permissions)
        self.assertEqual(manifest.min_sdk, 21)
        self.assertEqual(manifest.target_sdk, 33)
        self.assertIn(".MainActivity", manifest.activities)
        self.assertIn(".SyncService", manifest.services)
        self.assertIn(".BootReceiver", manifest.receivers)

    def test_corrupt_file(self):
        path = self.tmp / "korup.apk"
        path.write_bytes(b"ini bukan berkas ZIP yang valid")
        with self.assertRaises(CorruptApkError):
            ApkExtractor().extract(path)

    def test_missing_file(self):
        with self.assertRaises(CorruptApkError):
            ApkExtractor().extract(self.tmp / "tidak_ada.apk")

    def test_empty_zip(self):
        path = self.tmp / "kosong.zip"
        with zipfile.ZipFile(path, "w") as zf:
            pass
        archive = ApkExtractor().extract(path)
        self.assertEqual(archive.files, {})
        self.assertIsNone(archive.manifest)
        self.assertEqual(len(archive.dex_files), 0)
        self.assertTrue(any("tidak ditemukan" in w for w in archive.warnings))

    def test_truncated_zip_entry(self):
        path = self.tmp / "truncated.apk"
        path.write_bytes(b"PK\x03\x04")  # awal ZIP, tidak lengkap
        with self.assertRaises(CorruptApkError):
            ApkExtractor().extract(path)


if __name__ == "__main__":
    unittest.main()
