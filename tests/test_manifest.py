"""Uji untuk modul parsing AndroidManifest.xml."""

from __future__ import annotations

import unittest

from apk2py.manifest import parse_manifest

from tests.helpers import build_binary_manifest, MANIFEST_XML


class TestManifest(unittest.TestCase):
    def test_plain_xml(self):
        info = parse_manifest(MANIFEST_XML.encode("utf-8"))
        self.assertEqual(info.package, "com.example.foo")
        self.assertEqual(info.version_code, 7)
        self.assertEqual(info.version_name, "2.1.0")
        self.assertIn("android.permission.INTERNET", info.permissions)
        self.assertIn("android.permission.CAMERA", info.permissions)
        self.assertEqual(info.min_sdk, 21)
        self.assertEqual(info.target_sdk, 33)
        self.assertEqual(info.application, ".MyApp")
        self.assertIn(".MainActivity", info.activities)
        self.assertIn(".SyncService", info.services)
        self.assertIn(".BootReceiver", info.receivers)
        self.assertFalse(info.has_warnings())

    def test_no_package(self):
        info = parse_manifest(
            b'<manifest><application/></manifest>'
        )
        self.assertEqual(info.package, "unknown")

    def test_empty(self):
        info = parse_manifest(b"")
        self.assertEqual(info.package, "unknown")
        self.assertTrue(info.warnings)

    def test_garbage_input_no_crash(self):
        # Bukan XML dan bukan AXML valid: tidak boleh crash.
        info = parse_manifest(b"\x00\x01\x02\x03not really xml")
        self.assertEqual(info.package, "unknown")
        self.assertIsInstance(info.permissions, list)

    def test_binary_manifest_axml(self):
        info = parse_manifest(build_binary_manifest())
        self.assertEqual(info.package, "com.example.foo")
        self.assertEqual(info.version_code, 7)
        self.assertEqual(info.version_name, "2.1.0")
        self.assertIn("android.permission.INTERNET", info.permissions)
        self.assertIn("android.permission.CAMERA", info.permissions)
        self.assertEqual(info.min_sdk, 21)
        self.assertEqual(info.target_sdk, 33)
        self.assertIn(".MainActivity", info.activities)
        self.assertIn(".SyncService", info.services)
        self.assertIn(".BootReceiver", info.receivers)

    def test_to_dict(self):
        info = parse_manifest(MANIFEST_XML.encode("utf-8"))
        data = info.to_dict()
        self.assertEqual(data["package"], "com.example.foo")
        self.assertEqual(data["version_code"], 7)
        self.assertIsInstance(data["permissions"], list)


if __name__ == "__main__":
    unittest.main()
