"""Uji untuk antarmuka baris perintah (CLI)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args, input_text: str = None):
    return subprocess.run(
        [sys.executable, "-m", "apk2py", *args],
        cwd=ROOT,
        input=input_text,
        text=True,
        capture_output=True,
    )


from tests.helpers import build_minimal_apk, build_minimal_dex, MANIFEST_XML


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="apk2py_cli_"))
        cls.apk = build_minimal_apk(cls.tmp, MANIFEST_XML, build_minimal_dex())

    @classmethod
    def tearDownClass(cls):
        import shutil

        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_help(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("apk2py", result.stdout)

    def test_text_output(self):
        result = run_cli(str(self.apk))
        self.assertEqual(result.returncode, 0)
        self.assertIn("com.example.foo", result.stdout)
        self.assertIn("android.permission.INTERNET", result.stdout)
        self.assertIn("class Foo", result.stdout)

    def test_json_output(self):
        result = run_cli(str(self.apk), "-o", "json")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["manifest"]["package"], "com.example.foo")
        self.assertEqual(data["manifest"]["version_code"], 7)
        self.assertEqual(len(data["manifest"]["permissions"]), 2)

    def test_extract_dir(self):
        out_dir = self.tmp / "ekstraksi"
        result = run_cli(str(self.apk), "-d", str(out_dir))
        self.assertEqual(result.returncode, 0)
        self.assertTrue((out_dir / "AndroidManifest.xml").exists())
        self.assertTrue((out_dir / "classes.dex").exists())

    def test_corrupt_apk_no_crash(self):
        bad = self.tmp / "bad.apk"
        bad.write_bytes(b"bukan berkas apk")
        result = run_cli(str(bad))
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertNotIn("Traceback", combined)
        self.assertIn("Error", result.stderr)

    def test_interactive_show_info(self):
        result = run_cli("-i", str(self.apk), input_text="1\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("com.example.foo", result.stdout)

    def test_interactive_no_apk(self):
        result = run_cli("-i", input_text="0\n")
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
