"""Uji untuk modul terjemahan DEX ke representasi Python."""

from __future__ import annotations

import unittest

from apk2py.decompiler import decompile, render_python
from apk2py.dex import parse_dex

from tests.helpers import build_minimal_dex


class TestDecompiler(unittest.TestCase):
    def test_render_minimal(self):
        dex = parse_dex(build_minimal_dex())
        module = decompile(dex)
        source = render_python(module)

        self.assertIn("classes.dex", source)
        self.assertIn("class Foo", source)
        self.assertIn("Object", source)
        self.assertIn("def __init__", source)
        self.assertIn("def bar", source)
        self.assertIn("v2 = 1", source)
        self.assertIn("return v2", source)

    def test_structured_module(self):
        dex = parse_dex(build_minimal_dex())
        module = decompile(dex)
        self.assertEqual(len(module.classes), 1)
        py_class = module.classes[0]
        self.assertEqual(py_class.name, "Lcom/example/Foo;")
        self.assertEqual(py_class.base, "Object")
        method_names = [m.name for m in py_class.methods]
        self.assertIn("__init__", method_names)
        self.assertIn("bar", method_names)
        bar = next(m for m in py_class.methods if m.name == "bar")
        self.assertEqual(bar.returns, "int")


if __name__ == "__main__":
    unittest.main()
