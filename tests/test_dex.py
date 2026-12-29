"""Uji untuk modul parser DEX."""

from __future__ import annotations

import unittest

from apk2py.dex import parse_dex
from apk2py.exceptions import DexError

from tests.helpers import build_minimal_dex


class TestDex(unittest.TestCase):
    def test_minimal_dex(self):
        dex = parse_dex(build_minimal_dex())
        self.assertEqual(dex.version, "037")
        self.assertGreater(len(dex.strings), 0)

        klass = dex.class_named("Lcom/example/Foo;")
        self.assertIsNotNone(klass, "class Lcom/example/Foo; harus ada")
        self.assertEqual(klass.superclass, "Ljava/lang/Object;")

        field_names = [f.name for f in klass.fields]
        self.assertIn("mValue", field_names)

        method_names = [m.name for m in klass.methods]
        self.assertIn("<init>", method_names)
        self.assertIn("bar", method_names)

        bar = next(m for m in klass.methods if m.name == "bar")
        self.assertEqual(bar.parameter_types, ["I", "I"])
        self.assertEqual(bar.return_type, "I")
        self.assertFalse(bar.is_external)
        self.assertGreaterEqual(bar.registers, 3)

        init = next(m for m in klass.methods if m.name == "<init>")
        self.assertEqual(init.parameter_types, [])
        self.assertEqual(init.return_type, "V")

        # Method bar harus memiliki dua instruksi: const/4 dan return.
        self.assertEqual(len(bar.instructions), 2)
        self.assertEqual(bar.instructions[0].mnemonic, "const/4")
        self.assertEqual(bar.instructions[1].mnemonic, "return")

    def test_invalid_magic(self):
        with self.assertRaises(DexError):
            parse_dex(b"this is not a dex file")

    def test_truncated_header(self):
        with self.assertRaises(DexError):
            parse_dex(b"dex\n037\0")

    def test_unknown_opcode_tolerated(self):
        # Ops yang tidak dikenal tidak boleh crash parser.
        dex = parse_dex(build_minimal_dex())
        for klass in dex.classes:
            for method in klass.methods:
                for insn in method.instructions:
                    self.assertIsInstance(insn.mnemonic, str)
                    self.assertIsInstance(insn.operands, dict)


if __name__ == "__main__":
    unittest.main()
