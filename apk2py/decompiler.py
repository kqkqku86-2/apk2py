"""Menterjemahkan struktur DEX menjadi representasi kode Python yang terstruktur."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .models import DexClass, DexField, DexFile, DexMethod
from .utils import human_readable_size, python_type, sanitize_identifier


@dataclass
class PyMethod:
    """Satu method dalam representasi Python."""

    name: str
    args: List[str] = field(default_factory=list)
    returns: str = "None"
    access_flags: int = 0
    is_external: bool = False
    lines: List[str] = field(default_factory=list)
    comment: str = ""


@dataclass
class PyClass:
    """Satu class dalam representasi Python."""

    name: str
    base: str = "object"
    access_flags: int = 0
    source_file: Optional[str] = None
    fields: List[DexField] = field(default_factory=list)
    methods: List[PyMethod] = field(default_factory=list)

    def python_name(self) -> str:
        raw = self.name.split("/")[-1].rstrip(";")
        return sanitize_identifier(raw) or "Kelas"


@dataclass
class PyModule:
    """Seluruh modul hasil terjemahan DEX."""

    source_dex: str = ""
    classes: List[PyClass] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def _register_name(index: int) -> str:
    return f"v{index}"


def _type_hint(descriptor: str) -> str:
    return python_type(descriptor)


def _method_python_name(method: DexMethod, is_instance: bool) -> str:
    if method.name == "<init>":
        return "__init__"
    return sanitize_identifier(method.name) or f"method_{method.index}"


def _translate_instruction(
    dex: DexFile, klass: DexClass, method: DexMethod, insn, local_names: dict
) -> List[str]:
    lines: List[str] = []
    mnemonic = insn.mnemonic
    op = insn.operands

    def reg(i: int) -> str:
        return local_names.get(i, _register_name(i))

    if mnemonic == "nop":
        lines.append("pass")
    elif mnemonic == "return-void":
        lines.append("return")
    elif mnemonic in ("return", "return-wide", "return-object"):
        lines.append(f"return {reg(op.get('vA', 0))}")
    elif mnemonic == "const/4":
        lines.append(f"{reg(op.get('vA', 0))} = {op.get('imm', 0)}")
    elif mnemonic in ("const/16", "const", "const/high16"):
        lines.append(f"{reg(op.get('vAA', 0))} = {op.get('imm', 0)}")
    elif mnemonic == "move":
        lines.append(f"{reg(op.get('vA', 0))} = {reg(op.get('vB', 0))}")
    elif mnemonic == "array-length":
        lines.append(f"{reg(op.get('vA', 0))} = len({reg(op.get('vB', 0))})")
    elif mnemonic == "new-instance":
        resolved = op.get("resolved", "?")
        lines.append(f"{reg(op.get('vAA', 0))} = {_class_short(resolved)}()")
    elif mnemonic == "check-cast":
        lines.append(f"# check-cast {reg(op.get('vAA', 0))} ke {op.get('resolved', '?')}")
    elif mnemonic == "instanceof":
        lines.append(
            f"{reg(op.get('vAA', 0))} = isinstance({reg(op.get('vAA', 0))}, {op.get('resolved', '?')})"
        )
    elif mnemonic.startswith("sget"):
        lines.append(f"{reg(op.get('vAA', 0))} = {op.get('resolved', '?')}")
    elif mnemonic.startswith("sput"):
        lines.append(f"{op.get('resolved', '?')} = {reg(op.get('vAA', 0))}")
    elif mnemonic.startswith("invoke-"):
        resolved = op.get("resolved", "?")
        vaa = op.get("vAA", 0)
        if mnemonic.endswith("/range"):
            args = [reg(i) for i in range(max(0, vaa - 1))]
            target = reg(vaa - 1) if vaa > 0 else ""
        else:
            args = [reg(i) for i in range(max(0, vaa - 1))]
            target = reg(vaa - 1) if vaa > 0 else ""
        call = f"{target}.{resolved}({', '.join(args)})" if target else f"{resolved}({', '.join(args)})"
        if mnemonic in ("invoke-virtual", "invoke-super", "invoke-direct", "invoke-interface",
                        "invoke-virtual/range", "invoke-super/range", "invoke-direct/range",
                        "invoke-interface/range") and vaa > 0:
            lines.append(f"{reg(vaa)} = {call}")
        else:
            lines.append(f"{call}")
    elif mnemonic == "throw":
        lines.append(f"raise {reg(op.get('vA', 0))}")
    elif mnemonic in ("monitor-enter", "monitor-exit"):
        lines.append(f"# synchronized({reg(op.get('vA', 0))})")
    elif mnemonic == "neg-int":
        lines.append(f"{reg(op.get('vA', 0))} = -{reg(op.get('vA', 0))}")
    elif mnemonic in ("add-int", "sub-int", "mul-int", "div-int", "rem-int",
                      "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int"):
        op_map = {
            "add-int": "+", "sub-int": "-", "mul-int": "*", "div-int": "//",
            "rem-int": "%", "and-int": "&", "or-int": "|", "xor-int": "^",
            "shl-int": "<<", "shr-int": ">>", "ushr-int": ">>",
        }
        lines.append(
            f"{reg(op.get('vA', 0))} = {reg(op.get('vB', 0))} {op_map[mnemonic]} {reg(op.get('vCCCC', 0))}"
        )
    elif mnemonic in ("goto", "goto/16", "goto/32"):
        lines.append(f"goto {op.get('target', 0)}  # label lompat")
    elif mnemonic.startswith("if-"):
        op_map = {
            "if-eq": "==", "if-ne": "!=", "if-lt": "<", "if-ge": ">=",
            "if-gt": ">", "if-le": "<=", "if-eqz": "== 0", "if-nez": "!= 0",
            "if-ltz": "< 0", "if-gtz": "> 0", "if-lez": "<= 0", "if-gez": ">= 0",
        }
        cond = op_map.get(mnemonic, "")
        lines.append(f"if {reg(op.get('vA', 0))} {cond}: goto {op.get('target', 0)}")
    elif mnemonic in ("packed-switch", "sparse-switch"):
        lines.append(f"# {mnemonic} (tabel lompatan, 0x{insn.raw:04X})")
    elif mnemonic.startswith("0x"):
        lines.append(f"# instruksi mentah 0x{insn.raw:04X} ({insn.comment})")
    else:
        args = ", ".join(str(v) for k, v in sorted(op.items()) if k not in ("resolved",))
        lines.append(f"# {mnemonic}({args})  # {insn.comment}")
    return lines


def _class_short(descriptor: str) -> str:
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].split("/")[-1]
    return descriptor


def _translate_method(
    klass: DexClass, method: DexMethod, is_instance: bool
) -> PyMethod:
    py = PyMethod(
        name=_method_python_name(method, is_instance),
        access_flags=method.access_flags,
        is_external=method.is_external,
    )

    hint = _type_hint(method.return_type)
    py.returns = hint if hint != "void" else "None"

    if method.is_external:
        py.comment = (
            f"eksternal (native/abstract), akses: {method.access_flags:#x}"
        )
        py.lines.append("pass")
        return py

    # Argumen method.
    if is_instance:
        py.args.append("self")
    params = method.parameter_types
    for idx, ptype in enumerate(params, start=1 if is_instance else 0):
        py.args.append(f"{_register_name(idx)}: {_type_hint(ptype)}")

    # Map register -> nama Python (self = v0 untuk instance method).
    local_names: dict = {}
    if is_instance:
        local_names[0] = "self"
    for idx in range(1, len(params) + 1):
        local_names[idx] = _register_name(idx)

    for insn in method.instructions:
        for line in _translate_instruction(
            None, klass, method, insn, local_names
        ):
            py.lines.append("    " + line if line and not line.startswith("#") else line)

    if not py.lines:
        py.lines.append("pass")
    return py


def _translate_class(dex_class: DexClass) -> PyClass:
    base = dex_class.superclass or "java.lang.Object"
    py = PyClass(
        name=dex_class.name,
        base=_class_short(base),
        access_flags=dex_class.access_flags,
        source_file=dex_class.source_file,
    )
    for field in dex_class.fields:
        py.fields.append(field)
    is_instance = not (dex_class.access_flags & 0x200)  # tidak ada flag interface
    for method in dex_class.methods:
        py.methods.append(_translate_method(dex_class, method, is_instance))
    return py


def decompile(dex: DexFile, source_name: str = "classes.dex") -> PyModule:
    """Menerjemahkan seluruh DexFile menjadi PyModule."""
    module = PyModule(source_dex=source_name)
    for dex_class in dex.classes:
        try:
            module.classes.append(_translate_class(dex_class))
        except Exception as exc:  # tolerate error per-class
            module.warnings.append(
                f"class {dex_class.name} tidak dapat diterjemahkan: {exc}"
            )
    module.warnings.extend(dex.warnings)
    return module


def render_python(module: PyModule) -> str:
    """Merender PyModule menjadi source code Python sebagai string."""
    out: List[str] = []
    out.append(f"# Hasil terjemahan dari: {module.source_dex}")
    out.append("# Dihasilkan oleh apk2py - representasi struktur, bukan kode yang siap jalankan")
    out.append("")
    if module.warnings:
        out.append("# Peringatan:")
        for warning in module.warnings:
            out.append(f"#  - {warning}")
        out.append("")

    for py_class in module.classes:
        flags = ""
        if py_class.access_flags:
            flags = f"  # akses: {py_class.access_flags:#x}"
        out.append(f"class {py_class.python_name()}({py_class.base}):{flags}")
        if py_class.source_file:
            out.append(f'    """Sumber: {py_class.source_file}"""')
        if py_class.fields:
            out.append("    # Field:")
            for field in py_class.fields:
                out.append(
                    f"    #   {field.name}: {python_type(field.type_name)} "
                    f"(akses: {field.access_flags:#x})"
                )
        if not py_class.methods:
            out.append("    pass")
        for py_method in py_class.methods:
            decorator = "@staticmethod" if py_method.access_flags & 0x0008 else ""
            if decorator:
                out.append(decorator)
            if py_method.is_external:
                out.append(f"    def {py_method.name}({', '.join(py_method.args)}) -> {py_method.returns}:")
                out.append(f"        # {py_method.comment}")
                out.append("        pass")
            else:
                out.append(
                    f"    def {py_method.name}({', '.join(py_method.args)}) -> {py_method.returns}:"
                )
                if py_method.comment:
                    out.append(f"        # {py_method.comment}")
                for line in py_method.lines:
                    out.append(line)
        out.append("")
    return "\n".join(out)
