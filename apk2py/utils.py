"""Utilitas umum untuk apk2py."""

from __future__ import annotations

import re


ACCESS_FLAGS_CLASS = {
    0x0001: "public",
    0x0010: "final",
    0x0020: "super",
    0x0200: "interface",
    0x0400: "abstract",
    0x2000: "annotation",
    0x4000: "enum",
}

ACCESS_FLAGS_METHOD = {
    0x0001: "public",
    0x0002: "private",
    0x0004: "protected",
    0x0008: "static",
    0x0010: "final",
    0x0020: "synchronized",
    0x0040: "bridge",
    0x0080: "varargs",
    0x0100: "native",
    0x0400: "abstract",
    0x0800: "strict",
    0x1000: "synthetic",
    0x10000: "constructor",
    0x20000: "declared_synchronized",
}

ACCESS_FLAGS_FIELD = {
    0x0001: "public",
    0x0002: "private",
    0x0004: "protected",
    0x0008: "static",
    0x0010: "final",
    0x0040: "volatile",
    0x0080: "transient",
    0x1000: "synthetic",
    0x4000: "enum",
}


def format_access_flags(flags: int, kind: str = "method") -> str:
    table = {
        "class": ACCESS_FLAGS_CLASS,
        "method": ACCESS_FLAGS_METHOD,
        "field": ACCESS_FLAGS_FIELD,
    }.get(kind, ACCESS_FLAGS_METHOD)
    names = [name for bit, name in sorted(table.items()) if flags & bit]
    return ", ".join(names) if names else str(flags)


_PRIMITIVE_MAP = {
    "V": "void",
    "Z": "bool",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}


def python_type(descriptor: str) -> str:
    """Mengubah deskriptor tipe DEX menjadi tipe Python yang mudah dibaca."""
    if descriptor in _PRIMITIVE_MAP:
        return _PRIMITIVE_MAP[descriptor]
    if descriptor.startswith("["):
        return "list[" + python_type(descriptor[1:]) + "]"
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


def sanitize_identifier(name: str) -> str:
    """Membuat nama identifier Python yang aman dari string sembarang."""
    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", name)
    if cleaned and cleaned[0].isdigit():
        cleaned = "_" + cleaned
    return cleaned or "_"


def human_readable_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num) < 1024:
            if unit == "B":
                return f"{num} {unit}"
            return f"{num:.2f} {unit}"
        num /= 1024
    return f"{num:.2f} TB"


def escape_py_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace('"', '\\"')
    )
