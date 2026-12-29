"""Model data untuk informasi APK dan struktur DEX."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ApkInfo:
    """Hasil pemindaian berkas APK."""

    package: str = "unknown"
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    permissions: List[str] = field(default_factory=list)
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    max_sdk: Optional[int] = None
    application: Optional[str] = None
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "package": self.package,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "permissions": list(self.permissions),
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "max_sdk": self.max_sdk,
            "application": self.application,
            "activities": list(self.activities),
            "services": list(self.services),
            "receivers": list(self.receivers),
            "providers": list(self.providers),
            "warnings": list(self.warnings),
        }

    def has_warnings(self) -> bool:
        return bool(self.warnings)


@dataclass
class DexInstruction:
    """Satu instruksi Dalvik yang sudah diurai."""

    offset: int
    raw: int
    opcode: int
    mnemonic: str
    operands: dict
    comment: str = ""


@dataclass
class DexMethod:
    """Satu method dalam berkas DEX."""

    index: int
    class_name: str
    name: str
    proto_shorty: str
    return_type: str
    parameter_types: List[str] = field(default_factory=list)
    access_flags: int = 0
    code_offset: Optional[int] = None
    registers: int = 0
    instructions: List[DexInstruction] = field(default_factory=list)
    is_external: bool = False  # tidak ada kode implementasi (native/abstract)

    def descriptor(self) -> str:
        return f"({''.join(self.parameter_types)}){self.return_type}"


@dataclass
class DexField:
    index: int
    class_name: str
    type_name: str
    name: str
    access_flags: int = 0


@dataclass
class DexClass:
    """Satu class definisi dalam DEX."""

    index: int
    name: str
    superclass: Optional[str]
    access_flags: int = 0
    source_file: Optional[str] = None
    fields: List[DexField] = field(default_factory=list)
    methods: List[DexMethod] = field(default_factory=list)


@dataclass
class DexFile:
    """Representasi seluruh berkas DEX."""

    version: str = "unknown"
    checksum: Optional[int] = None
    classes: List[DexClass] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def class_named(self, name: str) -> Optional[DexClass]:
        for klass in self.classes:
            if klass.name == name:
                return klass
        return None
