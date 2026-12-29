"""apk2py - Android Package Kit to Python.

Modular CLI tool untuk mengekstrak, menganalisis, dan menterjemahkan
berkas APK (Android Package) menjadi representasi kode Python.

Fitur utama:
    * Ekstraksi isi APK (struktur ZIP)
    * Parsing AndroidManifest.xml (nama paket, versi, izin)
    * Parsing DEX bytecode -> struktur class/method Python
    * Penanganan error yang kuat untuk APK korup atau terobfuskasi
"""

__version__ = "1.0.0"

from .exceptions import (  # noqa: F401
    Apk2pyError,
    CorruptApkError,
    ExtractionError,
    ManifestError,
    DexError,
    DecompileError,
)

from .models import ApkInfo, DexClass, DexField, DexFile, DexMethod  # noqa: F401

__all__ = [
    "__version__",
    "Apk2pyError",
    "CorruptApkError",
    "ExtractionError",
    "ManifestError",
    "DexError",
    "DecompileError",
    "ApkInfo",
    "DexClass",
    "DexField",
    "DexFile",
    "DexMethod",
]
