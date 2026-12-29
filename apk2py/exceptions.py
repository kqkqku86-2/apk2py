"""Kustom exception untuk seluruh proyek apk2py."""


class Apk2pyError(Exception):
    """Exception dasar bagi semua error apk2py."""

    def __init__(self, message: str, detail: str | None = None):
        super().__init__(message)
        self.message = message
        self.detail = detail

    def __str__(self) -> str:
        if self.detail:
            return f"{self.message} ({self.detail})"
        return self.message


class CorruptApkError(Apk2pyError):
    """Dipangkatkan ketika berkas APK bukan berkas ZIP/archive yang valid."""


class ExtractionError(Apk2pyError):
    """Dipangkatkan ketika ekstraksi isi APK gagal."""


class ManifestError(Apk2pyError):
    """Dipangkatkan ketika parsing AndroidManifest.xml gagal."""


class DexError(Apk2pyError):
    """Dipangkatkan ketika parsing bytecode DEX gagal."""


class DecompileError(Apk2pyError):
    """Dipangkatkan ketika menterjemahkan DEX ke representasi Python gagal."""
