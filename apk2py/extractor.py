"""Ekstraksi isi berkas APK (struktur ZIP)."""

from __future__ import annotations

import logging
import zipfile
from pathlib import Path
from typing import Dict, Optional

from .exceptions import Apk2pyError, CorruptApkError, ExtractionError
from .manifest import parse_manifest
from .models import ApkInfo, DexFile

log = logging.getLogger("apk2py")

MANIFEST_NAME = "AndroidManifest.xml"
DEX_PREFIX = "classes"
DEX_SUFFIX = ".dex"


class ApkArchive:
    """Hasil ekstraksi berkas APK."""

    def __init__(self, path: Path, files: Dict[str, bytes]):
        self.path = Path(path)
        self.files: Dict[str, bytes] = files
        self.manifest: Optional[ApkInfo] = None
        self.dex_files: list[DexFile] = []
        self.warnings: list[str] = []

    @property
    def manifest_bytes(self) -> Optional[bytes]:
        return self.files.get(MANIFEST_NAME)

    @property
    def dex_blobs(self) -> list[tuple[str, bytes]]:
        return [
            (name, data)
            for name, data in self.files.items()
            if name.startswith(DEX_PREFIX) and name.endswith(DEX_SUFFIX)
        ]


class ApkExtractor:
    """Membuka dan mengekstrak isi berkas APK dengan aman."""

    def __init__(self, max_total_size: Optional[int] = None):
        self.max_total_size = max_total_size

    def extract(self, apk_path: str | Path) -> ApkArchive:
        path = Path(apk_path)
        if not path.exists():
            raise CorruptApkError(f"berkas tidak ditemukan: {path}")
        if not path.is_file():
            raise CorruptApkError(f"bukan berkas biasa: {path}")

        files: Dict[str, bytes] = {}
        try:
            with zipfile.ZipFile(path, "r") as zf:
                corrupt_entry = zf.testzip()
                if corrupt_entry is not None:
                    raise CorruptApkError(f"entri ZIP terkorupsi: {corrupt_entry}")
                total = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    data = zf.read(info.filename)
                    files[info.filename] = data
                    total += len(data)
                    if (
                        self.max_total_size is not None
                        and total > self.max_total_size
                    ):
                        raise ExtractionError(
                            f"ukuran total terlalu besar: {total} > {self.max_total_size}"
                        )
        except zipfile.BadZipFile as exc:
            raise CorruptApkError(
                f"bukan berkas ZIP/APK yang valid: {exc}"
            ) from exc
        except KeyError as exc:
            raise ExtractionError(f"gagal membaca entri ZIP: {exc}") from exc
        except Apk2pyError:
            raise

        archive = ApkArchive(path, files)

        manifest_data = archive.manifest_bytes
        if manifest_data is None:
            archive.warnings.append("AndroidManifest.xml tidak ditemukan dalam APK")
        else:
            try:
                archive.manifest = parse_manifest(manifest_data)
                archive.warnings.extend(archive.manifest.warnings)
            except Exception as exc:  # tolerate manifest parse failure
                log.warning("gagal mem-parsing manifest: %s", exc)
                archive.warnings.append(
                    f"manifest tidak dapat diurai sepenuhnya: {exc}"
                )

        for name, data in archive.dex_blobs:
            try:
                from .dex import parse_dex

                dex = parse_dex(data)
                archive.dex_files.append(dex)
                archive.warnings.extend(dex.warnings)
            except Exception as exc:
                log.warning("gagal mem-parsing DEX %s: %s", name, exc)
                archive.warnings.append(f"DEX {name} tidak dapat diurai: {exc}")

        return archive
