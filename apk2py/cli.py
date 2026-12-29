"""Antarmuka baris perintah (CLI) untuk apk2py."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .decompiler import decompile, render_python
from .exceptions import Apk2pyError
from .extractor import ApkExtractor


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apk2py",
        description=(
            "apk2py - mengekstrak dan menganalisis berkas APK (Android Package), "
            "menterjemahkan DEX menjadi representasi kode Python."
        ),
    )
    parser.add_argument(
        "apk",
        nargs="?",
        help="berkas APK yang akan dianalisis (diabaikan jika --interactive)",
    )
    parser.add_argument(
        "-o",
        "--output",
        choices=("text", "json"),
        default="text",
        help="format laporan (default: text)",
    )
    parser.add_argument(
        "-d",
        "--extract-dir",
        help="simpan hasil ekstraksi isi APK ke direktori ini",
    )
    parser.add_argument(
        "--no-manifest",
        action="store_true",
        help="lewati parsing AndroidManifest.xml",
    )
    parser.add_argument(
        "--no-dex",
        action="store_true",
        help="lewati parsing dan terjemahan DEX",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="mode interaktif (menu)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="tampilkan detail pemrosesan (peringatan, dll)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"apk2py {__version__}",
    )
    return parser


def _format_text_report(archive, include_manifest: bool, include_dex: bool) -> str:
    lines: List[str] = []
    lines.append("=" * 60)
    lines.append("           apk2py - Laporan Analisis APK")
    lines.append("=" * 60)
    lines.append(f"Berkas        : {archive.path}")
    lines.append(f"Ukuran        : {archive.path.stat().st_size if archive.path.exists() else 0} byte")
    lines.append(f"Entri ZIP     : {len(archive.files)}")
    lines.append("")

    if include_manifest:
        lines.append("-" * 60)
        lines.append("AndroidManifest.xml")
        lines.append("-" * 60)
        manifest = archive.manifest
        if manifest is None:
            lines.append("Tidak tersedia.")
        else:
            lines.append(f"Paket         : {manifest.package}")
            lines.append(f"Versi kode    : {manifest.version_code}")
            lines.append(f"Versi nama    : {manifest.version_name}")
            lines.append(f"minSdk        : {manifest.min_sdk}")
            lines.append(f"targetSdk     : {manifest.target_sdk}")
            lines.append(f"Aplikasi      : {manifest.application}")
            lines.append(f"Izin ({len(manifest.permissions)}):")
            for permission in manifest.permissions:
                lines.append(f"  - {permission}")
            lines.append(f"Aktivitas ({len(manifest.activities)}):")
            for activity in manifest.activities:
                lines.append(f"  - {activity}")
            lines.append(f"Layanan ({len(manifest.services)}):")
            for service in manifest.services:
                lines.append(f"  - {service}")
            lines.append(f"Penerima ({len(manifest.receivers)}):")
            for receiver in manifest.receivers:
                lines.append(f"  - {receiver}")
            if manifest.warnings:
                lines.append("Peringatan manifest:")
                for warning in manifest.warnings:
                    lines.append(f"  - {warning}")
        lines.append("")

    if include_dex:
        lines.append("-" * 60)
        lines.append("Berkas DEX (bytecode Dalvik)")
        lines.append("-" * 60)
        if not archive.dex_files:
            lines.append("Tidak ada berkas DEX.")
        for dex in archive.dex_files:
            lines.append(f"Versi DEX : {dex.version}")
            lines.append(f"Kelas     : {len(dex.classes)}")
            lines.append(f"String    : {len(dex.strings)}")
            for klass in dex.classes:
                lines.append(f"  class {klass.name}")
                if klass.superclass:
                    lines.append(f"    extends {klass.superclass}")
                lines.append(f"    field : {len(klass.fields)}, method : {len(klass.methods)}")
                for method in klass.methods:
                    external = " (eksternal)" if method.is_external else ""
                    lines.append(
                        f"      - {method.name}{method.descriptor()}{external}"
                    )
            if dex.warnings:
                lines.append("Peringatan DEX:")
                for warning in dex.warnings:
                    lines.append(f"  - {warning}")
        lines.append("")

    if archive.warnings:
        lines.append("-" * 60)
        lines.append("Peringatan")
        lines.append("-" * 60)
        for warning in archive.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append("=" * 60)
    return "\n".join(lines)


def _format_json_report(archive, include_manifest: bool, include_dex: bool) -> str:
    report: dict = {
        "berkas": str(archive.path),
        "entri_zip": len(archive.files),
        "peringatan": list(archive.warnings),
    }
    if include_manifest and archive.manifest is not None:
        report["manifest"] = archive.manifest.to_dict()
    if include_dex:
        report["dex"] = []
        for dex in archive.dex_files:
            dex_info = {
                "version": dex.version,
                "checksum": dex.checksum,
                "jumlah_class": len(dex.classes),
                "peringatan": list(dex.warnings),
                "classes": [],
            }
            for klass in dex.classes:
                class_info = {
                    "nama": klass.name,
                    "superclass": klass.superclass,
                    "source_file": klass.source_file,
                    "fields": [
                        {
                            "nama": f.name,
                            "tipe": f.type_name,
                            "akses": f.access_flags,
                        }
                        for f in klass.fields
                    ],
                    "methods": [
                        {
                            "nama": m.name,
                            "deskriptor": m.descriptor(),
                            "ekssternal": m.is_external,
                            "jumlah_instruksi": len(m.instructions),
                        }
                        for m in klass.methods
                    ],
                }
                dex_info["classes"].append(class_info)
            report["dex"].append(dex_info)
    return json.dumps(report, indent=2, ensure_ascii=False)


def analyze_apk(
    apk_path: str | Path,
    output: str = "text",
    extract_dir: Optional[str] = None,
    no_manifest: bool = False,
    no_dex: bool = False,
    verbose: bool = False,
) -> int:
    """Menjalankan analisis berkas APK. Mengembalikan kode keluar proses."""
    try:
        extractor = ApkExtractor()
        archive = extractor.extract(apk_path)
    except Apk2pyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # jangan pernah crash pakai traceback
        print(f"Error tidak terduga: {exc}", file=sys.stderr)
        return 1

    if verbose:
        print(f"Menganalisis: {archive.path}")
        print(f"Entri ZIP diekstraksi: {len(archive.files)}")
        if archive.warnings:
            print("Peringatan:")
            for warning in archive.warnings:
                print(f"  - {warning}")
        print()

    include_manifest = not no_manifest
    include_dex = not no_dex

    if output == "json":
        print(_format_json_report(archive, include_manifest, include_dex))
    else:
        print(_format_text_report(archive, include_manifest, include_dex))

    if extract_dir:
        dest = Path(extract_dir)
        dest.mkdir(parents=True, exist_ok=True)
        saved = 0
        for name, data in archive.files.items():
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            saved += 1
        print(f"\n{saved} berkas diekstrak ke: {dest}")

    if include_dex and output != "json":
        for dex in archive.dex_files:
            module = decompile(dex, source_name="classes.dex")
            python_code = render_python(module)
            print(python_code)

    return 0


def _interactive_menu(archive) -> None:
    include_dex = bool(archive.dex_files)

    while True:
        print("\n===== apk2py - Mode Interaktif =====")
        print(f"Berkas: {archive.path}")
        print("1. Lihat informasi aplikasi (manifest)")
        print("2. Lihat daftar izin")
        print("3. Lihat kelas dan method DEX")
        print("4. Lihat kode Python hasil terjemahan")
        print("5. Ekstrak semua isi APK")
        print("6. Simpan laporan JSON")
        print("0. Keluar")
        try:
            pilihan = input("Pilih menu [0-6]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nKeluar.")
            return

        if pilihan == "1":
            manifest = archive.manifest
            if manifest:
                print(f"\nPaket: {manifest.package}")
                print(f"Versi: {manifest.version_name} (kode {manifest.version_code})")
                print(f"SDK: min={manifest.min_sdk}, target={manifest.target_sdk}")
            else:
                print("\nTidak ada informasi manifest.")
        elif pilihan == "2":
            manifest = archive.manifest
            perms = manifest.permissions if manifest else []
            print(f"\nJumlah izin: {len(perms)}")
            for permission in perms:
                print(f"  - {permission}")
        elif pilihan == "3":
            if not archive.dex_files:
                print("\nTidak ada berkas DEX.")
                continue
            for dex in archive.dex_files:
                print(f"\nDEX {dex.version}: {len(dex.classes)} kelas")
                for klass in dex.classes:
                    print(f"  class {klass.name}")
                    for method in klass.methods:
                        print(f"    - {method.name}{method.descriptor()}")
        elif pilihan == "4":
            if not archive.dex_files:
                print("\nTidak ada berkas DEX.")
                continue
            for dex in archive.dex_files:
                module = decompile(dex, source_name="classes.dex")
                print(render_python(module))
        elif pilihan == "5":
            target = input("Direktori tujuan ekstraksi: ").strip() or "apk_extract"
            dest = Path(target)
            dest.mkdir(parents=True, exist_ok=True)
            saved = 0
            for name, data in archive.files.items():
                file_path = dest / name
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_bytes(data)
                saved += 1
            print(f"{saved} berkas diekstrak ke {dest}")
        elif pilihan == "6":
            target = input("Nama berkas laporan [apk2py_laporan.json]: ").strip() or "apk2py_laporan.json"
            report = {
                "berkas": str(archive.path),
                "manifest": archive.manifest.to_dict() if archive.manifest else None,
            }
            Path(target).write_text(
                json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(f"Laporan disimpan ke {target}")
        elif pilihan == "0":
            print("Sampai jumpa.")
            return
        else:
            print("Pilihan tidak valid.")


def interactive(apk_path: Optional[str] = None) -> int:
    try:
        extractor = ApkExtractor()
        archive = extractor.extract(apk_path) if apk_path else None
    except Apk2pyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if archive is None:
        print("Tidak ada berkas APK yang dimuat.")
        return 1
    _interactive_menu(archive)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.interactive or args.apk is None:
        return interactive(args.apk)

    return analyze_apk(
        apk_path=args.apk,
        output=args.output,
        extract_dir=args.extract_dir,
        no_manifest=args.no_manifest,
        no_dex=args.no_dex,
        verbose=args.verbose,
    )
