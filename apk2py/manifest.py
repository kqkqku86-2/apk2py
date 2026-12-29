"""Parsing AndroidManifest.xml (teks dan biner/AXML)."""

from __future__ import annotations

import logging
import struct
from typing import Optional
from xml.etree import ElementTree as ET

from .exceptions import ManifestError
from .models import ApkInfo

log = logging.getLogger("apk2py")

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Chunk type AXML.
CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_IDS = 0x0008
CHUNK_XML = 0x0003

# Sub-chunk XML.
NS_START = 0x0100
NS_END = 0x0101
TAG_START = 0x0102
TAG_END = 0x0103
TEXT = 0x00CD

# Tipe nilai (TypedValue).
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DYNAMIC_REFERENCE = 0x05
TYPE_DYNAMIC_ATTRIBUTE = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attr(elem: ET.Element, name: str) -> Optional[str]:
    return elem.attrib.get(f"{{{ANDROID_NS}}}{name}") or elem.attrib.get(name)


def _parse_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_xml_root(root: ET.Element) -> ApkInfo:
    info = ApkInfo()
    if _local(root.tag) != "manifest":
        return info

    info.package = _attr(root, "package") or "unknown"
    info.version_code = _parse_int(_attr(root, "versionCode"))
    info.version_name = _attr(root, "versionName")

    for child in root:
        tag = _local(child.tag)
        if tag == "uses-permission":
            name = _attr(child, "name")
            if name:
                info.permissions.append(name)
        elif tag == "uses-sdk":
            info.min_sdk = _parse_int(_attr(child, "minSdkVersion"))
            info.target_sdk = _parse_int(_attr(child, "targetSdkVersion"))
            info.max_sdk = _parse_int(_attr(child, "maxSdkVersion"))
        elif tag == "application":
            info.application = _attr(child, "name")
            for app_child in child:
                atag = _local(app_child.tag)
                name = _attr(app_child, "name")
                if not name:
                    continue
                if atag == "activity":
                    info.activities.append(name)
                elif atag == "service":
                    info.services.append(name)
                elif atag == "receiver":
                    info.receivers.append(name)
                elif atag == "provider":
                    info.providers.append(name)
    return info


class _StringPool:
    """Tabel string pool AXML."""

    def __init__(self, data: bytes, start: int):
        self.data = data
        self.strings: list[str] = []
        pos = start + 4  # isi chunk dimulai setelah header 4 byte (type + size)
        try:
            (
                string_count,
                _style_count,
                flags,
                strings_start,
                _styles_start,
            ) = struct.unpack_from("<IIIII", data, pos)
        except struct.error:
            return
        pos += 20
        try:
            ids = struct.unpack_from(
                f"<{string_count}I", data, pos
            )
        except struct.error:
            ids = []

        utf8 = bool(flags & 0x100)
        base = start + 4 + strings_start
        for off in ids:
            abs_off = base + off
            try:
                (size,) = struct.unpack_from("<H", data, abs_off)
            except struct.error:
                break
            s_off = abs_off + 2
            raw = data[s_off : s_off + (size * 2 if not utf8 else size)]
            try:
                value = raw.decode("utf-8" if utf8 else "utf-16-le", errors="replace")
            except UnicodeDecodeError:
                value = ""
            self.strings.append(value)

    def get(self, index: Optional[int]) -> Optional[str]:
        if index is None:
            return None
        if 0 <= index < len(self.strings):
            return self.strings[index]
        return None


def _resolve_typed_value(
    pool: _StringPool, typed_value: int, raw_value: Optional[int]
) -> str:
    vtype = (typed_value >> 24) & 0xFF
    data = typed_value & 0xFFFFFF
    if vtype == TYPE_STRING:
        value = pool.get(raw_value if raw_value is not None else data)
        return value if value is not None else f"@string/0x{data:06X}"
    if vtype == TYPE_REFERENCE:
        return f"@0x{data:08X}" if data else "@null"
    if vtype == TYPE_INT_DEC:
        return str(data)
    if vtype == TYPE_INT_HEX:
        return f"0x{data:08X}"
    if vtype == TYPE_INT_BOOLEAN:
        return "true" if data else "false"
    if vtype == TYPE_FLOAT:
        try:
            return repr(
                struct.unpack("<f", struct.pack("<I", data))[0]
            )
        except struct.error:
            return f"0x{data:08X}"
    return f"0x{typed_value:08X}"


def _parse_xml_chunk(data: bytes, pool: _StringPool) -> Optional[dict]:
    """Mengurai isi chunk XML (0x0003) menjadi pohon elemen sederhana."""
    root: Optional[dict] = None
    stack: list[dict] = []
    namespaces: list[tuple[Optional[str], Optional[str]]] = []

    pos = 4  # isi chunk dimulai setelah header 4 byte (type + size)
    size = len(data)
    while pos + 4 <= size:
        try:
            chunk_type, chunk_size = struct.unpack_from("<HH", data, pos)
        except struct.error:
            break
        if chunk_size < 4 or pos + chunk_size > size:
            break

        if chunk_type == NS_START:
            try:
                prefix_idx, uri_idx = struct.unpack_from("<II", data, pos + 4)
            except struct.error:
                prefix_idx = uri_idx = 0
            namespaces.append((pool.get(prefix_idx), pool.get(uri_idx)))

        elif chunk_type == NS_END:
            if namespaces:
                namespaces.pop()

        elif chunk_type == TAG_START:
            try:
                (
                    _line,
                    name_idx,
                    _attr_start,
                    attr_size,
                    _attr_flags,
                    _attr_value,
                ) = struct.unpack_from("<IIHHII", data, pos + 4)
            except struct.error:
                break
            name = pool.get(name_idx) or "?"
            attrs: dict[str, str] = {}
            attr_pos = pos + 24  # setelah bagian header tetap 20 byte + sub-header 4 byte
            for _ in range(attr_size):
                if attr_pos + 12 > size:
                    break
                try:
                    a_name_idx, a_raw_idx, a_typed = struct.unpack_from(
                        "<III", data, attr_pos
                    )
                except struct.error:
                    break
                a_name = pool.get(a_name_idx) or f"attr_0x{a_name_idx:0X}"
                raw_value = pool.get(a_raw_idx)
                attrs[a_name] = _resolve_typed_value(pool, a_typed, a_raw_idx)
                attr_pos += 12

            element: dict = {"tag": name, "attrs": attrs, "children": []}
            if stack:
                stack[-1]["children"].append(element)
            else:
                root = element
            stack.append(element)

        elif chunk_type == TAG_END:
            if stack:
                stack.pop()

        elif chunk_type == TEXT:
            if stack:
                try:
                    (text_idx,) = struct.unpack_from("<I", data, pos + 4)
                except struct.error:
                    text_idx = 0
                stack[-1]["_text"] = pool.get(text_idx)

        pos += chunk_size

    return root


def _parse_binary_xml(data: bytes) -> ApkInfo:
    """Mengurai AXML (binary XML) yang ada di dalam APK."""

    if len(data) < 8:
        raise ManifestError("berkas terlalu pendek untuk berupa AXML")

    pools: list[_StringPool] = []
    root: Optional[dict] = None
    pos = 0
    size = len(data)
    while pos + 8 <= size:
        try:
            chunk_type, chunk_size = struct.unpack_from("<HH", data, pos)
        except struct.error:
            break
        if chunk_size < 8 or pos + chunk_size > size:
            break

        if chunk_type == CHUNK_STRING_POOL:
            pool = _StringPool(data, pos)
            if pool.strings:
                pools.append(pool)
        elif chunk_type == CHUNK_XML:
            pool = pools[-1] if pools else _StringPool(data, 0)
            tree = _parse_xml_chunk(data[pos:], pool)
            if tree is not None:
                root = tree

        pos += chunk_size

    if root is None:
        raise ManifestError("tidak ditemukan chunk XML dalam berkas AXML")
    return _info_from_tree(root)


def _attr_get(element: dict, *names: str) -> Optional[str]:
    for name in names:
        value = element.get(name)
        if value is not None:
            return value
    return None


def _info_from_tree(root: dict) -> ApkInfo:
    info = ApkInfo()
    if root.get("tag") != "manifest":
        return info

    attrs = root.get("attrs", {})
    info.package = attrs.get("package") or attrs.get("android:package") or "unknown"
    info.version_code = _parse_int(
        attrs.get("versionCode") or attrs.get("android:versionCode")
    )
    info.version_name = (
        attrs.get("versionName") or attrs.get("android:versionName")
    )

    for child in root.get("children", []):
        tag = child.get("tag")
        catt = child.get("attrs", {})
        if tag == "uses-permission":
            name = _attr_get(catt, "name", "android:name")
            if name:
                info.permissions.append(name)
        elif tag == "uses-sdk":
            info.min_sdk = _parse_int(
                _attr_get(catt, "minSdkVersion", "android:minSdkVersion")
            )
            info.target_sdk = _parse_int(
                _attr_get(catt, "targetSdkVersion", "android:targetSdkVersion")
            )
            info.max_sdk = _parse_int(
                _attr_get(catt, "maxSdkVersion", "android:maxSdkVersion")
            )
        elif tag == "application":
            info.application = _attr_get(catt, "name", "android:name")
            for app_child in child.get("children", []):
                atag = app_child.get("tag")
                aattrs = app_child.get("attrs", {})
                name = _attr_get(aattrs, "name", "android:name")
                if not name:
                    continue
                if atag == "activity":
                    info.activities.append(name)
                elif atag == "service":
                    info.services.append(name)
                elif atag == "receiver":
                    info.receivers.append(name)
                elif atag == "provider":
                    info.providers.append(name)
    return info


def parse_manifest(data: bytes) -> ApkInfo:
    """Mengurai isi AndroidManifest.xml.

    Coba terlebih dahulu sebagai XML teks, lalu sebagai AXML biner.
    Tidak pernah melempar exception untuk input yang tidak dikenal —
    mengembalikan ApkInfo dengan catatan peringatan alih-alih crash.
    """
    info = ApkInfo()
    if not data:
        info.warnings.append("AndroidManifest.xml kosong")
        return info

    # Coba XML teks biasa.
    try:
        root = ET.fromstring(data)
        return _parse_xml_root(root)
    except ET.ParseError as exc:
        log.debug("manifest bukan XML teks: %s", exc)

    # Coba AXML biner. Struktur yang tidak dikenal tidak boleh crash alat;
    # catat sebagai peringatan dan kembalikan informasi parsial.
    try:
        return _parse_binary_xml(data)
    except (ManifestError, Exception) as exc:  # toleransi kerusakan struktural
        log.warning("gagal mengurai AXML: %s", exc)
        info.warnings.append(f"manifest tidak dapat diurai sepenuhnya: {exc}")
        return info
