"""Helpers pembangun fixture untuk uji apk2py."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.example.foo"
          android:versionCode="7"
          android:versionName="2.1.0"
          xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:name=".MyApp" android:label="@string/app">
    <activity android:name=".MainActivity"/>
    <service android:name=".SyncService"/>
    <receiver android:name=".BootReceiver"/>
  </application>
</manifest>
"""


def build_minimal_dex() -> bytes:
    """Berkas DEX minimal yang valid: class Lcom/example/Foo; dengan
    satu field mValue dan dua method (<init> dan bar).

    Method bar berisi:
        const/4 v2, #1
        return v2
    """
    strings = [
        "Ljava/lang/Object;",   # 0
        "Lcom/example/Foo;",    # 1
        "I",                    # 2
        "V",                    # 3
        "<init>",               # 4
        "()V",                  # 5
        "bar",                  # 6
        "(II)I",                # 7
        "mValue",               # 8
    ]

    data_region = bytearray()
    string_offs = []
    for s in strings:
        string_offs.append(len(data_region))
        data_region += _uleb(len(s)) + s.encode("utf-16-le")

    BASE = 112 + 132  # offset awal data region dalam berkas DEX

    def region(off: int) -> int:
        return BASE + off

    sec = bytearray()
    # string_ids (9)
    for off in string_offs:
        sec += struct.pack("<I", region(off))
    # type_ids (4): Foo, Object, I, V (indeks ke strings 0..3)
    for idx in range(4):
        sec += struct.pack("<I", idx)
    # proto_ids (2): ()V -> V ; (II)I -> I
    sec += struct.pack("<III", 5, 3, 0)
    sec += struct.pack("<III", 7, 2, 0)  # params_off diisi di bawah
    # field_ids (1): mValue (class Foo=1, tipe I=2, nama string 8)
    sec += struct.pack("<HHI", 1, 2, 8)
    # method_ids (2): <init> dan bar (class Foo=1)
    sec += struct.pack("<HHI", 1, 0, 4)
    sec += struct.pack("<HHI", 1, 1, 6)
    # class_defs (1): Foo(1) extends Object(0), tanpa source file (0xFFFFFFFF)
    sec += struct.pack("<IIIIIIII", 1, 0x0001, 0, 0, 0xFFFFFFFF, 0, 0, 0)

    def align(buf: bytearray) -> None:
        pad = (-len(buf)) % 4
        buf += b"\x00" * pad

    # Parameter proto (II)I
    align(data_region)
    params_region_off = len(data_region)
    data_region += _uleb(2)
    data_region += struct.pack("<HH", 2, 2)  # Int, Int

    # class_data
    class_data = bytearray()
    class_data += bytes([0, 1, 1, 1])  # static 0, instance 1, direct 1, virtual 1
    class_data += bytes([0, 0x01])     # field mValue: delta 0, access public
    class_data += bytes([0, 0x01])     # direct <init>: delta 0, access public
    init_code_off_pos = len(class_data)
    class_data += b"\x00\x00"          # placeholder code_off (2 byte uleb)
    class_data += bytes([1, 0x01])     # virtual bar: delta 1, access public
    bar_code_off_pos = len(class_data)
    class_data += b"\x00\x00"          # placeholder code_off

    align(data_region)
    class_data_region_off = len(data_region)
    data_region += class_data

    # code item <init>: return-void
    align(data_region)
    init_code_region_off = len(data_region)
    data_region += struct.pack("<HHHH", 1, 1, 0, 0)
    data_region += struct.pack("<IH", 0, 1)
    data_region += struct.pack("<H", 0x020F)  # return v2

    # code item bar: const/4 v2, #1 ; return v2
    align(data_region)
    bar_code_region_off = len(data_region)
    data_region += struct.pack("<HHHH", 3, 2, 0, 0)
    data_region += struct.pack("<IH", 0, 2)
    data_region += struct.pack("<H", 0x1212)  # const/4 v2, #1
    data_region += struct.pack("<H", 0x020F)  # return v2

    # Patch offset absolut dalam sec (sec dimulai pada offset berkas 112).
    sec[72:76] = struct.pack("<I", region(params_region_off))      # proto params_off
    sec[124:128] = struct.pack("<I", region(class_data_region_off))  # class_data_off
    init_uleb = _uleb(region(init_code_region_off))
    bar_uleb = _uleb(region(bar_code_region_off))
    # class_data sudah disalin ke data_region dengan placeholder 2-byte,
    # panjang uleb aktual juga 2 byte, pasang langsung di data_region.
    data_region[
        class_data_region_off + init_code_off_pos : class_data_region_off + init_code_off_pos + 2
    ] = init_uleb
    data_region[
        class_data_region_off + bar_code_off_pos : class_data_region_off + bar_code_off_pos + 2
    ] = bar_uleb

    file_size = 112 + len(sec) + len(data_region)
    header = bytearray()
    header += b"dex\n037\0"
    header += struct.pack("<I", 0)       # checksum
    header += b"\x00" * 20               # signature
    header += struct.pack(
        "<20I",
        file_size, 112, 0x12345678,      # file_size, header_size, endian_tag
        0, 0, 0,                         # link_size, link_off, map_off
        9, 112,                          # string_ids
        4, 148,                          # type_ids
        2, 164,                          # proto_ids
        1, 188,                          # field_ids
        2, 196,                          # method_ids
        1, 212,                          # class_defs
        len(data_region),                # data_size
        BASE,                            # data_off
    )
    return bytes(header + sec + data_region)


def build_minimal_apk(tmp_path: Path, manifest_xml: str = MANIFEST_XML, dex_bytes: bytes = None) -> Path:
    """Membangun berkas APK (ZIP) uji di tmp_path."""
    if dex_bytes is None:
        dex_bytes = build_minimal_dex()
    apk = tmp_path / "test.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml)
        zf.writestr("classes.dex", dex_bytes)
    return apk


# --- AXML (binary XML) manifest untuk uji parser biner ---

CHUNK_STRING_POOL = 0x0001
CHUNK_XML = 0x0003
NS_START = 0x0100
NS_END = 0x0101
TAG_START = 0x0102
TAG_END = 0x0103
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10


def _chunk(chunk_type: int, content: bytes) -> bytes:
    return struct.pack("<HH", chunk_type, len(content) + 4) + content


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


def _string_entry(s: str) -> bytes:
    body = struct.pack("<H", len(s)) + _utf16(s)
    pad = (-len(body)) % 4
    return body + b"\x00" * pad


def build_binary_manifest() -> bytes:
    """Membangun AXML (binary XML) AndroidManifest.xml minimal yang valid."""
    strings = [
        "android",                                                           # 0 prefix
        "http://schemas.android.com/apk/res/android",                        # 1 uri
        "manifest",                                                          # 2
        "application",                                                       # 3
        "activity",                                                          # 4
        "service",                                                           # 5
        "receiver",                                                          # 6
        "uses-permission",                                                   # 7
        "uses-sdk",                                                          # 8
        "package",                                                           # 9
        "versionCode",                                                       # 10
        "versionName",                                                       # 11
        "name",                                                              # 12
        "minSdkVersion",                                                     # 13
        "targetSdkVersion",                                                  # 14
        "com.example.foo",                                                   # 15
        "2.1.0",                                                             # 16
        "7",                                                                 # 17
        "android.permission.INTERNET",                                       # 18
        "android.permission.CAMERA",                                         # 19
        ".MainActivity",                                                     # 20
        ".SyncService",                                                      # 21
        ".BootReceiver",                                                     # 22
    ]

    data_region = bytearray()
    offs = []
    for s in strings:
        offs.append(len(data_region))
        data_region += _string_entry(s)

    strings_start = 20 + 4 * len(strings)
    pool_content = struct.pack("<IIIII", len(strings), 0, 0, strings_start, 0)
    for off in offs:
        pool_content += struct.pack("<I", off)
    pool_content += data_region
    string_pool = _chunk(CHUNK_STRING_POOL, pool_content)

    def typed_str(idx: int) -> bytes:
        return _u32((TYPE_STRING << 24) | idx)

    def typed_int(value: int) -> bytes:
        return _u32((TYPE_INT_DEC << 24) | value)

    def tag_start(name_idx: int, attrs):
        # attrs: list of (name_idx, raw_idx, typed_value_bytes)
        body = (
            _u32(0)
            + _u32(name_idx)
            + struct.pack("<HH", 8, len(attrs))
            + _u32(0)
            + _u32(0)
        )
        for a_name, a_raw, a_typed in attrs:
            body += _u32(a_name) + _u32(a_raw if a_raw is not None else 0) + a_typed
        return _chunk(TAG_START, body)

    xml = bytearray()
    xml += _chunk(NS_START, _u32(0) + _u32(1))  # namespace android

    xml += tag_start(  # manifest: package, versionCode, versionName
        2,
        [
            (9, 15, typed_str(15)),        # package = com.example.foo
            (10, None, typed_int(7)),      # versionCode = 7 (integer)
            (11, 16, typed_str(16)),       # versionName = 2.1.0
        ],
    )
    xml += tag_start(7, [(12, 18, typed_str(18))])  # uses-permission INTERNET
    xml += _chunk(TAG_END, _u32(0) + _u32(7))
    xml += tag_start(7, [(12, 19, typed_str(19))])  # uses-permission CAMERA
    xml += _chunk(TAG_END, _u32(0) + _u32(7))
    xml += tag_start(8, [(13, None, typed_int(21)), (14, None, typed_int(33))])  # uses-sdk
    xml += _chunk(TAG_END, _u32(0) + _u32(8))
    xml += tag_start(3, [])  # application
    xml += tag_start(4, [(12, 20, typed_str(20))])  # activity .MainActivity
    xml += _chunk(TAG_END, _u32(0) + _u32(4))
    xml += tag_start(5, [(12, 21, typed_str(21))])  # service .SyncService
    xml += _chunk(TAG_END, _u32(0) + _u32(5))
    xml += tag_start(6, [(12, 22, typed_str(22))])  # receiver .BootReceiver
    xml += _chunk(TAG_END, _u32(0) + _u32(6))
    xml += _chunk(TAG_END, _u32(0) + _u32(3))  # end application
    xml += _chunk(TAG_END, _u32(0) + _u32(2))  # end manifest
    xml += _chunk(NS_END, _u32(0) + _u32(1))

    return bytes(string_pool + _chunk(CHUNK_XML, bytes(xml)))
