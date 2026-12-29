"""Parser bytecode DEX (Dalvik Executable)."""

from __future__ import annotations

import logging
import struct
from typing import Dict, List, Optional, Tuple

from .exceptions import DexError
from .models import DexClass, DexField, DexFile, DexInstruction, DexMethod

log = logging.getLogger("apk2py")

DEX_MAGIC_PREFIXES = (
    b"dex\n035",
    b"dex\n036",
    b"dex\n037",
    b"dex\n038",
    b"dex\n039",
)
HEADER_SIZE = 112
NO_INDEX = 0xFFFFFFFF

# format -> fungsi penguraian operand.
OperandDecoder = Dict[str, callable]  # type: ignore[valid-type]


def _uleb128(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise DexError("uleb128 terpotong di tengah data")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7


def _s16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _s4(value: int) -> int:
    return value - 16 if value & 8 else value


def _dec_10x(insn: int) -> dict:
    return {}


def _dec_11x(insn: int) -> dict:
    return {"vA": (insn >> 8) & 0xFF}


def _dec_11n(insn: int) -> dict:
    return {"vA": (insn >> 8) & 0xF, "imm": _s4((insn >> 12) & 0xF)}


def _dec_12x(insn: int) -> dict:
    return {"vA": (insn >> 8) & 0xF, "vB": insn & 0xFF}


def _dec_21s(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "imm": _s16(insn >> 16)}


def _dec_21h(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "imm": _s16(insn >> 16) << 16}


def _dec_22s(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "imm": _s16(insn >> 16)}


def _dec_22x(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "vBBBB": insn >> 16}


def _dec_22c(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "index": insn >> 16}


def _dec_23x(insn: int) -> dict:
    return {
        "vA": (insn >> 8) & 0xF,
        "vB": (insn >> 12) & 0xF,
        "vCCCC": insn >> 16,
    }


def _dec_30x(insn: int) -> dict:
    return {
        "vA": (insn >> 8) & 0xF,
        "vB": (insn >> 12) & 0xF,
        "vCC": (insn >> 16) & 0xF,
        "vDD": (insn >> 20) & 0xF,
    }


def _dec_branch(insn: int) -> dict:
    return {"vAA": (insn >> 8) & 0xFF, "target": _s16(insn >> 16)}


def _dec_32x(insn: int) -> dict:
    return {
        "vAA": (insn >> 8) & 0xFF,
        "vBBBB": (insn >> 16) & 0xFFFF,
        "vCCCC": insn >> 16,  # disederhanakan; format bervariasi
    }


# opcode -> (format, mnemonic).
OPCODES: Dict[int, Tuple[str, str]] = {
    0x00: ("10x", "nop"),
    0x01: ("12x", "move"),
    0x02: ("23x", "move/from16"),
    0x03: ("22x", "move/16"),
    0x04: ("12x", "move-wide"),
    0x05: ("23x", "move-wide/from16"),
    0x06: ("22x", "move-wide/16"),
    0x07: ("12x", "move-object"),
    0x08: ("23x", "move-object/from16"),
    0x09: ("22x", "move-object/16"),
    0x0A: ("11x", "move-result"),
    0x0B: ("11x", "move-result-wide"),
    0x0C: ("11x", "move-result-object"),
    0x0D: ("11x", "move-exception"),
    0x0E: ("10x", "return-void"),
    0x0F: ("11x", "return"),
    0x10: ("11x", "return-wide"),
    0x11: ("11x", "return-object"),
    0x12: ("11n", "const/4"),
    0x13: ("21s", "const/16"),
    0x14: ("21h", "const"),
    0x15: ("22s", "const/high16"),
    0x16: ("22c", "const-string"),
    0x17: ("32x", "const-string/jumbo"),
    0x18: ("22c", "const-class"),
    0x19: ("11x", "monitor-enter"),
    0x1A: ("11x", "monitor-exit"),
    0x1B: ("22c", "check-cast"),
    0x1C: ("22c", "instanceof"),
    0x1D: ("11x", "array-length"),
    0x1E: ("22c", "new-instance"),
    0x1F: ("23x", "new-array"),
    0x20: ("23x", "fill-new-array"),
    0x21: ("35c", "fill-new-array/range"),
    0x22: ("11x", "throw"),
    0x23: ("20t", "goto"),
    0x24: ("20t", "goto/16"),
    0x25: ("31t", "goto/32"),
    0x26: ("raw", "packed-switch"),
    0x27: ("raw", "sparse-switch"),
    0x32: ("23x", "if-eq"),
    0x33: ("23x", "if-ne"),
    0x34: ("23x", "if-lt"),
    0x35: ("23x", "if-ge"),
    0x36: ("23x", "if-gt"),
    0x37: ("23x", "if-le"),
    0x38: ("11x", "if-eqz"),
    0x39: ("11x", "if-nez"),
    0x3A: ("11x", "if-ltz"),
    0x3B: ("11x", "if-gtz"),
    0x3C: ("11x", "if-lez"),
    0x3D: ("11x", "if-gez"),
    0x60: ("22c", "sget"),
    0x61: ("22c", "sget-wide"),
    0x62: ("22c", "sget-object"),
    0x63: ("22c", "sget-boolean"),
    0x64: ("22c", "sget-byte"),
    0x65: ("22c", "sget-char"),
    0x66: ("22c", "sget-short"),
    0x67: ("22c", "sput"),
    0x68: ("22c", "sput-wide"),
    0x69: ("22c", "sput-object"),
    0x6A: ("22c", "sput-boolean"),
    0x6B: ("22c", "sput-byte"),
    0x6C: ("22c", "sput-char"),
    0x6D: ("22c", "sput-short"),
    0x6E: ("22c", "invoke-virtual"),
    0x6F: ("22c", "invoke-super"),
    0x70: ("22c", "invoke-direct"),
    0x71: ("22c", "invoke-static"),
    0x72: ("22c", "invoke-interface"),
    0x73: ("35c", "invoke-virtual/range"),
    0x74: ("35c", "invoke-super/range"),
    0x75: ("35c", "invoke-direct/range"),
    0x76: ("35c", "invoke-static/range"),
    0x77: ("35c", "invoke-interface/range"),
    0x7A: ("11x", "neg-int"),
    0x7B: ("11x", "not-int"),
    0x7C: ("11x", "neg-long"),
    0x7D: ("11x", "not-long"),
    0x7E: ("11x", "neg-float"),
    0x7F: ("11x", "neg-double"),
    0x80: ("12x", "int-to-long"),
    0x81: ("12x", "int-to-float"),
    0x82: ("12x", "int-to-double"),
    0x83: ("12x", "int-to-byte"),
    0x84: ("12x", "int-to-char"),
    0x85: ("12x", "int-to-short"),
    0x86: ("12x", "long-to-int"),
    0x87: ("12x", "long-to-float"),
    0x88: ("12x", "long-to-double"),
    0x89: ("12x", "float-to-int"),
    0x8A: ("12x", "float-to-long"),
    0x8B: ("12x", "float-to-double"),
    0x8C: ("12x", "double-to-int"),
    0x8D: ("12x", "double-to-long"),
    0x8E: ("12x", "double-to-float"),
    0x8F: ("12x", "int-to-boolean"),
    0x90: ("23x", "add-int"),
    0x91: ("23x", "sub-int"),
    0x92: ("23x", "mul-int"),
    0x93: ("23x", "div-int"),
    0x94: ("23x", "rem-int"),
    0x95: ("23x", "and-int"),
    0x96: ("23x", "or-int"),
    0x97: ("23x", "xor-int"),
    0x98: ("23x", "shl-int"),
    0x99: ("23x", "shr-int"),
    0x9A: ("23x", "ushr-int"),
}

_DECODERS = {
    "10x": _dec_10x,
    "11x": _dec_11x,
    "11n": _dec_11n,
    "12x": _dec_12x,
    "20t": _dec_branch,
    "21s": _dec_21s,
    "21h": _dec_21h,
    "21t": _dec_branch,
    "22s": _dec_22s,
    "22x": _dec_22x,
    "22c": _dec_22c,
    "23x": _dec_23x,
    "30x": _dec_30x,
    "30t": _dec_branch,
    "31t": _dec_branch,
    "32x": _dec_32x,
    "35t": _dec_branch,
}


def _resolve_index(
    dex: DexFile, opcode: int, index: int
) -> Tuple[Optional[str], str]:
    """Mengembalikan (nama_resolusi, label) untuk indeks tabel berdasarkan opcode."""
    if index == NO_INDEX or index >= len(dex.strings):
        return None, f"0x{index:X}"

    if opcode == 0x16:  # const-string
        return dex.strings[index], f'string "{dex.strings[index]}"'
    if opcode == 0x18:  # const-class
        return dex.strings[index], f'type {dex.strings[index]}'
    if opcode in (0x1B, 0x1C):  # check-cast / instanceof
        return dex.strings[index], f'type {dex.strings[index]}'
    if opcode == 0x1E:  # new-instance
        return dex.strings[index], f'type {dex.strings[index]}'
    if opcode in (0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66):  # sget*
        return f"field_{index}", f"field #{index}"
    if opcode in (0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D):  # sput*
        return f"field_{index}", f"field #{index}"
    if opcode in (0x6E, 0x6F, 0x70, 0x71, 0x72):  # invoke*
        return f"method_{index}", f"method #{index}"
    return dex.strings[index], dex.strings[index]


def _disassemble(
    dex: DexFile, insns: List[int]
) -> List[DexInstruction]:
    instructions: List[DexInstruction] = []
    for offset, insn in enumerate(insns):
        opcode = insn & 0xFF
        entry = OPCODES.get(opcode)
        if entry is None:
            instructions.append(
                DexInstruction(
                    offset=offset,
                    raw=insn,
                    opcode=opcode,
                    mnemonic=f"0x{opcode:02X}",
                    operands={"raw": insn},
                    comment=f"opcode tidak dikenal (0x{opcode:02X})",
                )
            )
            continue

        fmt, mnemonic = entry
        decoder = _DECODERS.get(fmt)
        if decoder is None:
            instructions.append(
                DexInstruction(
                    offset=offset,
                    raw=insn,
                    opcode=opcode,
                    mnemonic=mnemonic,
                    operands={"raw": insn},
                    comment=f"format {fmt} tidak didukung pemutarannya",
                )
            )
            continue

        operands = decoder(insn)
        comment = ""
        if "index" in operands:
            _name, label = _resolve_index(dex, opcode, operands["index"])
            operands["resolved"] = label
            comment = label
        if "target" in operands:
            comment = f"-> +{operands['target']}"
        instructions.append(
            DexInstruction(
                offset=offset,
                raw=insn,
                opcode=opcode,
                mnemonic=mnemonic,
                operands=operands,
                comment=comment,
            )
        )
    return instructions


def _read_string(data: bytes, offset: int) -> str:
    pos = offset
    try:
        size, pos = _uleb128(data, pos)
    except DexError:
        return f"<string@0x{offset:X}>"
    raw = data[pos : pos + size * 2]
    if len(raw) < size * 2:
        return f"<string@0x{offset:X}>"
    try:
        return raw.decode("utf-16-le", errors="replace")
    except UnicodeDecodeError:
        return f"<string@0x{offset:X}>"


def _parse_class_data(
    data: bytes, pos: int, field_ids: List[DexField], method_ids: List[DexMethod]
) -> Tuple[List[DexField], List[DexMethod]]:
    """Mengurai class_data item: fields dan methods dari suatu class."""
    try:
        static_size, pos = _uleb128(data, pos)
        instance_size, pos = _uleb128(data, pos)
        direct_size, pos = _uleb128(data, pos)
        virtual_size, pos = _uleb128(data, pos)
    except DexError as exc:
        raise DexError(f"class_data terpotong: {exc}") from exc

    fields: List[DexField] = []
    methods: List[DexMethod] = []
    last_field = 0
    last_method = 0

    total_fields = static_size + instance_size
    for i in range(total_fields):
        try:
            delta, pos = _uleb128(data, pos)
            access, pos = _uleb128(data, pos)
        except DexError as exc:
            raise DexError(f"encoded field ke-{i} terpotong: {exc}") from exc
        field_idx = last_field + delta
        last_field = field_idx
        src = field_ids[field_idx] if field_idx < len(field_ids) else None
        fields.append(
            DexField(
                index=field_idx,
                class_name=src.class_name if src else "?",
                type_name=src.type_name if src else "?",
                name=src.name if src else f"field_{field_idx}",
                access_flags=access,
            )
        )

    for i in range(direct_size + virtual_size):
        try:
            delta, pos = _uleb128(data, pos)
            access, pos = _uleb128(data, pos)
            code_off, pos = _uleb128(data, pos)
        except DexError as exc:
            raise DexError(f"encoded method ke-{i} terpotong: {exc}") from exc
        method_idx = last_method + delta
        last_method = method_idx
        src = method_ids[method_idx] if method_idx < len(method_ids) else None
        is_external = code_off == 0
        methods.append(
            DexMethod(
                index=method_idx,
                class_name=src.class_name if src else "?",
                name=src.name if src else f"method_{method_idx}",
                proto_shorty=src.proto_shorty if src else "?",
                return_type=src.return_type if src else "?",
                parameter_types=list(src.parameter_types) if src else [],
                access_flags=access,
                code_offset=code_off if not is_external else None,
                is_external=is_external,
            )
        )

    return fields, methods


def _parse_code_item(
    data: bytes, off: int, dex: DexFile
) -> Tuple[int, List[DexInstruction]]:
    try:
        registers_size, _ins_size, _outs_size, _tries_size = struct.unpack_from(
            "<HHHH", data, off
        )
        _debug_info_off, insns_size = struct.unpack_from("<IH", data, off + 8)
    except struct.error as exc:
        raise DexError(f"code item header terpotong: {exc}") from exc

    raw_insns: List[int] = []
    insns_start = off + 14  # instruksi segera setelah field insns_size
    # padding (jika insns_size ganjil) ada DI BAWAH array instruksi,
    # tidak di atasnya, sehingga tidak geser posisi awal.
    for i in range(insns_size):
        insn_off = insns_start + 2 * i
        if insn_off + 2 > len(data):
            break
        (raw,) = struct.unpack_from("<H", data, insn_off)
        raw_insns.append(raw)

    return registers_size, _disassemble(dex, raw_insns)


def parse_dex(data: bytes) -> DexFile:
    """Mengurai berkas DEX menjadi DexFile.

    Tidak crash pada berkas rusak: error struktural ditangkap dan
    dicatat sebagai warning sehingga parsialnya tetap tersedia.
    """
    dex = DexFile()
    if len(data) < HEADER_SIZE:
        raise DexError(
            f"berkas DEX terlalu pendek ({len(data)} byte, butuh {HEADER_SIZE})"
        )

    magic = data[:8]
    if not any(magic.startswith(p) for p in DEX_MAGIC_PREFIXES):
        raise DexError(f"magic DEX tidak dikenal: {magic!r}")
    dex.version = magic[4:7].decode("ascii", errors="replace")

    try:
        (checksum,) = struct.unpack_from("<I", data, 8)
        _signature = data[12:32]
        (
            file_size,
            header_size,
            endian_tag,
            _link_size,
            _link_off,
            _map_off,
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            proto_ids_size,
            proto_ids_off,
            field_ids_size,
            field_ids_off,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
            _data_size,
            _data_off,
        ) = struct.unpack_from("<20I", data, 32)
    except struct.error as exc:
        raise DexError(f"header DEX terkorupsi: {exc}") from exc

    dex.checksum = checksum
    if file_size != len(data):
        dex.warnings.append(
            f"ukuran file dalam header ({file_size}) bervalida dengan aktual ({len(data)})"
        )
    if header_size != HEADER_SIZE:
        dex.warnings.append(f"ukuran header tidak standar: {header_size}")
    if endian_tag != 0x12345678:
        dex.warnings.append(f"endian tag tidak umum: 0x{endian_tag:08X}")

    # --- string_ids ---
    strings: List[str] = []
    for i in range(string_ids_size):
        off = string_ids_off + 4 * i
        if off + 4 > len(data):
            break
        (s_off,) = struct.unpack_from("<I", data, off)
        if s_off >= len(data):
            strings.append(f"<string#{i}>")
            continue
        strings.append(_read_string(data, s_off))
    dex.strings = strings

    # --- type_ids ---
    types: List[str] = []
    for i in range(type_ids_size):
        off = type_ids_off + 4 * i
        if off + 4 > len(data):
            break
        (desc_idx,) = struct.unpack_from("<I", data, off)
        types.append(strings[desc_idx] if desc_idx < len(strings) else "?")

    # --- proto_ids ---
    protos: List[Tuple[str, str, List[str]]] = []  # shorty, return, params
    param_sections: List[Optional[int]] = []
    for i in range(proto_ids_size):
        off = proto_ids_off + 12 * i
        if off + 12 > len(data):
            break
        shorty_idx, return_idx, params_off = struct.unpack_from("<III", data, off)
        shorty = strings[shorty_idx] if shorty_idx < len(strings) else "?"
        return_type = types[return_idx] if return_idx < len(types) else "?"
        param_sections.append(params_off)
        protos.append((shorty, return_type, params_off))

    for i, (shorty, return_type, params_off) in enumerate(protos):
        params: List[str] = []
        if params_off:
            try:
                count, pos = _uleb128(data, params_off)
                for _ in range(count):
                    if pos + 2 > len(data):
                        break
                    (t_idx,) = struct.unpack_from("<H", data, pos)
                    pos += 2
                    params.append(types[t_idx] if t_idx < len(types) else "?")
            except (DexError, struct.error):
                dex.warnings.append(f"parameter proto ke-{i} tidak dapat diurai")
        protos[i] = (shorty, return_type, params)

    # --- field_ids ---
    field_ids: List[DexField] = []
    for i in range(field_ids_size):
        off = field_ids_off + 8 * i
        if off + 8 > len(data):
            break
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", data, off)
        field_ids.append(
            DexField(
                index=i,
                class_name=types[class_idx] if class_idx < len(types) else "?",
                type_name=types[type_idx] if type_idx < len(types) else "?",
                name=strings[name_idx] if name_idx < len(strings) else f"field_{i}",
            )
        )

    # --- method_ids ---
    method_ids: List[DexMethod] = []
    for i in range(method_ids_size):
        off = method_ids_off + 8 * i
        if off + 8 > len(data):
            break
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", data, off)
        shorty, return_type, params = (
            protos[proto_idx] if proto_idx < len(protos) else ("?", "?", [])
        )
        method_ids.append(
            DexMethod(
                index=i,
                class_name=types[class_idx] if class_idx < len(types) else "?",
                name=strings[name_idx] if name_idx < len(strings) else f"method_{i}",
                proto_shorty=shorty,
                return_type=return_type,
                parameter_types=list(params),
            )
        )

    # --- class_defs ---
    for i in range(class_defs_size):
        off = class_defs_off + 32 * i
        if off + 32 > len(data):
            break
        (
            class_idx,
            access_flags,
            superclass_idx,
            _interfaces_off,
            source_file_idx,
            _annotations_off,
            class_data_off,
            _static_values_off,
        ) = struct.unpack_from("<IIIIIIII", data, off)
        klass = DexClass(
            index=i,
            name=types[class_idx] if class_idx < len(types) else "?",
            superclass=types[superclass_idx] if superclass_idx < len(types) else None,
            access_flags=access_flags,
            source_file=strings[source_file_idx] if source_file_idx < len(strings) else None,
        )

        if class_data_off and class_data_off < len(data):
            try:
                fields, methods = _parse_class_data(
                    data, class_data_off, field_ids, method_ids
                )
                klass.fields = fields
                klass.methods = methods
                # disassemble kode tiap method
                for method in methods:
                    if method.code_offset is not None:
                        try:
                            _regs, insns = _parse_code_item(
                                data, method.code_offset, dex
                            )
                            method.registers = _regs
                            method.instructions = insns
                        except DexError as exc:
                            dex.warnings.append(
                                f"kode method {klass.name}.{method.name} tidak lengkap: {exc}"
                            )
                            method.instructions = []
            except DexError as exc:
                dex.warnings.append(
                    f"class_data {klass.name} tidak dapat diurai: {exc}"
                )

        dex.classes.append(klass)

    return dex
