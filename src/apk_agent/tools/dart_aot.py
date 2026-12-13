"""Flutter Dart AOT discovery, snapshot recovery, and bounded patching.

Printable strings are collected with one regex scan. The full list is written
to the index file and is not returned to the caller. Snapshot bytes are
decoded by ``dart_snapshot`` for the one tested profile. Unknown snapshot
hashes are refused and are not patched.

Instruction checks are local ARM64, ARM, and x86_64 decoders. Capstone is not
installed and is not imported.
"""

from __future__ import annotations

import json
import re
import shutil
import struct
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from apk_agent.progress import check_cancelled
from apk_agent.tools.dart_snapshot import (
    arm64_code_xrefs,
    find_arm64_string_entry,
    find_x86_64_string_entry,
    parse_clustered_snapshot,
    query_snapshot_records,
    read_kernel_blob,
    recover_dart_snapshot as recover_snapshot_file,
)


_PRINTABLE_MIN_LEN = 4
_DEFAULT_WINDOW_BYTES = 4096
_DEFAULT_MAX_MATCHES = 25
_INDEX_VERSION = 2
_PT_LOAD = 1
_PF_X = 1
_PF_W = 2
_PF_R = 4

_FLUTTER_STRING_HINTS = (
    "flutter",
    "dart",
    "methodchannel",
    "platformexception",
    "missingpluginexception",
    "_userprovider",
    "provider",
    "paywall",
    "purchase",
    "wallet",
    "subscription",
    "entitlement",
    "revenuecat",
)

_DART_AOT_SUPPORT_NOTES = {
    "strong": "Strong Flutter/Dart AOT signals found in ELF/native payload.",
    "weak": "ELF/native file is readable but Flutter/Dart-specific markers are sparse.",
    "unsupported": "File does not look like a supported Android ELF shared library.",
}

_VERIFY_NEEDLES = (
    "ssl_crypto_x509_session_verify_cert_chain",
    "ssl_verify_peer_cert",
)

_ABI_DIR_NAMES = {
    "arm64-v8a",
    "armeabi-v7a",
    "armeabi",
    "x86",
    "x86_64",
    "mips",
    "mips64",
}

_ABI_SCAN_ORDER = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86")

# Value 0 matches apk_patcher._FLUTTER_RET0. Value 1 is the same shape with
# the constant changed. The write is length-preserving: it overwrites bytes
# and does not resize the file.
_RETURN_SEQUENCES: dict[str, dict[int, bytes]] = {
    "arm64": {
        0: bytes.fromhex("E0031F2AC0035FD6"),
        1: bytes.fromhex("20008052C0035FD6"),
    },
    "arm": {
        0: bytes.fromhex("0000A0E31EFF2FE1"),
        1: bytes.fromhex("0100A0E31EFF2FE1"),
    },
    "x86_64": {
        0: bytes.fromhex("31C0C3"),
        1: bytes.fromhex("B801000000C3"),
    },
}

_X86_INVALID = frozenset({
    0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F,
    0x60, 0x61, 0x62, 0x82, 0x9A, 0xC4, 0xC5, 0xD4, 0xD5, 0xD6, 0xEA, 0xF1,
})

_SEMVER = re.compile(r"\b(\d+\.\d+\.\d+(?:[.-][0-9A-Za-z]+)?)\b")


@dataclass
class ElfSection:
    name: str
    offset: int
    size: int
    addr: int
    flags: int
    section_type: int


@dataclass
class ElfLoadSegment:
    offset: int
    size: int
    vaddr: int
    flags: int
    executable: bool
    readable: bool
    writable: bool


@dataclass
class DartAotFingerprint:
    success: bool
    path: str
    file_size: int
    file_type: str
    arch: str = "unknown"
    bitness: int = 0
    endian: str = "unknown"
    machine: int = 0
    is_shared_object: bool = False
    has_flutter_markers: bool = False
    has_dart_markers: bool = False
    support_level: str = "unsupported"
    build_id: str = ""
    section_names: list[str] = field(default_factory=list)
    candidate_snapshot_ranges: list[dict[str, Any]] = field(default_factory=list)
    load_segments: list[dict[str, Any]] = field(default_factory=list)
    used_program_header_fallback: bool = False
    string_hint_counts: dict[str, int] = field(default_factory=dict)
    snapshot: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def normalize_abi(abi: str) -> str:
    key = str(abi or "").strip().lower().replace("_", "-")
    if key in {"arm64", "arm64-v8a", "aarch64"}:
        return "arm64"
    if key in {"arm", "armeabi", "armeabi-v7a"}:
        return "arm"
    if key in {"x86-64", "x64", "x86"}:
        return "x86_64"
    return ""


def return_const_bytes(abi: str, value: int) -> bytes | None:
    table = _RETURN_SEQUENCES.get(normalize_abi(abi))
    if table is None:
        return None
    return table.get(int(value))


def recover_dart_snapshot(file_path: str | Path) -> dict[str, Any]:
    return recover_snapshot_file(file_path)


def _decode_ascii(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore")


def _arch_name(machine: int) -> tuple[str, int]:
    mapping = {
        0x03: ("x86", 32),
        0x28: ("arm", 32),
        0x3E: ("x86_64", 64),
        0xB7: ("arm64", 64),
    }
    return mapping.get(machine, (f"machine_{machine}", 0))


def _iter_printable_strings(data: bytes, min_length: int = _PRINTABLE_MIN_LEN):
    """One regex scan, same approach as the DEX string extractor."""
    if min_length < 1:
        min_length = 1
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    for index, match in enumerate(pattern.finditer(data), start=1):
        if index % 1000 == 0:
            check_cancelled()
        start = match.start()
        text = match.group().decode("ascii")
        yield {
            "value": text,
            "offset": start,
            "offset_hex": f"0x{start:x}",
            "length": len(text),
        }


def elf_abi_name(data: bytes) -> str:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return ""
    prefix = "<" if data[5] == 1 else ">"
    try:
        machine = struct.unpack_from(prefix + "H", data, 18)[0]
    except struct.error:
        return ""
    return {0xB7: "arm64", 0x28: "arm", 0x3E: "x86_64", 0x03: "x86_64"}.get(int(machine), "")


def engine_version_from_bytes(data: bytes) -> str:
    return _pick_engine_version(list(_iter_printable_strings(data)))


def _pick_engine_version(strings: list[dict[str, Any]]) -> str:
    flutter_hits: list[str] = []
    bare: list[str] = []
    for entry in strings:
        text = str(entry.get("value") or "")
        match = _SEMVER.search(text)
        if not match:
            continue
        if "flutter" in text.lower():
            flutter_hits.append(match.group(1))
        elif text.strip() == match.group(1):
            bare.append(match.group(1))
    if flutter_hits:
        return flutter_hits[0]
    if bare:
        return bare[0]
    return ""


def _elf_header_fields(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    little = ei_data == 1
    prefix = "<" if little else ">"
    try:
        if ei_class == 2:
            fields = struct.unpack_from(prefix + "HHIQQQIHHHHHH", data, 16)
        else:
            fields = struct.unpack_from(prefix + "HHIIIIIHHHHHH", data, 16)
    except struct.error:
        return None
    return {
        "is_64": ei_class == 2,
        "little": little,
        "prefix": prefix,
        "e_type": int(fields[0]),
        "e_machine": int(fields[1]),
        "e_phoff": int(fields[4]),
        "e_shoff": int(fields[5]),
        "e_phentsize": int(fields[8]),
        "e_phnum": int(fields[9]),
        "e_shentsize": int(fields[10]),
        "e_shnum": int(fields[11]),
        "e_shstrndx": int(fields[12]),
    }


def read_elf_load_segments(data: bytes) -> list[ElfLoadSegment]:
    header = _elf_header_fields(data)
    if header is None or not header["e_phoff"] or not header["e_phnum"] or not header["e_phentsize"]:
        return []
    segments: list[ElfLoadSegment] = []
    prefix = header["prefix"]
    for index in range(header["e_phnum"]):
        if index % 64 == 0:
            check_cancelled()
        entry_off = header["e_phoff"] + (index * header["e_phentsize"])
        try:
            if header["is_64"]:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
                    prefix + "IIQQQQQQ", data, entry_off
                )
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
                    prefix + "IIIIIIII", data, entry_off
                )
        except struct.error:
            continue
        if int(p_type) != _PT_LOAD or int(p_filesz) <= 0 or int(p_offset) < 0:
            continue
        offset = int(p_offset)
        if offset >= len(data):
            continue
        size = min(int(p_filesz), len(data) - offset)
        flags = int(p_flags)
        segments.append(ElfLoadSegment(
            offset=offset,
            size=size,
            vaddr=int(p_vaddr),
            flags=flags,
            executable=bool(flags & _PF_X),
            readable=bool(flags & _PF_R),
            writable=bool(flags & _PF_W),
        ))
    return segments


def _segment_section(index: int, segment: ElfLoadSegment) -> ElfSection:
    text = ""
    if segment.readable:
        text += "R"
    if segment.writable:
        text += "W"
    if segment.executable:
        text += "X"
    return ElfSection(
        name=f"PT_LOAD[{index}]+{text}",
        offset=segment.offset,
        size=segment.size,
        addr=segment.vaddr,
        flags=segment.flags,
        section_type=_PT_LOAD,
    )


def _parse_section_table(data: bytes) -> tuple[list[ElfSection], list[str]]:
    errors: list[str] = []
    header = _elf_header_fields(data)
    if header is None:
        if len(data) < 4 or data[:4] != b"\x7fELF":
            return [], ["Not an ELF file."]
        return [], ["Unsupported ELF class or endianness."]
    if not header["e_shoff"] or not header["e_shnum"] or not header["e_shentsize"]:
        return [], ["ELF has no section table."]

    prefix = header["prefix"]
    is_64 = header["is_64"]
    shoff = header["e_shoff"]
    shentsize = header["e_shentsize"]
    shnum = header["e_shnum"]
    shstrndx = header["e_shstrndx"]
    sh_fmt = prefix + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
    try:
        shstr_off = shoff + (shstrndx * shentsize)
        values = struct.unpack_from(sh_fmt, data, shstr_off)
        sh_offset = int(values[4])
        sh_size = int(values[5])
        shstr = data[sh_offset:sh_offset + sh_size]
    except struct.error as exc:
        return [], [f"ELF section string table parse failed: {exc}"]

    sections: list[ElfSection] = []
    for idx in range(shnum):
        entry_off = shoff + (idx * shentsize)
        try:
            unpacked = struct.unpack_from(sh_fmt, data, entry_off)
        except struct.error:
            errors.append(f"Section {idx} header truncated.")
            continue
        sh_name = int(unpacked[0])
        sh_type = int(unpacked[1])
        sh_flags = int(unpacked[2])
        sh_addr = int(unpacked[3])
        file_off = int(unpacked[4])
        size = int(unpacked[5])
        name = _decode_ascii(shstr[sh_name:]) if sh_name < len(shstr) else f"section_{idx}"
        sections.append(ElfSection(
            name=name,
            offset=file_off,
            size=size,
            addr=sh_addr,
            flags=sh_flags,
            section_type=sh_type,
        ))
    return sections, errors


def _read_elf_sections(data: bytes) -> tuple[list[ElfSection], list[str], bool, list[ElfLoadSegment]]:
    sections, errors = _parse_section_table(data)
    segments = read_elf_load_segments(data)
    if sections:
        return sections, errors, False, segments
    if segments:
        return [_segment_section(index, segment) for index, segment in enumerate(segments)], [], True, segments
    return [], errors, False, segments


def _range_in_executable(segments: list[ElfLoadSegment], offset: int, length: int) -> bool:
    if offset < 0 or length <= 0:
        return False
    end = offset + length
    for segment in segments:
        if segment.executable and segment.offset <= offset and end <= segment.offset + segment.size:
            return True
    return False


def entry_decodes(data: bytes, offset: int, abi: str) -> bool:
    """True when ``offset`` is an instruction boundary for ``abi``.

    Capstone is not installed and is not imported. ARM64 uses the top-level
    encoding groups, ARM rejects the undefined condition field, and x86_64
    accepts a short set of real opcode starts.
    """
    norm = normalize_abi(abi)
    if norm == "arm64":
        if offset < 0 or offset % 4 != 0 or offset + 4 > len(data):
            return False
        insn = struct.unpack_from("<I", data, offset)[0]
        return ((insn >> 25) & 0xF) not in (0x0, 0x1, 0x3)
    if norm == "arm":
        if offset < 0 or offset % 4 != 0 or offset + 4 > len(data):
            return False
        insn = struct.unpack_from("<I", data, offset)[0]
        return ((insn >> 28) & 0xF) != 0xF
    if norm == "x86_64":
        return _x86_instruction_length(data, offset) > 0
    return False


def entry_can_accept_patch(data: bytes, offset: int, patch_len: int, abi: str) -> tuple[bool, str]:
    norm = normalize_abi(abi) or elf_abi_name(data)
    if offset % 4 != 0:
        return False, "entry is not 4-byte aligned"
    if patch_len <= 0:
        return False, "patch is empty"
    if norm in {"arm64", "arm"} and patch_len % 4 != 0:
        return False, "patch length is not instruction sized"
    if not _range_in_executable(read_elf_load_segments(data), offset, patch_len):
        return False, "entry is not inside an executable segment"
    if not entry_decodes(data, offset, norm):
        return False, "entry does not decode as an instruction boundary"
    return True, ""


def _x86_instruction_length(data: bytes, offset: int) -> int:
    if offset < 0 or offset >= len(data):
        return 0
    pos = offset
    opcode = data[pos]
    if opcode in _X86_INVALID:
        return 0
    prefixes = {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65}
    if opcode in prefixes or 0x40 <= opcode <= 0x4F:
        pos += 1
        if pos >= len(data):
            return 0
        opcode = data[pos]
        if opcode in _X86_INVALID:
            return 0
    if opcode in {0x90, 0xC3, 0xC9, 0xCC} or 0x50 <= opcode <= 0x5F:
        return (pos - offset) + 1
    if opcode in {0x31, 0x33, 0x85, 0x89, 0x8B, 0x8D, 0x83, 0xFF}:
        if pos + 1 >= len(data):
            return 0
        return (pos - offset) + 2
    if opcode in {0xE8, 0xE9} or 0xB8 <= opcode <= 0xBF:
        if pos + 4 >= len(data):
            return 0
        return (pos - offset) + 5
    if opcode in {0xEB, 0x6A} or 0x70 <= opcode <= 0x7F:
        if pos + 1 >= len(data):
            return 0
        return (pos - offset) + 2
    if opcode == 0x0F and pos + 1 < len(data):
        return (pos - offset) + 2
    return 0


def _extract_build_id(data: bytes) -> str:
    marker = b"GNU"
    idx = data.find(marker)
    if idx < 0:
        return ""
    blob = data[max(0, idx - 32):min(len(data), idx + 96)]
    hexish = re.findall(rb"[0-9a-f]{16,64}", blob, re.IGNORECASE)
    if hexish:
        return hexish[0].decode("ascii", errors="ignore")
    return ""


def _section_snapshot_ranges(sections: list[ElfSection]) -> list[dict[str, Any]]:
    ranges: list[dict[str, Any]] = []
    for section in sections:
        lname = section.name.lower()
        if (
            lname in {".text", ".rodata", ".data.rel.ro", ".dynstr"}
            or "rodata" in lname
            or "text" in lname
            or lname.startswith("pt_load")
        ):
            ranges.append({
                "name": section.name,
                "offset": section.offset,
                "offset_hex": f"0x{section.offset:x}",
                "size": section.size,
                "addr": section.addr,
                "addr_hex": f"0x{section.addr:x}",
                "flags": section.flags,
            })
    return ranges[:20]


def _snapshot_summary(recovered: dict[str, Any]) -> dict[str, Any]:
    functions = []
    for item in recovered.get("functions") or []:
        if item.get("function_offset") is None:
            continue
        functions.append({
            "name": item.get("name") or "",
            "owner": item.get("owner") or "",
            "name_offset": item.get("name_offset"),
            "function_offset": item.get("function_offset"),
            "function_size": item.get("function_size"),
        })
    return {
        "support_level": recovered.get("support_level") or "unsupported",
        "features_hash": recovered.get("features_hash") or "",
        "profile": recovered.get("profile") or "",
        "obfuscated": bool(recovered.get("obfuscated")),
        "kind": recovered.get("kind") or "",
        "class_count": len(recovered.get("classes") or []),
        "function_count": len(recovered.get("functions") or []),
        "string_count": len(recovered.get("strings") or []),
        "functions": functions,
        "note": recovered.get("note") or "",
    }


def analyze_dart_aot(file_path: str | Path) -> dict[str, Any]:
    path = Path(file_path)
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}"}

    data = path.read_bytes()
    check_cancelled()
    sections, section_errors, used_fallback, segments = _read_elf_sections(data)
    fingerprint = DartAotFingerprint(
        success=True,
        path=str(path),
        file_size=len(data),
        file_type=path.suffix.lower() or "binary",
        section_names=[section.name for section in sections[:40]],
        candidate_snapshot_ranges=_section_snapshot_ranges(sections),
        load_segments=[asdict(segment) for segment in segments],
        used_program_header_fallback=used_fallback,
        errors=section_errors[:10],
    )
    if used_fallback:
        fingerprint.notes.append(
            "ELF has no section table; code and data ranges come from PT_LOAD program headers."
        )
    if data[:4] != b"\x7fELF":
        fingerprint.success = False
        fingerprint.support_level = "unsupported"
        fingerprint.notes.append(_DART_AOT_SUPPORT_NOTES["unsupported"])
        return asdict(fingerprint)

    header = _elf_header_fields(data)
    if header is not None:
        fingerprint.endian = "little" if header["little"] else "big"
        fingerprint.bitness = 64 if header["is_64"] else 32
        fingerprint.machine = header["e_machine"]
        fingerprint.arch, _bitness = _arch_name(header["e_machine"])
        fingerprint.is_shared_object = header["e_type"] == 3

    counter: Counter[str] = Counter()
    for entry in _iter_printable_strings(data):
        lowered = entry["value"].lower()
        for hint in _FLUTTER_STRING_HINTS:
            if hint in lowered:
                counter[hint] += 1
    fingerprint.string_hint_counts = dict(counter)
    fingerprint.has_flutter_markers = any(key in counter for key in ("flutter", "methodchannel", "missingpluginexception"))
    fingerprint.has_dart_markers = any(key in counter for key in ("dart", "platformexception", "_userprovider", "paywall", "purchase"))
    fingerprint.build_id = _extract_build_id(data)
    if fingerprint.is_shared_object and (fingerprint.has_flutter_markers or fingerprint.has_dart_markers):
        fingerprint.support_level = "strong"
    elif fingerprint.is_shared_object:
        fingerprint.support_level = "weak"
    else:
        fingerprint.support_level = "unsupported"
    fingerprint.notes.append(_DART_AOT_SUPPORT_NOTES[fingerprint.support_level])

    snapshot = _snapshot_summary(parse_clustered_snapshot(data, path=str(path)))
    fingerprint.snapshot = snapshot
    if snapshot["support_level"] in {"named", "structural"}:
        fingerprint.notes.append(
            f"Clustered snapshot profile {snapshot['profile']} recovered {snapshot['function_count']} function(s)."
        )
    elif snapshot["features_hash"]:
        fingerprint.notes.append("Snapshot features hash is unsupported. No functions were inferred.")
    else:
        fingerprint.notes.append("No clustered snapshot was found. String anchors stay heuristic until a tested profile matches.")
    return asdict(fingerprint)


def _strings_near_offset(strings: list[dict[str, Any]], target_offset: int, window_bytes: int) -> list[dict[str, Any]]:
    start = max(0, target_offset - window_bytes)
    end = target_offset + window_bytes
    return [entry for entry in strings if start <= int(entry["offset"]) <= end][:25]


def _compile_index(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}"}
    data = path.read_bytes()
    fingerprint = analyze_dart_aot(path)
    if not fingerprint.get("success"):
        return fingerprint
    check_cancelled()
    strings = list(_iter_printable_strings(data))
    strings_sorted = sorted(strings, key=lambda item: int(item["offset"]))
    top_hints: list[dict[str, Any]] = []
    for entry in strings_sorted:
        lowered = entry["value"].lower()
        matched_hints = [hint for hint in _FLUTTER_STRING_HINTS if hint in lowered]
        if matched_hints:
            top_hints.append({**entry, "matched_hints": matched_hints})
    sections, _errors, _fallback, _segments = _read_elf_sections(data)
    return {
        "success": True,
        "index_version": _INDEX_VERSION,
        "path": str(path),
        "file_size": len(data),
        "fingerprint": fingerprint,
        "sections": [asdict(section) for section in sections[:40]],
        "snapshot": fingerprint.get("snapshot") or {},
        "stats": {
            "total_strings": len(strings_sorted),
            "matched_hint_strings": len(top_hints),
            "support_level": fingerprint.get("support_level", "unsupported"),
        },
        "strings": strings_sorted,
        "hint_strings": top_hints[:400],
    }


def _without_full_strings(document: dict[str, Any]) -> dict[str, Any]:
    public = dict(document)
    public.pop("strings", None)
    public["strings_omitted"] = True
    public["string_count"] = int((document.get("stats") or {}).get("total_strings") or 0)
    return public


def _atomic_write_json(path: str | Path, payload: dict[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix(output.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(output)


def build_dart_aot_index(file_path: str | Path, *, output_path: str | Path | None = None) -> dict[str, Any]:
    document = _compile_index(Path(file_path))
    if not document.get("success"):
        return document
    if output_path is not None:
        _atomic_write_json(output_path, document)
    public = _without_full_strings(document)
    if output_path is not None:
        public["output_file"] = str(output_path)
        public["strings_file"] = str(output_path)
    return public


def _load_index(index_or_path: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(index_or_path, dict):
        index = index_or_path
        if index.get("strings"):
            return index
        strings_file = str(index.get("strings_file") or index.get("output_file") or "")
        if strings_file and Path(strings_file).is_file():
            return json.loads(Path(strings_file).read_text(encoding="utf-8"))
        source = str(index.get("path") or "")
        if source and Path(source).is_file() and not source.lower().endswith(".json"):
            return _compile_index(Path(source))
        return index
    path = Path(index_or_path)
    if path.is_file() and path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return _compile_index(path)


def _function_for_string(match: dict[str, Any], functions: list[dict[str, Any]]) -> dict[str, Any] | None:
    value = str(match.get("value") or "")
    offset = int(match["offset"])
    exact: dict[str, Any] | None = None
    for function in functions:
        if function.get("function_offset") is None:
            continue
        name_offset = function.get("name_offset")
        if name_offset is not None and int(name_offset) == offset:
            return function
        if function.get("name") and function["name"] == value:
            exact = function
    return exact


def locate_dart_aot_candidates(
    index_or_path: str | Path | dict[str, Any],
    *,
    query: str = "",
    anchors: list[str] | None = None,
    window_bytes: int = _DEFAULT_WINDOW_BYTES,
    max_matches: int = _DEFAULT_MAX_MATCHES,
) -> dict[str, Any]:
    index = _load_index(index_or_path)
    if not isinstance(index, dict) or not index.get("success"):
        return {"success": False, "error": "Invalid or unsuccessful Dart AOT index input."}
    strings = list(index.get("strings") or [])
    if not strings:
        return {"success": False, "error": "Index contains no extracted strings."}

    anchors = [str(item).strip() for item in (anchors or []) if str(item).strip()]
    effective_terms = anchors[:]
    if query.strip():
        effective_terms.append(query.strip())
    if not effective_terms:
        effective_terms = ["flutter", "dart"]

    pattern_cache = []
    for term in effective_terms:
        try:
            pattern_cache.append((term, re.compile(term, re.IGNORECASE)))
        except re.error:
            pattern_cache.append((term, re.compile(re.escape(term), re.IGNORECASE)))

    matched: list[dict[str, Any]] = []
    sections = index.get("sections") or []
    for entry in strings:
        hit_terms = [term for term, regex in pattern_cache if regex.search(entry["value"])]
        if not hit_terms:
            continue
        offset_val = int(entry["offset"])
        section_name = ""
        for sec in sections:
            if int(sec["offset"]) <= offset_val < int(sec["offset"]) + int(sec["size"]):
                section_name = sec["name"]
                break
        neighborhood = _strings_near_offset(strings, offset_val, window_bytes)
        confidence = min(0.99, 0.35 + (0.12 * len(hit_terms)) + (0.01 * min(len(neighborhood), 20)))
        if ".rodata" in section_name or section_name.endswith("+R") or section_name.endswith("+RW"):
            confidence = min(0.99, confidence + 0.15)
        elif ".text" in section_name or section_name.endswith("+X") or section_name.endswith("+RX") or section_name.endswith("+RWX"):
            confidence = min(0.99, confidence + 0.05)
        suggestion = "inspect_nearby_branch_or_constant"
        if any(hint in entry["value"].lower() for hint in ("purchase", "wallet", "subscription", "entitlement")):
            suggestion = "candidate_business_logic_gate"
        matched.append({
            "offset": offset_val,
            "section": section_name,
            "offset_hex": entry["offset_hex"],
            "value": entry["value"],
            "matched_terms": hit_terms,
            "confidence": round(confidence, 2),
            "suggested_patch_kind": suggestion,
            "nearby_strings": [item["value"] for item in neighborhood][:12],
            "window_start_hex": f"0x{max(0, offset_val - window_bytes):x}",
            "window_end_hex": f"0x{offset_val + window_bytes:x}",
        })
        if len(matched) >= max_matches:
            break

    snapshot = index.get("snapshot") or {}
    attached = 0
    if snapshot.get("support_level") in {"named", "structural"}:
        for match in matched:
            function = _function_for_string(match, list(snapshot.get("functions") or []))
            if function is None:
                continue
            match["function_offset"] = function["function_offset"]
            match["function_size"] = function["function_size"]
            attached += 1

    matched.sort(key=lambda item: (-float(item["confidence"]), int(item["offset"])))
    if attached:
        summary = (
            f"Located {len(matched)} candidate Dart AOT regions from {len(effective_terms)} search term(s). "
            f"{attached} match(es) include a recovered function_offset and function_size."
        )
    else:
        summary = (
            f"Located {len(matched)} candidate Dart AOT anchor regions from {len(effective_terms)} search term(s). "
            "Use the returned offsets/windows to plan bounded native patches instead of assuming full Dart symbol recovery."
        )
    return {
        "success": True,
        "path": index.get("path", ""),
        "query": query,
        "anchors": anchors,
        "matches_returned": len(matched),
        "matches": matched,
        "snapshot_support": snapshot.get("support_level") or "",
        "summary": summary,
    }


def _abi_libraries(apktool_dir: Path, filename: str) -> list[tuple[str, Path]]:
    lib_dir = apktool_dir / "lib"
    if not lib_dir.is_dir():
        return []
    order = list(_ABI_SCAN_ORDER)
    if lib_dir.is_dir():
        for child in sorted(lib_dir.iterdir()):
            if child.is_dir() and child.name not in order:
                order.append(child.name)
    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for abi in order:
        check_cancelled()
        candidate = lib_dir / abi / filename
        if not candidate.is_file():
            continue
        key = str(candidate.resolve())
        if key in seen:
            continue
        seen.add(key)
        found.append((abi, candidate))
    return found


def _existing_file(path: Path) -> str:
    return str(path) if path.is_file() else ""


def discover_flutter_artifacts(
    apktool_dir: str | Path,
    *,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Find every Flutter payload under a decompiled apktool tree.

    The full printable-string list is written to ``output_path`` when that
    path is given. It is not included in the returned dict.
    """
    root = Path(apktool_dir)
    check_cancelled()
    if not root.is_dir():
        return {"success": False, "error": f"Directory not found: {root}", "build_kind": "not_flutter"}

    assets = root / "assets" / "flutter_assets"
    kernel_path = assets / "kernel_blob.bin"
    manifest_bin = assets / "AssetManifest.bin"
    manifest_json = assets / "AssetManifest.json"
    isolate_path = assets / "isolate_snapshot_data"
    vm_path = assets / "vm_snapshot_data"
    libapps = _abi_libraries(root, "libapp.so")
    libflutters = _abi_libraries(root, "libflutter.so")

    kernel_info = None
    if kernel_path.is_file():
        kernel_info = read_kernel_blob(kernel_path.read_bytes(), path=str(kernel_path))

    engine_version = ""
    index_files: list[dict[str, Any]] = []
    public_libapp: list[dict[str, Any]] = []
    public_libflutter: list[dict[str, Any]] = []
    for role, libraries in (("libapp", libapps), ("libflutter", libflutters)):
        for abi, library in libraries:
            check_cancelled()
            data = library.read_bytes()
            strings = list(_iter_printable_strings(data))
            if role == "libflutter" and not engine_version:
                engine_version = _pick_engine_version(strings)
            record: dict[str, Any] = {
                "abi": abi,
                "path": str(library),
                "size": len(data),
                "string_count": len(strings),
            }
            if role == "libapp":
                snapshot = _snapshot_summary(parse_clustered_snapshot(data, path=str(library)))
                record.update({
                    "snapshot_support": snapshot["support_level"],
                    "features_hash": snapshot["features_hash"],
                    "profile": snapshot["profile"],
                    "obfuscated": snapshot["obfuscated"],
                    "kind": snapshot["kind"],
                    "class_count": snapshot["class_count"],
                    "function_count": snapshot["function_count"],
                })
                public_libapp.append(record)
            else:
                record["engine_version"] = _pick_engine_version(strings)
                public_libflutter.append(record)
            index_files.append({**record, "role": role, "strings": strings})

    levels = [item.get("snapshot_support") for item in public_libapp]
    has_flutter = bool(
        libapps
        or libflutters
        or kernel_path.is_file()
        or manifest_bin.is_file()
        or manifest_json.is_file()
        or isolate_path.is_file()
        or vm_path.is_file()
        or assets.is_dir()
    )
    if not has_flutter:
        build_kind = "not_flutter"
    elif kernel_path.is_file():
        build_kind = "debug_kernel"
    elif any(level == "structural" for level in levels) and not any(level == "named" for level in levels):
        build_kind = "obfuscated_aot"
    else:
        build_kind = "release_aot"

    if output_path is not None:
        _atomic_write_json(output_path, {
            "success": True,
            "index_version": _INDEX_VERSION,
            "kind": "flutter_discover",
            "build_kind": build_kind,
            "files": index_files,
        })

    return {
        "success": True,
        "apktool_dir": str(root),
        "build_kind": build_kind,
        "engine_version": engine_version,
        "libapp": public_libapp,
        "libflutter": public_libflutter,
        "kernel_blob": kernel_info,
        "kernel_blob_path": _existing_file(kernel_path),
        "asset_manifest_bin": _existing_file(manifest_bin),
        "asset_manifest_json": _existing_file(manifest_json),
        "isolate_snapshot_data": _existing_file(isolate_path),
        "vm_snapshot_data": _existing_file(vm_path),
        "strings_file": str(output_path) if output_path is not None else "",
        "string_count": sum(int(item["string_count"]) for item in index_files),
        "strings_omitted": True,
    }


def query_dart_snapshot(
    file_path: str | Path,
    *,
    query: str = "",
    page: int = 1,
    page_size: int = 25,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    recovered = recover_snapshot_file(file_path)
    paged = query_snapshot_records(recovered, query=query, page=page, page_size=page_size)
    payload = {
        "success": recovered.get("support_level") in {"named", "structural"},
        "path": str(file_path),
        "query": query,
        "support_level": recovered.get("support_level") or "unsupported",
        "features_hash": recovered.get("features_hash") or "",
        "page": paged["page"],
        "page_size": paged["page_size"],
        "total": paged["total"],
        "matches": paged["matches"],
        "spill_path": "",
        "note": recovered.get("note") or "",
    }
    if output_path is not None:
        _atomic_write_json(output_path, {
            "query": query,
            "total": paged["total"],
            "matches": paged["records"],
            "support_level": payload["support_level"],
            "features_hash": payload["features_hash"],
            "note": payload["note"],
        })
        payload["spill_path"] = str(output_path)
    return payload


def xrefs_dart_code(
    file_path: str | Path,
    function_offset: int,
    function_size: int = 0,
) -> dict[str, Any]:
    path = Path(file_path)
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}"}
    data = path.read_bytes()
    check_cancelled()
    abi = elf_abi_name(data)
    if abi and abi != "arm64":
        return {"success": False, "error": f"xrefs_dart_code decodes ARM64 only; file abi is {abi}"}
    segments = read_elf_load_segments(data)
    recovered = parse_clustered_snapshot(data, path=str(path))
    function_offset = int(function_offset)
    if function_size <= 0:
        match = next(
            (
                item for item in recovered.get("functions") or []
                if item.get("function_offset") == function_offset and item.get("function_size")
            ),
            None,
        )
        if match is None:
            return {
                "success": False,
                "error": "function size was not recovered",
                "support_level": recovered.get("support_level") or "unsupported",
            }
        function_size = int(match["function_size"])
    function_size = int(function_size)
    if function_offset % 4 != 0:
        return {"success": False, "error": "entry is not 4-byte aligned"}
    if not _range_in_executable(segments, function_offset, function_size):
        return {"success": False, "error": "entry is not inside an executable segment"}
    decoded = arm64_code_xrefs(data, segments, function_offset, function_size)
    for ref in decoded["string_refs"]:
        for item in recovered.get("strings") or []:
            if item.get("offset") == ref.get("file_offset"):
                ref["value"] = item.get("value") or ref.get("value")
                ref["string_kind"] = item.get("kind")
    for target in decoded["bl_targets"]:
        for function in recovered.get("functions") or []:
            if function.get("function_offset") == target.get("file_offset"):
                target["name"] = function.get("name") or ""
                target["function_size"] = function.get("function_size")
    return {
        "success": True,
        "path": str(path),
        "function_offset": function_offset,
        "function_size": function_size,
        "support_level": recovered.get("support_level") or "unsupported",
        "string_refs": decoded["string_refs"],
        "bl_targets": decoded["bl_targets"],
    }


def locate_flutter_verify(data: bytes) -> dict[str, Any]:
    """Find a BoringSSL verify entry from a string reference. Does not write."""
    check_cancelled()
    version = engine_version_from_bytes(data)
    abi = elf_abi_name(data)
    segments = read_elf_load_segments(data)
    for needle in _VERIFY_NEEDLES:
        raw = needle.encode("ascii")
        hits: list[int] = []
        start = 0
        while True:
            idx = data.find(raw, start)
            if idx < 0:
                break
            hits.append(idx)
            start = idx + 1
        if not hits:
            continue
        if abi == "arm64":
            entry = find_arm64_string_entry(data, segments, hits)
        elif abi == "x86_64":
            entry = find_x86_64_string_entry(data, segments, hits)
        else:
            entry = None
        if entry is not None:
            return {
                "success": True,
                "offset": entry,
                "abi": abi,
                "engine_version": version,
                "anchor": needle,
            }
    return {
        "success": False,
        "offset": None,
        "abi": abi,
        "engine_version": version,
        "error": "verify string reference not found",
    }


def _parse_hex_bytes(text: str) -> bytes | None:
    cleaned = "".join(str(text or "").replace("\\x", "").replace("0x", "").split())
    if not cleaned or len(cleaned) % 2 != 0:
        return None
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return None


def _require_supported_snapshot(data: bytes, path: Path) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    recovered = parse_clustered_snapshot(data, path=str(path))
    if recovered.get("support_level") not in {"named", "structural"}:
        return None, {
            "success": False,
            "support_level": "unsupported",
            "features_hash": recovered.get("features_hash") or "",
            "error": "snapshot is unsupported; refusing to patch",
            "note": recovered.get("note") or "",
            "path": str(path),
        }
    return recovered, None


def _abi_siblings(path: Path) -> list[Path]:
    if path.parent.name not in _ABI_DIR_NAMES:
        return [path]
    lib_dir = path.parent.parent
    if not lib_dir.is_dir():
        return [path]
    found = []
    for child in sorted(lib_dir.iterdir()):
        if not child.is_dir():
            continue
        candidate = child / path.name
        if candidate.is_file():
            found.append(candidate)
    return found or [path]


def _manifest_path(binary: Path) -> Path:
    if binary.parent.name in _ABI_DIR_NAMES and binary.parent.parent.is_dir():
        return binary.parent.parent / "dart_aot_patch_manifest.json"
    return binary.parent / "dart_aot_patch_manifest.json"


def _identity_targets(
    primary: Path,
    data: bytes,
    recovered: dict[str, Any],
    function_offset: int,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    function = next(
        (item for item in recovered.get("functions") or [] if item.get("function_offset") == function_offset),
        None,
    )
    if function is None or function.get("function_size") in (None, 0):
        return None, {"success": False, "error": "function_offset is not a recovered function entry", "path": str(primary)}
    size = int(function["function_size"])
    if function_offset < 0 or function_offset + size > len(data):
        return None, {"success": False, "error": "recovered function extends outside the file", "path": str(primary)}
    code = data[function_offset:function_offset + size]
    features = recovered.get("features_hash") or ""
    targets: list[dict[str, Any]] = []
    for sibling in _abi_siblings(primary):
        check_cancelled()
        blob = sibling.read_bytes() if sibling != primary else data
        sibling_snapshot = recovered if sibling == primary else parse_clustered_snapshot(blob, path=str(sibling))
        if sibling_snapshot.get("features_hash") != features:
            continue
        if sibling_snapshot.get("support_level") not in {"named", "structural"}:
            continue
        for item in sibling_snapshot.get("functions") or []:
            offset = item.get("function_offset")
            item_size = item.get("function_size")
            if offset is None or int(item_size or 0) != size:
                continue
            offset = int(offset)
            if offset < 0 or offset + size > len(blob):
                continue
            if blob[offset:offset + size] == code:
                targets.append({
                    "path": sibling,
                    "offset": offset,
                    "abi_dir": sibling.parent.name if sibling.parent.name in _ABI_DIR_NAMES else "",
                })
                break
    if not any(item["path"].resolve() == primary.resolve() for item in targets):
        return None, {"success": False, "error": "primary function identity was not found", "path": str(primary)}
    return targets, None


def _plan_patch(path: Path, patch_plan: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}"}
    data = path.read_bytes()
    kind = str(patch_plan.get("kind") or "").strip().lower()
    if kind == "return_const":
        if "function_offset" not in patch_plan:
            return {"success": False, "error": "return_const plan requires function_offset"}
        try:
            function_offset = int(patch_plan["function_offset"])
        except (TypeError, ValueError):
            return {"success": False, "error": "function_offset is not an integer"}
        value = patch_plan.get("value")
        if isinstance(value, bool) or value not in (0, 1):
            return {"success": False, "error": "value must be 0 or 1"}
        abi = normalize_abi(str(patch_plan.get("abi") or ""))
        patch = return_const_bytes(abi, int(value))
        if patch is None:
            return {"success": False, "error": "abi must be arm64, arm, or x86_64"}
        if function_offset % 4 != 0:
            return {"success": False, "error": "entry is not 4-byte aligned", "path": str(path)}
        recovered, blocked = _require_supported_snapshot(data, path)
        if blocked is not None:
            return blocked
        assert recovered is not None
        targets, identity_error = _identity_targets(path, data, recovered, function_offset)
        if identity_error is not None:
            return identity_error
        assert targets is not None
        checked: list[dict[str, Any]] = []
        for target in targets:
            blob = target["path"].read_bytes()
            allowed, reason = entry_can_accept_patch(blob, int(target["offset"]), len(patch), abi)
            if not allowed:
                return {"success": False, "error": reason, "path": str(target["path"]), "offset": target["offset"]}
            checked.append({
                "path": str(target["path"]),
                "offset": int(target["offset"]),
                "offset_hex": f"0x{int(target['offset']):x}",
                "abi_dir": target["abi_dir"],
                "original_hex": blob[int(target["offset"]):int(target["offset"]) + len(patch)].hex(),
            })
        primary = next(item for item in checked if Path(item["path"]).resolve() == path.resolve())
        return {
            "success": True,
            "kind": "return_const",
            "path": str(path),
            "offset": primary["offset"],
            "offset_hex": primary["offset_hex"],
            "byte_length": len(patch),
            "original_hex": primary["original_hex"],
            "replace_hex": patch.hex(),
            "abi": abi,
            "value": int(value),
            "targets": checked,
            "description": patch_plan.get("description", ""),
            "features_hash": recovered.get("features_hash") or "",
            "validation_rules": [
                "Patch overwrites the function entry and does not change the file length.",
                "The entry is 4-byte aligned, inside an executable PT_LOAD segment, and decodes as an instruction.",
                "Every ABI copy with the same snapshot hash and the same code bytes is included.",
            ],
        }

    if not patch_plan.get("allow_raw"):
        return {"success": False, "error": "raw offset patches require allow_raw true"}
    try:
        offset = int(patch_plan.get("offset", -1))
    except (TypeError, ValueError):
        return {"success": False, "error": "offset is not an integer"}
    replace = _parse_hex_bytes(str(patch_plan.get("replace_hex") or ""))
    if offset < 0 or replace is None:
        return {"success": False, "error": "raw plan must include offset and replace_hex"}
    expected = _parse_hex_bytes(str(patch_plan.get("expected_original_hex") or ""))
    if expected is None:
        return {"success": False, "error": "raw patches require expected_original_hex"}
    _recovered, blocked = _require_supported_snapshot(data, path)
    if blocked is not None:
        return blocked
    if offset + len(replace) > len(data):
        return {"success": False, "error": "Patch extends past end of file."}
    original = data[offset:offset + len(replace)]
    if original != expected:
        return {
            "success": False,
            "error": "Original bytes do not match expected_original_hex.",
            "actual_original_hex": original.hex(),
            "expected_original_hex": expected.hex(),
        }
    abi = normalize_abi(str(patch_plan.get("abi") or "")) or elf_abi_name(data)
    allowed, reason = entry_can_accept_patch(data, offset, len(replace), abi)
    if not allowed:
        return {"success": False, "error": reason, "path": str(path), "offset": offset}
    return {
        "success": True,
        "kind": "raw",
        "path": str(path),
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "byte_length": len(replace),
        "original_hex": original.hex(),
        "replace_hex": replace.hex(),
        "abi": abi,
        "allow_raw": True,
        "targets": [{
            "path": str(path),
            "offset": offset,
            "offset_hex": f"0x{offset:x}",
            "abi_dir": path.parent.name if path.parent.name in _ABI_DIR_NAMES else "",
            "original_hex": original.hex(),
        }],
        "description": patch_plan.get("description", ""),
        "validation_rules": [
            "Raw patch is allowed only because allow_raw is true.",
            "The range is inside an executable segment and matches expected_original_hex.",
        ],
    }


def preview_dart_aot_patch(file_path: str | Path, patch_plan: dict[str, Any]) -> dict[str, Any]:
    return _plan_patch(Path(file_path), patch_plan)


def _validate_one(path: Path, offset: int, expected: bytes) -> dict[str, Any]:
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}", "path": str(path)}
    data = path.read_bytes()
    if offset < 0 or offset + len(expected) > len(data):
        return {"success": False, "error": "Validation range is outside file bounds.", "path": str(path)}
    actual = data[offset:offset + len(expected)]
    return {
        "success": actual == expected,
        "path": str(path),
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "expected_hex": expected.hex(),
        "actual_hex": actual.hex(),
    }


def validate_dart_aot_patch(file_path: str | Path, *, offset: int, expected_hex: str) -> dict[str, Any]:
    path = Path(file_path)
    expected = _parse_hex_bytes(expected_hex)
    if expected is None:
        return {"success": False, "error": "expected_hex is empty or malformed."}
    checks = [_validate_one(path, int(offset), expected)]
    manifest = _manifest_path(path)
    if manifest.is_file():
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            payload = {}
        for entry in payload.get("writes") or []:
            entry_path = Path(str(entry.get("path") or ""))
            if not entry_path:
                continue
            try:
                same = entry_path.resolve() == path.resolve()
            except OSError:
                same = False
            if same:
                continue
            entry_bytes = _parse_hex_bytes(str(entry.get("replace_hex") or ""))
            if entry_bytes is None:
                checks.append({"success": False, "error": "manifest replace_hex is malformed", "path": str(entry_path)})
                continue
            checks.append(_validate_one(entry_path, int(entry.get("offset") or 0), entry_bytes))
    result = dict(checks[0])
    result["success"] = all(item.get("success") for item in checks)
    result["checks"] = checks
    result["abis_checked"] = len(checks)
    return result


def apply_dart_aot_patch(
    file_path: str | Path,
    patch_plan: dict[str, Any],
    backup_dir: str | Path | None = None,
) -> dict[str, Any]:
    path = Path(file_path)
    plan = _plan_patch(path, patch_plan)
    if not plan.get("success"):
        return plan
    patch = bytes.fromhex(plan["replace_hex"])
    targets = plan.get("targets") or []
    backups: list[str] = []
    written: list[dict[str, Any]] = []
    originals: dict[Path, bytes] = {}
    backup_root = Path(backup_dir) if backup_dir else None
    if backup_root is not None:
        backup_root.mkdir(parents=True, exist_ok=True)
    try:
        for target in targets:
            target_path = Path(target["path"])
            originals[target_path] = target_path.read_bytes()
            backup_path = None
            if backup_root is not None:
                backup_path = backup_root / f"{target.get('abi_dir') or 'abi'}_{target_path.name}.bak"
                shutil.copy2(target_path, backup_path)
                backups.append(str(backup_path))
            updated = bytearray(originals[target_path])
            offset = int(target["offset"])
            updated[offset:offset + len(patch)] = patch
            target_path.write_bytes(updated)
            written.append({
                "path": str(target_path),
                "offset": offset,
                "offset_hex": f"0x{offset:x}",
                "abi_dir": target.get("abi_dir") or "",
                "replace_hex": patch.hex(),
                "original_hex": target.get("original_hex") or "",
                "backup_path": str(backup_path) if backup_path else None,
            })
    except Exception as exc:
        for target_path, original in originals.items():
            try:
                target_path.write_bytes(original)
            except OSError:
                pass
        return {"success": False, "error": f"Patch application failed: {exc}"}

    _atomic_write_json(_manifest_path(path), {"writes": written})
    primary_backup = next((item["backup_path"] for item in written if Path(item["path"]).resolve() == path.resolve()), None)
    return {
        "success": True,
        "kind": plan.get("kind"),
        "path": str(path),
        "backup_path": primary_backup,
        "backups": backups,
        "offset": plan["offset"],
        "offset_hex": plan["offset_hex"],
        "original_hex": plan["original_hex"],
        "replace_hex": plan["replace_hex"],
        "bytes_written": len(patch),
        "written": written,
        "features_hash": plan.get("features_hash") or "",
    }
