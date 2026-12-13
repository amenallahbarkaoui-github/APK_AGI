"""Clustered Dart snapshot and kernel blob readers.

The only clustered-snapshot profile this module will decode is the synthetic
fixture profile ``synthetic_cluster_v1``. Its features hash is the ASCII bytes
``APKAGI01`` (hex ``41504b4147493031``). Real Flutter engine hashes are not
listed. An unknown hash is returned as ``unsupported`` and no classes,
functions, fields, or strings are invented from the payload.

Header layout, little-endian, 32 bytes:

- ``u64`` magic. The low 32 bits are ``0xDCDCF5F5``, so the first bytes are
  ``f5 f5 dc dc``.
- ``u64`` length. Snapshot size in bytes, including this header.
- ``u64`` kind. ``0`` is a VM snapshot and ``1`` is an isolate snapshot.
- ``u8[8]`` features hash.

``synthetic_cluster_v1`` then stores a ``u32`` cluster count and clusters.
Each cluster is a ``u32`` tag, a ``u32`` object count, and that many objects.
Tags are OneByteString (1), TwoByteString (2), Class (3), Function (4),
Field (5), and Code (6). Name fields are indexes into the string pool, or
``-1`` when the name is absent. Code ``entry_offset`` is a file offset in the
enclosing ELF, not an offset relative to the snapshot blob.

``kernel_blob.bin`` is a separate reader. Names recovered from it are dill
metadata. They are not file offsets in ``libapp.so``.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Sequence

from apk_agent.progress import check_cancelled


_SNAPSHOT_MAGIC = b"\xf5\xf5\xdc\xdc"
_SNAPSHOT_MAGIC_VALUE = 0xDCDCF5F5
_HEADER_SIZE = 32
_KERNEL_MAGIC = 0x90ABCDEF
_KERNEL_NOTE = "These names are not file offsets in libapp.so."

_TAG_ONE_BYTE_STRING = 1
_TAG_TWO_BYTE_STRING = 2
_TAG_CLASS = 3
_TAG_FUNCTION = 4
_TAG_FIELD = 5
_TAG_CODE = 6

_KIND_NAMES = {0: "vm", 1: "isolate"}

# Only hashes this repository has actually parsed. Do not add a Flutter
# engine hash until a fixture built with that engine has been tested.
SYNTHETIC_PROFILE_HASH = "41504b4147493031"
TESTED_PROFILES: dict[str, str] = {
    SYNTHETIC_PROFILE_HASH: "synthetic_cluster_v1",
}


def recover_dart_snapshot(file_path: str | Path) -> dict[str, Any]:
    """Recover a clustered snapshot or a kernel dill from one file."""
    path = Path(file_path)
    if not path.is_file():
        return {
            "success": False,
            "support_level": "unsupported",
            "error": f"File not found: {path}",
            "features_hash": "",
            "classes": [],
            "functions": [],
            "fields": [],
            "code": [],
            "strings": [],
        }
    data = path.read_bytes()
    check_cancelled()
    if path.name == "kernel_blob.bin" or _has_kernel_magic(data):
        return read_kernel_blob(data, path=str(path))
    return parse_clustered_snapshot(data, path=str(path))


def parse_clustered_snapshot(data: bytes, *, path: str = "") -> dict[str, Any]:
    """Parse one clustered snapshot. Unknown hashes do not walk clusters."""
    check_cancelled()
    header = _find_header(data)
    if header is None:
        return _unsupported(
            path=path,
            features_hash="",
            note="Clustered snapshot magic f5 f5 dc dc was not found.",
        )
    features_hash = header["features_hash"]
    profile = TESTED_PROFILES.get(features_hash)
    if profile is None:
        return _unsupported(
            path=path,
            features_hash=features_hash,
            note=(
                "Snapshot features hash is not in the tested profile table. "
                "No classes or functions were inferred."
            ),
            header=header,
        )
    try:
        parsed = _parse_synthetic_cluster_v1(data, header)
    except (struct.error, UnicodeError, ValueError) as exc:
        return _unsupported(
            path=path,
            features_hash=features_hash,
            note=f"Tested profile {profile} rejected the payload: {exc}",
            header=header,
        )
    names = [item.get("name") or "" for item in parsed["classes"]]
    names.extend(item.get("name") or "" for item in parsed["functions"])
    obfuscated = not any(names)
    support_level = "structural" if obfuscated else "named"
    kind_code = int(header["kind"])
    return {
        "success": True,
        "path": path,
        "format": "clustered_snapshot",
        "support_level": support_level,
        "profile": profile,
        "obfuscated": obfuscated,
        "snapshot_offset": header["offset"],
        "length": header["length"],
        "kind": _KIND_NAMES.get(kind_code, f"kind_{kind_code}"),
        "kind_code": kind_code,
        "features_hash": features_hash,
        "classes": parsed["classes"],
        "functions": parsed["functions"],
        "fields": parsed["fields"],
        "code": parsed["code"],
        "strings": parsed["strings"],
        "note": "",
    }


def read_kernel_blob(data: bytes, *, path: str = "") -> dict[str, Any]:
    """Read library and class names from a kernel dill blob.

    Version 1 is the tested name directory used by the fixture. Other versions
    are accepted only when a string table parses, and then only ``package:``
    and ``dart:`` strings are reported as libraries. Class names are not guessed.
    """
    check_cancelled()
    base = {
        "success": False,
        "path": path,
        "format": "kernel",
        "support_level": "unsupported",
        "profile": "",
        "obfuscated": False,
        "features_hash": "",
        "classes": [],
        "functions": [],
        "fields": [],
        "code": [],
        "strings": [],
        "libraries": [],
        "format_version": None,
        "note": _KERNEL_NOTE,
    }
    if not _has_kernel_magic(data) or len(data) < 8:
        base["note"] = f"Kernel magic was not found. {_KERNEL_NOTE}"
        return base
    version = struct.unpack_from("<I", data, 4)[0]
    base["format_version"] = int(version)
    try:
        if version == 1:
            libraries, classes = _parse_kernel_directory(data)
            profile = "kernel_name_directory_v1"
        else:
            libraries, classes, profile = _parse_kernel_string_table(data)
    except (struct.error, UnicodeError, ValueError) as exc:
        base["note"] = f"Kernel payload was not decoded ({exc}). {_KERNEL_NOTE}"
        return base
    if not libraries and not classes:
        base["note"] = (
            "No library or class names were decoded from this dill version. "
            + _KERNEL_NOTE
        )
        base["profile"] = profile
        return base
    base.update({
        "success": True,
        "support_level": "named",
        "profile": profile,
        "libraries": libraries,
        "classes": classes,
        "note": _KERNEL_NOTE,
    })
    return base


def query_snapshot_records(
    recovered: dict[str, Any],
    *,
    query: str = "",
    page: int = 1,
    page_size: int = 25,
) -> dict[str, Any]:
    """Filter recovered names and strings and return one page."""
    records = _flatten_records(recovered)
    needle = query.strip().lower()
    if needle:
        records = [record for record in records if needle in record["name"].lower()]
    page = 1 if page < 1 else int(page)
    page_size = 25 if page_size < 1 else min(int(page_size), 200)
    start = (page - 1) * page_size
    return {
        "total": len(records),
        "page": page,
        "page_size": page_size,
        "matches": records[start:start + page_size],
        "records": records,
    }


def arm64_code_xrefs(
    data: bytes,
    segments: Sequence[Any],
    function_offset: int,
    function_size: int,
) -> dict[str, Any]:
    """Find ARM64 ADRP/ADD string references and BL targets in one range."""
    check_cancelled()
    if function_offset < 0 or function_size < 4:
        return {"string_refs": [], "bl_targets": []}
    if function_offset + function_size > len(data):
        return {"string_refs": [], "bl_targets": []}
    string_refs: list[dict[str, Any]] = []
    bl_targets: list[dict[str, Any]] = []
    steps = 0
    index = 0
    while index + 4 <= function_size:
        steps += 1
        if steps % 1024 == 0:
            check_cancelled()
        off = function_offset + index
        insn = struct.unpack_from("<I", data, off)[0]
        pc = _file_to_vaddr(segments, off)
        if pc is not None and index + 8 <= function_size:
            nxt = struct.unpack_from("<I", data, off + 4)[0]
            adrp = _decode_adrp(insn, pc)
            add = _decode_add_imm(nxt)
            if adrp is not None and add is not None and add[0] == adrp[0] and add[1] == adrp[0]:
                address = adrp[1] + add[2]
                file_off = _vaddr_to_file(segments, address)
                value = _printable_at(data, file_off) if file_off is not None else ""
                string_refs.append({
                    "from_offset": off,
                    "from_offset_hex": f"0x{off:x}",
                    "address": address,
                    "address_hex": f"0x{address:x}",
                    "file_offset": file_off,
                    "value": value,
                })
        if pc is not None:
            target = _decode_bl(insn, pc)
            if target is not None:
                file_off = _vaddr_to_file(segments, target)
                bl_targets.append({
                    "from_offset": off,
                    "from_offset_hex": f"0x{off:x}",
                    "target": target,
                    "target_hex": f"0x{target:x}",
                    "file_offset": file_off,
                })
        index += 4
    return {"string_refs": string_refs, "bl_targets": bl_targets}


def find_arm64_string_entry(
    data: bytes,
    segments: Sequence[Any],
    string_offsets: Sequence[int],
) -> int | None:
    """Return the ADRP file offset of the first ADRP/ADD pair that targets a string."""
    targets = {int(item) for item in string_offsets}
    if not targets:
        return None
    steps = 0
    for segment in segments:
        if not getattr(segment, "executable", False):
            continue
        start = int(segment.offset)
        end = start + int(segment.size)
        off = start if start % 4 == 0 else start + (4 - (start % 4))
        while off + 8 <= end and off + 8 <= len(data):
            steps += 1
            if steps % 4096 == 0:
                check_cancelled()
            pc = _file_to_vaddr(segments, off)
            if pc is not None:
                insn = struct.unpack_from("<I", data, off)[0]
                nxt = struct.unpack_from("<I", data, off + 4)[0]
                adrp = _decode_adrp(insn, pc)
                add = _decode_add_imm(nxt)
                if adrp is not None and add is not None and add[0] == adrp[0] and add[1] == adrp[0]:
                    file_off = _vaddr_to_file(segments, adrp[1] + add[2])
                    if file_off in targets:
                        return off
            off += 4
    return None


def find_x86_64_string_entry(
    data: bytes,
    segments: Sequence[Any],
    string_offsets: Sequence[int],
) -> int | None:
    """Return the file offset of a RIP-relative LEA that targets a string."""
    targets = {int(item) for item in string_offsets}
    if not targets:
        return None
    steps = 0
    for segment in segments:
        if not getattr(segment, "executable", False):
            continue
        start = int(segment.offset)
        end = min(len(data), start + int(segment.size))
        off = start
        while off + 7 <= end:
            steps += 1
            if steps % 8192 == 0:
                check_cancelled()
            if data[off] in (0x48, 0x4C) and data[off + 1] == 0x8D and (data[off + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", data, off + 3)[0]
                next_ip = _file_to_vaddr(segments, off + 7)
                if next_ip is not None:
                    file_off = _vaddr_to_file(segments, next_ip + disp)
                    if file_off in targets:
                        return off
            off += 1
    return None


def _unsupported(
    *,
    path: str,
    features_hash: str,
    note: str,
    header: dict[str, Any] | None = None,
) -> dict[str, Any]:
    kind_code = int(header["kind"]) if header else None
    return {
        "success": False,
        "path": path,
        "format": "clustered_snapshot",
        "support_level": "unsupported",
        "profile": "",
        "obfuscated": False,
        "snapshot_offset": header["offset"] if header else None,
        "length": header["length"] if header else None,
        "kind": _KIND_NAMES.get(kind_code, "") if kind_code is not None else "",
        "kind_code": kind_code,
        "features_hash": features_hash,
        "classes": [],
        "functions": [],
        "fields": [],
        "code": [],
        "strings": [],
        "note": note,
    }


def _find_header(data: bytes) -> dict[str, Any] | None:
    start = 0
    seen = 0
    while True:
        idx = data.find(_SNAPSHOT_MAGIC, start)
        if idx < 0:
            return None
        seen += 1
        if seen % 64 == 0:
            check_cancelled()
        header = _header_at(data, idx)
        if header is not None:
            return header
        start = idx + 1


def _header_at(data: bytes, offset: int) -> dict[str, Any] | None:
    if offset < 0 or offset + _HEADER_SIZE > len(data):
        return None
    magic = struct.unpack_from("<Q", data, offset)[0]
    if (magic & 0xFFFFFFFF) != _SNAPSHOT_MAGIC_VALUE:
        return None
    length = struct.unpack_from("<Q", data, offset + 8)[0]
    kind = struct.unpack_from("<Q", data, offset + 16)[0]
    if length < _HEADER_SIZE or offset + length > len(data):
        return None
    if kind > 16:
        return None
    features = data[offset + 24:offset + 32]
    return {
        "offset": offset,
        "length": int(length),
        "kind": int(kind),
        "features_hash": features.hex(),
    }


def _parse_synthetic_cluster_v1(data: bytes, header: dict[str, Any]) -> dict[str, list]:
    blob = data[header["offset"]:header["offset"] + header["length"]]
    if len(blob) < _HEADER_SIZE + 4:
        raise ValueError("snapshot is shorter than the cluster count")
    pos = _HEADER_SIZE
    cluster_count, pos = _read_u32(blob, pos)
    if cluster_count > 100_000:
        raise ValueError("cluster count is not credible")
    raw_strings: list[dict[str, Any]] = []
    raw_classes: list[dict[str, Any]] = []
    raw_functions: list[dict[str, Any]] = []
    raw_fields: list[dict[str, Any]] = []
    raw_code: list[dict[str, Any]] = []
    for _ in range(cluster_count):
        check_cancelled()
        tag, pos = _read_u32(blob, pos)
        count, pos = _read_u32(blob, pos)
        if count > 1_000_000:
            raise ValueError("cluster object count is not credible")
        for _obj in range(count):
            if tag == _TAG_ONE_BYTE_STRING:
                nbytes, pos = _read_u32(blob, pos)
                if nbytes > 1_000_000:
                    raise ValueError("string length is not credible")
                start = pos
                raw, pos = _read_bytes(blob, pos, nbytes)
                pos = _align4(blob, pos)
                raw_strings.append({
                    "kind": "OneByteString",
                    "value": raw.decode("latin1"),
                    "offset": header["offset"] + start,
                    "length": nbytes,
                })
            elif tag == _TAG_TWO_BYTE_STRING:
                nunits, pos = _read_u32(blob, pos)
                if nunits > 1_000_000:
                    raise ValueError("string length is not credible")
                start = pos
                raw, pos = _read_bytes(blob, pos, nunits * 2)
                pos = _align4(blob, pos)
                raw_strings.append({
                    "kind": "TwoByteString",
                    "value": raw.decode("utf-16-le"),
                    "offset": header["offset"] + start,
                    "length": nunits,
                })
            elif tag == _TAG_CLASS:
                name_index, pos = _read_i32(blob, pos)
                class_id, pos = _read_u32(blob, pos)
                raw_classes.append({"name_index": name_index, "class_id": class_id})
            elif tag == _TAG_FUNCTION:
                name_index, pos = _read_i32(blob, pos)
                owner_index, pos = _read_i32(blob, pos)
                _flags, pos = _read_u32(blob, pos)
                raw_functions.append({"name_index": name_index, "owner_index": owner_index})
            elif tag == _TAG_FIELD:
                name_index, pos = _read_i32(blob, pos)
                owner_index, pos = _read_i32(blob, pos)
                type_index, pos = _read_i32(blob, pos)
                raw_fields.append({
                    "name_index": name_index,
                    "owner_index": owner_index,
                    "type_index": type_index,
                })
            elif tag == _TAG_CODE:
                owner_index, pos = _read_i32(blob, pos)
                entry, pos = _read_u64(blob, pos)
                size, pos = _read_u32(blob, pos)
                if size > 16_000_000:
                    raise ValueError("code size is not credible")
                raw_code.append({
                    "owner_index": owner_index,
                    "entry_offset": entry,
                    "size": size,
                })
            else:
                raise ValueError(f"unknown cluster tag {tag}")
    if pos > len(blob):
        raise ValueError("cluster walk ran past the snapshot length")

    strings = []
    for item in raw_strings:
        strings.append({
            "kind": item["kind"],
            "value": item["value"],
            "offset": item["offset"],
            "length": item["length"],
        })
    classes = []
    for item in raw_classes:
        classes.append({
            "name": _pool_name(item["name_index"], strings),
            "class_id": item["class_id"],
            "name_index": item["name_index"],
        })
    functions = []
    for item in raw_functions:
        owner = _owner_name(item["owner_index"], classes)
        name_index = item["name_index"]
        functions.append({
            "name": _pool_name(name_index, strings),
            "owner": owner,
            "owner_index": item["owner_index"],
            "name_index": name_index,
            "name_offset": strings[name_index]["offset"] if 0 <= name_index < len(strings) else None,
            "function_offset": None,
            "function_size": None,
        })
    fields = []
    for item in raw_fields:
        fields.append({
            "name": _pool_name(item["name_index"], strings),
            "owner": _owner_name(item["owner_index"], classes),
            "owner_index": item["owner_index"],
            "name_index": item["name_index"],
            "type_index": item["type_index"],
        })
    code = []
    for item in raw_code:
        owner_index = item["owner_index"]
        if owner_index < -1 or owner_index >= len(functions):
            raise ValueError("code owner is outside the function table")
        owner = functions[owner_index]["name"] if owner_index >= 0 else ""
        entry = int(item["entry_offset"])
        size = int(item["size"])
        if owner_index >= 0 and functions[owner_index]["function_offset"] is None:
            functions[owner_index]["function_offset"] = entry
            functions[owner_index]["function_size"] = size
        code.append({
            "owner": owner,
            "owner_index": owner_index,
            "entry_offset": entry,
            "size": size,
        })
    return {
        "strings": strings,
        "classes": classes,
        "functions": functions,
        "fields": fields,
        "code": code,
    }


def _pool_name(index: int, strings: list[dict[str, Any]]) -> str:
    if index < 0:
        return ""
    if index >= len(strings):
        raise ValueError("name index is outside the string pool")
    return str(strings[index]["value"])


def _owner_name(index: int, classes: list[dict[str, Any]]) -> str:
    if index < 0:
        return ""
    if index >= len(classes):
        raise ValueError("owner index is outside the class table")
    return str(classes[index]["name"])


def _read_u32(blob: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(blob):
        raise ValueError("truncated u32")
    return struct.unpack_from("<I", blob, pos)[0], pos + 4


def _read_i32(blob: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(blob):
        raise ValueError("truncated i32")
    return struct.unpack_from("<i", blob, pos)[0], pos + 4


def _read_u64(blob: bytes, pos: int) -> tuple[int, int]:
    if pos + 8 > len(blob):
        raise ValueError("truncated u64")
    return struct.unpack_from("<Q", blob, pos)[0], pos + 8


def _read_bytes(blob: bytes, pos: int, size: int) -> tuple[bytes, int]:
    if size < 0 or pos + size > len(blob):
        raise ValueError("truncated bytes")
    return blob[pos:pos + size], pos + size


def _align4(blob: bytes, pos: int) -> int:
    aligned = (pos + 3) & ~3
    if aligned > len(blob):
        raise ValueError("alignment ran past the snapshot")
    return aligned


def _parse_kernel_directory(data: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pos = 8
    count, pos = _read_u32(data, pos)
    if count > 100_000:
        raise ValueError("library count is not credible")
    libraries: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []
    for _ in range(count):
        check_cancelled()
        name, pos = _read_counted_text(data, pos)
        class_count, pos = _read_u32(data, pos)
        if class_count > 100_000:
            raise ValueError("class count is not credible")
        class_names: list[str] = []
        for _cls in range(class_count):
            class_name, pos = _read_counted_text(data, pos)
            class_names.append(class_name)
            classes.append({"name": class_name, "library": name})
        libraries.append({"name": name, "classes": class_names})
    return libraries, classes


def _parse_kernel_string_table(data: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    if len(data) < 12:
        raise ValueError("dill is shorter than a string table")
    count = struct.unpack_from("<I", data, 8)[0]
    if count < 1 or count > 100_000:
        raise ValueError("string table count is not credible")
    offsets_at = 12
    if offsets_at + (4 * count) > len(data):
        raise ValueError("string table offsets are truncated")
    ends = list(struct.unpack_from("<" + ("I" * count), data, offsets_at))
    previous = 0
    for end in ends:
        if end <= previous:
            raise ValueError("string table offsets are not increasing")
        previous = end
    blob_at = offsets_at + (4 * count)
    if blob_at + ends[-1] > len(data):
        raise ValueError("string table bytes are truncated")
    blob = data[blob_at:blob_at + ends[-1]]
    strings: list[str] = []
    prev = 0
    for end in ends:
        strings.append(blob[prev:end].decode("utf-8"))
        prev = end
    libraries = [
        {"name": item, "classes": []}
        for item in strings
        if item.startswith("package:") or item.startswith("dart:")
    ]
    return libraries, [], "kernel_string_table"


def _read_counted_text(data: bytes, pos: int) -> tuple[str, int]:
    length, pos = _read_u32(data, pos)
    if length > 1_000_000:
        raise ValueError("name length is not credible")
    raw, pos = _read_bytes(data, pos, length)
    return raw.decode("utf-8"), pos


def _has_kernel_magic(data: bytes) -> bool:
    if len(data) < 4:
        return False
    return struct.unpack_from("<I", data, 0)[0] == _KERNEL_MAGIC


def _flatten_records(recovered: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for library in recovered.get("libraries") or []:
        if isinstance(library, dict):
            records.append({"kind": "library", "name": str(library.get("name") or ""), "library": library.get("name") or ""})
        else:
            records.append({"kind": "library", "name": str(library)})
    for item in recovered.get("classes") or []:
        records.append({"kind": "class", "name": str(item.get("name") or ""), **item})
    for item in recovered.get("functions") or []:
        records.append({"kind": "function", "name": str(item.get("name") or ""), **item})
    for item in recovered.get("fields") or []:
        records.append({"kind": "field", "name": str(item.get("name") or ""), **item})
    for item in recovered.get("strings") or []:
        records.append({
            "kind": "string",
            "name": str(item.get("value") or ""),
            "string_kind": item.get("kind") or "",
            "offset": item.get("offset"),
            "length": item.get("length"),
        })
    return records


def _file_to_vaddr(segments: Sequence[Any], file_off: int) -> int | None:
    for segment in segments:
        start = int(segment.offset)
        size = int(segment.size)
        if start <= file_off < start + size:
            return int(segment.vaddr) + (file_off - start)
    return None


def _vaddr_to_file(segments: Sequence[Any], vaddr: int) -> int | None:
    for segment in segments:
        start = int(segment.vaddr)
        size = int(segment.size)
        if start <= vaddr < start + size:
            return int(segment.offset) + (vaddr - start)
    return None


def _printable_at(data: bytes, offset: int | None, limit: int = 128) -> str:
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = offset
    stop = min(len(data), offset + limit)
    while end < stop and 32 <= data[end] <= 126:
        end += 1
    if end == offset:
        return ""
    return data[offset:end].decode("ascii")


def _decode_adrp(insn: int, pc: int) -> tuple[int, int] | None:
    if (insn & 0x9F000000) != 0x90000000:
        return None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21) << 12
    return rd, (pc & ~0xFFF) + imm


def _decode_add_imm(insn: int) -> tuple[int, int, int] | None:
    if (insn & 0xFF000000) != 0x91000000:
        return None
    shift = (insn >> 22) & 0x3
    imm = (insn >> 10) & 0xFFF
    if shift == 1:
        imm <<= 12
    elif shift != 0:
        return None
    rn = (insn >> 5) & 0x1F
    rd = insn & 0x1F
    return rd, rn, imm


def _decode_bl(insn: int, pc: int) -> int | None:
    if (insn >> 26) != 0b100101:
        return None
    return pc + (_sign_extend(insn & 0x03FFFFFF, 26) << 2)


def _sign_extend(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    if value & (1 << (bits - 1)):
        value -= 1 << bits
    return value
