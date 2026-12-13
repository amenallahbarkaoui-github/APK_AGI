"""Builders for the synthetic Dart/Flutter fixtures.

The clustered snapshot uses the one profile hash the library accepts.
"""

from __future__ import annotations

import struct
from pathlib import Path

from apk_agent.tools.dart_snapshot import SYNTHETIC_PROFILE_HASH


HASH = bytes.fromhex(SYNTHETIC_PROFILE_HASH)
CODE_OFF = 0x100
RO_OFF = 0x200
NOP = bytes.fromhex("1F2003D5")
RET = bytes.fromhex("C0035FD6")
UNKNOWN_HASH = b"NOTATEST"


def build_clustered_snapshot(
    features_hash: bytes,
    *,
    kind: int = 1,
    strings: list[tuple[str, str]] | None = None,
    classes: list[dict] | None = None,
    fields: list[dict] | None = None,
    functions: list[dict] | None = None,
    codes: list[dict] | None = None,
) -> bytes:
    if len(features_hash) != 8:
        raise ValueError("features hash must be 8 bytes")
    buf = bytearray(32)
    struct.pack_into("<Q", buf, 0, 0xDCDCF5F5)
    struct.pack_into("<Q", buf, 16, kind)
    buf[24:32] = features_hash

    def add_u32(value: int) -> None:
        buf.extend(struct.pack("<I", value & 0xFFFFFFFF))

    def add_i32(value: int) -> None:
        buf.extend(struct.pack("<i", int(value)))

    def align() -> None:
        while len(buf) % 4:
            buf.append(0)

    one = [text for encoding, text in (strings or []) if encoding == "one"]
    two = [text for encoding, text in (strings or []) if encoding == "two"]
    clusters: list[tuple[int, list]] = []
    if one:
        clusters.append((1, one))
    if two:
        clusters.append((2, two))
    if classes:
        clusters.append((3, list(classes)))
    if fields:
        clusters.append((5, list(fields)))
    if functions:
        clusters.append((4, list(functions)))
    if codes:
        clusters.append((6, list(codes)))

    add_u32(len(clusters))
    for tag, items in clusters:
        add_u32(tag)
        add_u32(len(items))
        if tag == 1:
            for text in items:
                raw = text.encode("latin1")
                add_u32(len(raw))
                buf.extend(raw)
                align()
        elif tag == 2:
            for text in items:
                encoded = text.encode("utf-16-le")
                add_u32(len(text))
                buf.extend(encoded)
                align()
        elif tag == 3:
            for item in items:
                add_i32(item["name_index"])
                add_u32(item["class_id"])
        elif tag == 5:
            for item in items:
                add_i32(item["name_index"])
                add_i32(item["owner"])
                add_i32(item.get("type_index", -1))
        elif tag == 4:
            for item in items:
                add_i32(item["name_index"])
                add_i32(item["owner"])
                add_u32(item.get("flags", 0))
        elif tag == 6:
            for item in items:
                add_i32(item["owner"])
                buf.extend(struct.pack("<Q", int(item["entry"]) & 0xFFFFFFFFFFFFFFFF))
                add_u32(item["size"])
    struct.pack_into("<Q", buf, 8, len(buf))
    return bytes(buf)


def named_snapshot(*, entry: int = CODE_OFF, size: int = 4, kind: int = 1) -> bytes:
    return build_clustered_snapshot(
        HASH,
        kind=kind,
        strings=[("one", "Gate")],
        classes=[{"name_index": 0, "class_id": 7}],
        fields=[{"name_index": 0, "owner": 0, "type_index": -1}],
        functions=[{"name_index": 0, "owner": 0}],
        codes=[{"owner": 0, "entry": entry, "size": size}],
    )


def obfuscated_snapshot() -> bytes:
    return build_clustered_snapshot(
        HASH,
        strings=[],
        classes=[{"name_index": -1, "class_id": 1}],
        functions=[{"name_index": -1, "owner": 0}],
        codes=[{"owner": 0, "entry": CODE_OFF, "size": 4}],
    )


def encode_adrp(pc: int, target: int, rd: int = 0) -> bytes:
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm &= (1 << 21) - 1
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    insn = (1 << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def encode_add(imm12: int, rd: int = 0, rn: int = 0) -> bytes:
    if not 0 <= imm12 < 4096:
        raise ValueError(imm12)
    insn = 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def encode_bl(pc: int, target: int) -> bytes:
    delta = target - pc
    if delta % 4:
        raise ValueError(delta)
    imm = (delta >> 2) & 0x03FFFFFF
    return struct.pack("<I", 0x94000000 | imm)


def libapp_code(snapshot: bytes) -> bytes:
    relative = snapshot.find(b"Gate")
    if relative < 0:
        raise RuntimeError("snapshot string was not written")
    string_va = RO_OFF + relative
    code = bytearray(NOP * 16)
    code[0x10:0x14] = encode_adrp(CODE_OFF + 0x10, string_va)
    code[0x14:0x18] = encode_add(string_va & 0xFFF)
    code[0x18:0x1C] = encode_bl(CODE_OFF + 0x18, CODE_OFF)
    code[0x1C:0x20] = RET
    return bytes(code)


def _shstrtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    buf = bytearray(b"\x00")
    offsets = {"": 0}
    for name in names:
        offsets[name] = len(buf)
        buf += name.encode("ascii") + b"\x00"
    return bytes(buf), offsets


def _shdr(name_off: int, sh_type: int, sh_flags: int, sh_addr: int, sh_offset: int, sh_size: int, align: int) -> bytes:
    return struct.pack("<IIQQQQIIQQ", name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, 0, 0, align, 0)


def build_elf(code: bytes, rodata: bytes, *, with_sections: bool, machine: int = 0xB7) -> bytes:
    if len(code) > RO_OFF - CODE_OFF:
        raise ValueError("code overlaps the rodata segment")
    blob = bytearray(RO_OFF + len(rodata))
    blob[CODE_OFF:CODE_OFF + len(code)] = code
    blob[RO_OFF:RO_OFF + len(rodata)] = rodata
    if with_sections:
        shstr, name_off = _shstrtab([".text", ".rodata", ".shstrtab"])
        while len(blob) % 8:
            blob.append(0)
        shstr_off = len(blob)
        blob += shstr
        while len(blob) % 8:
            blob.append(0)
        shoff = len(blob)
        blob += b"".join([
            _shdr(0, 0, 0, 0, 0, 0, 0),
            _shdr(name_off[".text"], 1, 2 | 4, CODE_OFF, CODE_OFF, len(code), 4),
            _shdr(name_off[".rodata"], 1, 2, RO_OFF, RO_OFF, len(rodata), 1),
            _shdr(name_off[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 1),
        ])
        e_shoff, e_shentsize, e_shnum, e_shstrndx = shoff, 64, 4, 3
    else:
        e_shoff = e_shentsize = e_shnum = e_shstrndx = 0

    blob[0:4] = b"\x7fELF"
    blob[4] = 2
    blob[5] = 1
    blob[6] = 1
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        blob,
        16,
        3,
        machine,
        1,
        0,
        64,
        e_shoff,
        0,
        64,
        56,
        2,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    )
    def phdr(flags: int, offset: int, filesz: int) -> bytes:
        return struct.pack("<IIQQQQQQ", 1, flags, offset, offset, offset, filesz, filesz, 1)

    program = phdr(5, CODE_OFF, len(code)) + phdr(4, RO_OFF, len(rodata))
    blob[64:64 + len(program)] = program
    return bytes(blob)


def libflutter_bytes(anchor: str) -> bytes:
    rodata = anchor.encode("ascii") + b"\x00Flutter 3.16.9\x00"
    code = bytearray(16)
    code[0:4] = encode_adrp(CODE_OFF, RO_OFF)
    code[4:8] = encode_add(RO_OFF & 0xFFF)
    code[8:12] = RET
    code[12:16] = NOP
    return build_elf(bytes(code), rodata, with_sections=True)


def libflutter_without_verify() -> bytes:
    return build_elf(NOP * 4, b"Flutter 3.16.9\x00", with_sections=True)


def build_kernel() -> bytes:
    libraries = [("package:app/main.dart", ["Gate"])]
    buf = bytearray(struct.pack("<II", 0x90ABCDEF, 1))
    buf += struct.pack("<I", len(libraries))
    for name, class_names in libraries:
        raw = name.encode("utf-8")
        buf += struct.pack("<I", len(raw)) + raw
        buf += struct.pack("<I", len(class_names))
        for class_name in class_names:
            encoded = class_name.encode("utf-8")
            buf += struct.pack("<I", len(encoded)) + encoded
    return bytes(buf)


def named_libapp(*, with_sections: bool = True, entry: int = CODE_OFF, code: bytes | None = None) -> bytes:
    snapshot = named_snapshot(entry=entry)
    return build_elf(code if code is not None else libapp_code(snapshot), snapshot, with_sections=with_sections)


def materialize(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "elf_with_sections.so").write_bytes(build_elf(NOP, b"readable-segment", with_sections=True))
    (root / "elf_no_sections.so").write_bytes(build_elf(NOP, b"readable-segment", with_sections=False))
    libapp = named_libapp()
    (root / "libapp_named.so").write_bytes(libapp)
    unknown = build_clustered_snapshot(
        UNKNOWN_HASH,
        strings=[("one", "Gate")],
        classes=[{"name_index": 0, "class_id": 7}],
        functions=[{"name_index": 0, "owner": 0}],
        codes=[{"owner": 0, "entry": CODE_OFF, "size": 4}],
    )
    (root / "libapp_unknown_hash.so").write_bytes(build_elf(NOP * 4, unknown, with_sections=True))
    (root / "libapp_unknown_magic.so").write_bytes(
        build_elf(NOP * 4, b"not-a-dart-snapshot", with_sections=True)
    )
    (root / "libflutter_verify.so").write_bytes(
        libflutter_bytes("ssl_crypto_x509_session_verify_cert_chain")
    )
    (root / "kernel_blob.bin").write_bytes(build_kernel())

    tree = root / "apk_tree"
    for abi, anchor in (
        ("arm64-v8a", "ssl_crypto_x509_session_verify_cert_chain"),
        ("armeabi-v7a", "ssl_verify_peer_cert"),
    ):
        abi_dir = tree / "lib" / abi
        abi_dir.mkdir(parents=True, exist_ok=True)
        (abi_dir / "libapp.so").write_bytes(libapp)
        (abi_dir / "libflutter.so").write_bytes(libflutter_bytes(anchor))
    assets = tree / "assets" / "flutter_assets"
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "kernel_blob.bin").write_bytes(build_kernel())
    (assets / "AssetManifest.json").write_text('{"assets":["assets/icon.png"]}', encoding="utf-8")
    (assets / "AssetManifest.bin").write_bytes(b"\x00assetmanifest")
    (assets / "isolate_snapshot_data").write_bytes(b"isolate-snapshot")
    (assets / "vm_snapshot_data").write_bytes(b"vm-snapshot")
