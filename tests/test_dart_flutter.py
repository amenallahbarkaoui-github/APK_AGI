"""Synthetic ELF and Dart snapshot coverage for the Flutter AOT pipeline."""

from __future__ import annotations

import json
import shutil
import struct
import sys
from pathlib import Path

import pytest

from apk_agent.tools.apk_patcher import _FLUTTER_RET0, patch_flutter_ssl
from apk_agent.tools.dart_aot import (
    analyze_dart_aot,
    apply_dart_aot_patch,
    build_dart_aot_index,
    discover_flutter_artifacts,
    locate_dart_aot_candidates,
    preview_dart_aot_patch,
    query_dart_snapshot,
    recover_dart_snapshot,
    return_const_bytes,
    validate_dart_aot_patch,
    xrefs_dart_code,
)
from apk_agent.tools.dart_snapshot import SYNTHETIC_PROFILE_HASH, TESTED_PROFILES
from apk_agent.tools.orchestration_router import _route_sequence
from tests.dart_fixture_builders import (
    CODE_OFF,
    HASH,
    NOP,
    RET,
    UNKNOWN_HASH,
    build_clustered_snapshot,
    build_elf,
    libflutter_without_verify,
    materialize,
    named_libapp,
    named_snapshot,
    obfuscated_snapshot,
)


ROOT = Path(__file__).resolve().parent / "fixtures" / "dart"
STALE_PROLOGUES = (
    bytes.fromhex("F00F1CF8F05001A9F05002A9"),
    bytes.fromhex("F04301D1FE6701A9F85F02A9F65703A9F44F04A9"),
)
RET0 = bytes.fromhex("E0031F2AC0035FD6")
RET1 = bytes.fromhex("20008052C0035FD6")


def setup_module() -> None:
    materialize(ROOT)


def _copy_tree(tmp_path: Path, name: str = "apk") -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    dest = tmp_path / name
    shutil.copytree(ROOT / "apk_tree", dest)
    return dest


def _no_string_table(value) -> None:
    if isinstance(value, dict):
        strings = value.get("strings")
        if isinstance(strings, list) and strings and isinstance(strings[0], dict):
            raise AssertionError("full string list was returned to the caller")
        for item in value.values():
            _no_string_table(item)
    elif isinstance(value, list):
        for item in value:
            _no_string_table(item)


def test_only_the_synthetic_profile_hash_is_accepted() -> None:
    assert TESTED_PROFILES == {SYNTHETIC_PROFILE_HASH: "synthetic_cluster_v1"}
    assert HASH == bytes.fromhex(SYNTHETIC_PROFILE_HASH)
    assert "import capstone" not in Path(recover_dart_snapshot.__code__.co_filename).read_text(encoding="utf-8")
    assert "capstone" not in sys.modules


def test_return_const_bytes_match_existing_flutter_sequences() -> None:
    assert return_const_bytes("arm64", 0) == _FLUTTER_RET0["arm64"]
    assert return_const_bytes("arm", 0) == _FLUTTER_RET0["arm"]
    assert return_const_bytes("x86_64", 0) == _FLUTTER_RET0["x86_64"]
    assert return_const_bytes("arm64", 1) == RET1


def test_elf_section_table_and_program_header_fallback() -> None:
    with_sections = analyze_dart_aot(ROOT / "elf_with_sections.so")
    without_sections = analyze_dart_aot(ROOT / "elf_no_sections.so")

    assert ".text" in with_sections["section_names"]
    assert ".rodata" in with_sections["section_names"]
    assert with_sections["used_program_header_fallback"] is False
    assert any(segment["executable"] and segment["readable"] for segment in with_sections["load_segments"])

    assert without_sections["used_program_header_fallback"] is True
    assert not any(name == ".text" for name in without_sections["section_names"])
    assert any(name.startswith("PT_LOAD") and name.endswith("+RX") for name in without_sections["section_names"])
    executable = [segment for segment in without_sections["load_segments"] if segment["executable"]]
    readable = [segment for segment in without_sections["load_segments"] if segment["readable"] and not segment["executable"]]
    assert executable and readable
    assert executable[0]["flags"] & 1
    assert readable[0]["flags"] & 4


def test_named_snapshot_recovers_one_class_function_string_and_four_byte_entry() -> None:
    path = ROOT / "libapp_named.so"
    recovered = recover_dart_snapshot(path)
    assert recovered["success"] is True
    assert recovered["support_level"] == "named"
    assert recovered["profile"] == "synthetic_cluster_v1"
    assert recovered["features_hash"] == SYNTHETIC_PROFILE_HASH
    assert recovered["kind"] == "isolate"
    assert recovered["obfuscated"] is False
    assert [item["name"] for item in recovered["classes"]] == ["Gate"]
    assert len(recovered["functions"]) == 1
    assert len(recovered["strings"]) == 1
    assert recovered["strings"][0]["kind"] == "OneByteString"
    assert recovered["strings"][0]["value"] == "Gate"
    assert len(recovered["fields"]) == 1
    assert recovered["fields"][0]["name"] == "Gate"
    function = recovered["functions"][0]
    assert function["name"] == "Gate"
    assert function["owner"] == "Gate"
    assert function["function_size"] == 4
    assert function["function_offset"] % 4 == 0
    entry = path.read_bytes()[function["function_offset"]:function["function_offset"] + 4]
    assert len(entry) == 4
    assert ((struct.unpack("<I", entry)[0] >> 25) & 0xF) not in (0, 1, 3)
    assert recovered["code"][0]["size"] == 4
    assert recovered["code"][0]["entry_offset"] == function["function_offset"]


def test_snapshot_without_section_table_still_recovers(tmp_path: Path) -> None:
    path = tmp_path / "libapp.so"
    path.write_bytes(named_libapp(with_sections=False))
    recovered = recover_dart_snapshot(path)
    analyzed = analyze_dart_aot(path)
    assert recovered["classes"][0]["name"] == "Gate"
    assert analyzed["used_program_header_fallback"] is True
    assert any(segment["executable"] for segment in analyzed["load_segments"])


def test_two_byte_string_and_vm_kind(tmp_path: Path) -> None:
    two = tmp_path / "two.bin"
    two.write_bytes(build_clustered_snapshot(
        HASH,
        strings=[("two", "Hi")],
        classes=[{"name_index": 0, "class_id": 3}],
        functions=[{"name_index": 0, "owner": 0}],
        codes=[{"owner": 0, "entry": 0, "size": 4}],
    ))
    recovered = recover_dart_snapshot(two)
    assert recovered["strings"][0]["kind"] == "TwoByteString"
    assert recovered["strings"][0]["value"] == "Hi"
    assert recovered["classes"][0]["name"] == "Hi"

    vm = tmp_path / "vm.bin"
    vm.write_bytes(named_snapshot(kind=0))
    vm_recovered = recover_dart_snapshot(vm)
    assert vm_recovered["kind"] == "vm"
    assert vm_recovered["classes"][0]["name"] == "Gate"


def test_index_spills_strings_and_locate_adds_function_bounds(tmp_path: Path) -> None:
    libapp = ROOT / "libapp_named.so"
    output = tmp_path / "dart_aot_index.json"
    public = build_dart_aot_index(libapp, output_path=output)
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert "strings" not in public
    assert public["strings_omitted"] is True
    assert saved["strings"]
    assert public["string_count"] == len(saved["strings"])

    located = locate_dart_aot_candidates(libapp, query="^Gate$")
    assert located["success"] is True
    match = located["matches"][0]
    recovered = recover_dart_snapshot(libapp)
    assert match["function_offset"] == recovered["functions"][0]["function_offset"]
    assert match["function_size"] == 4

    from_file = locate_dart_aot_candidates(output, query="Gate")
    assert from_file["matches"][0]["function_offset"] == match["function_offset"]


def test_xrefs_and_query_page(tmp_path: Path) -> None:
    libapp = ROOT / "libapp_named.so"
    recovered = recover_dart_snapshot(libapp)
    xrefs = xrefs_dart_code(libapp, CODE_OFF + 0x10, 12)
    assert xrefs["success"] is True
    assert len(xrefs["string_refs"]) == 1
    assert xrefs["string_refs"][0]["value"] == "Gate"
    assert xrefs["string_refs"][0]["file_offset"] == recovered["strings"][0]["offset"]
    assert len(xrefs["bl_targets"]) == 1
    assert xrefs["bl_targets"][0]["file_offset"] == recovered["functions"][0]["function_offset"]
    assert xrefs["bl_targets"][0]["name"] == "Gate"

    spill = tmp_path / "query.json"
    page = query_dart_snapshot(libapp, query="Gate", page=1, page_size=1, output_path=spill)
    assert page["total"] >= 4
    assert len(page["matches"]) == 1
    assert page["spill_path"] == str(spill)
    spilled = json.loads(spill.read_text(encoding="utf-8"))
    assert spilled["total"] == page["total"]
    assert len(spilled["matches"]) == page["total"]


def test_unknown_hash_is_unsupported_and_does_not_patch(tmp_path: Path) -> None:
    source = ROOT / "libapp_unknown_hash.so"
    assert b"Gate" in source.read_bytes()
    recovered = recover_dart_snapshot(source)
    assert recovered["support_level"] == "unsupported"
    assert recovered["features_hash"] == UNKNOWN_HASH.hex()
    assert recovered["classes"] == []
    assert recovered["functions"] == []
    assert recovered["strings"] == []

    path = tmp_path / "libapp.so"
    shutil.copyfile(source, path)
    original = path.read_bytes()
    result = apply_dart_aot_patch(
        path,
        {"kind": "return_const", "function_offset": CODE_OFF, "value": 0, "abi": "arm64"},
        backup_dir=tmp_path / "bak",
    )
    assert result["success"] is False
    assert result["support_level"] == "unsupported"
    assert path.read_bytes() == original

    queried = query_dart_snapshot(path, query="Gate", output_path=tmp_path / "q.json")
    assert queried["support_level"] == "unsupported"
    assert queried["matches"] == []


def test_unknown_magic_does_not_patch_even_when_raw_is_requested(tmp_path: Path) -> None:
    source = ROOT / "libapp_unknown_magic.so"
    assert b"\xf5\xf5\xdc\xdc" not in source.read_bytes()
    recovered = recover_dart_snapshot(source)
    assert recovered["support_level"] == "unsupported"
    assert recovered["classes"] == []

    path = tmp_path / "libapp.so"
    shutil.copyfile(source, path)
    original = path.read_bytes()
    refused = apply_dart_aot_patch(path, {
        "allow_raw": True,
        "offset": CODE_OFF,
        "replace_hex": RET.hex(),
        "expected_original_hex": NOP.hex(),
        "abi": "arm64",
    })
    assert refused["success"] is False
    assert refused["support_level"] == "unsupported"
    assert path.read_bytes() == original


def test_patch_refuses_bad_alignment_segment_and_instruction_boundary(tmp_path: Path) -> None:
    good = tmp_path / "good.so"
    shutil.copyfile(ROOT / "libapp_named.so", good)
    original = good.read_bytes()
    misaligned = preview_dart_aot_patch(good, {
        "kind": "return_const",
        "function_offset": CODE_OFF + 1,
        "value": 0,
        "abi": "arm64",
    })
    assert misaligned["success"] is False
    assert "not 4-byte aligned" in misaligned["error"]
    assert good.read_bytes() == original

    ro_entry = tmp_path / "ro.so"
    ro_entry.write_bytes(build_elf(NOP * 4, named_snapshot(entry=0x200), with_sections=True))
    ro_before = ro_entry.read_bytes()
    outside = preview_dart_aot_patch(ro_entry, {
        "kind": "return_const",
        "function_offset": 0x200,
        "value": 0,
        "abi": "arm64",
    })
    assert outside["success"] is False
    assert "not inside an executable segment" in outside["error"]
    assert ro_entry.read_bytes() == ro_before

    zeros = tmp_path / "zero.so"
    zeros.write_bytes(build_elf(b"\x00" * 16, named_snapshot(), with_sections=True))
    zero_before = zeros.read_bytes()
    boundary = preview_dart_aot_patch(zeros, {
        "kind": "return_const",
        "function_offset": CODE_OFF,
        "value": 0,
        "abi": "arm64",
    })
    assert boundary["success"] is False
    assert "instruction boundary" in boundary["error"]
    assert zeros.read_bytes() == zero_before


def test_return_const_and_raw_patch_rules(tmp_path: Path) -> None:
    path = tmp_path / "libapp.so"
    shutil.copyfile(ROOT / "libapp_named.so", path)
    before = path.read_bytes()
    preview = preview_dart_aot_patch(path, {
        "kind": "return_const",
        "function_offset": CODE_OFF,
        "value": 1,
        "abi": "arm64",
    })
    assert preview["success"] is True
    assert preview["replace_hex"] == RET1.hex()
    assert path.read_bytes() == before

    applied = apply_dart_aot_patch(
        path,
        {"kind": "return_const", "function_offset": CODE_OFF, "value": 1, "abi": "arm64"},
        backup_dir=tmp_path / "bak",
    )
    assert applied["success"] is True
    assert len(path.read_bytes()) == len(before)
    assert path.read_bytes()[CODE_OFF:CODE_OFF + 8] == RET1

    raw_path = tmp_path / "raw.so"
    shutil.copyfile(ROOT / "libapp_named.so", raw_path)
    raw_before = raw_path.read_bytes()
    blocked = apply_dart_aot_patch(raw_path, {
        "offset": CODE_OFF,
        "replace_hex": RET.hex(),
        "expected_original_hex": NOP.hex(),
    })
    assert blocked["success"] is False
    assert "allow_raw" in blocked["error"]
    assert raw_path.read_bytes() == raw_before

    wrong = apply_dart_aot_patch(raw_path, {
        "allow_raw": True,
        "offset": CODE_OFF,
        "replace_hex": RET.hex(),
        "expected_original_hex": "00000000",
        "abi": "arm64",
    })
    assert wrong["success"] is False
    assert raw_path.read_bytes() == raw_before

    data_patch = apply_dart_aot_patch(raw_path, {
        "allow_raw": True,
        "offset": 0x200,
        "replace_hex": RET.hex(),
        "expected_original_hex": raw_before[0x200:0x204].hex(),
        "abi": "arm64",
    })
    assert data_patch["success"] is False
    assert "executable" in data_patch["error"]
    assert raw_path.read_bytes() == raw_before

    allowed = apply_dart_aot_patch(raw_path, {
        "allow_raw": True,
        "offset": CODE_OFF,
        "replace_hex": RET.hex(),
        "expected_original_hex": NOP.hex(),
        "abi": "arm64",
    })
    assert allowed["success"] is True
    assert raw_path.read_bytes()[CODE_OFF:CODE_OFF + 4] == RET
    assert len(raw_path.read_bytes()) == len(raw_before)


def test_two_abis_are_patched_and_validated(tmp_path: Path) -> None:
    tree = _copy_tree(tmp_path)
    arm64 = tree / "lib" / "arm64-v8a" / "libapp.so"
    arm = tree / "lib" / "armeabi-v7a" / "libapp.so"
    before_arm64 = arm64.read_bytes()
    before_arm = arm.read_bytes()
    assert before_arm64 == before_arm
    result = apply_dart_aot_patch(
        arm64,
        {"kind": "return_const", "function_offset": CODE_OFF, "value": 0, "abi": "arm64"},
        backup_dir=tmp_path / "bak",
    )
    assert result["success"] is True
    assert len(result["written"]) == 2
    assert arm64.read_bytes()[CODE_OFF:CODE_OFF + 8] == RET0
    assert arm.read_bytes()[CODE_OFF:CODE_OFF + 8] == RET0
    assert len(arm64.read_bytes()) == len(before_arm64)
    assert (tmp_path / "bak" / "arm64-v8a_libapp.so.bak").read_bytes() == before_arm64
    assert (tmp_path / "bak" / "armeabi-v7a_libapp.so.bak").read_bytes() == before_arm

    checked = validate_dart_aot_patch(arm64, offset=CODE_OFF, expected_hex=RET0.hex())
    assert checked["success"] is True
    assert checked["abis_checked"] == 2
    assert all(item["success"] for item in checked["checks"])


def test_different_code_bytes_are_not_patched_on_the_other_abi(tmp_path: Path) -> None:
    tree = _copy_tree(tmp_path)
    arm64 = tree / "lib" / "arm64-v8a" / "libapp.so"
    arm = tree / "lib" / "armeabi-v7a" / "libapp.so"
    mutated = bytearray(arm.read_bytes())
    mutated[CODE_OFF] ^= 0xFF
    arm.write_bytes(mutated)
    result = apply_dart_aot_patch(
        arm64,
        {"kind": "return_const", "function_offset": CODE_OFF, "value": 0, "abi": "arm64"},
    )
    assert result["success"] is True
    assert len(result["written"]) == 1
    assert arm64.read_bytes()[CODE_OFF:CODE_OFF + 8] == RET0
    assert arm.read_bytes() == bytes(mutated)


def test_ssl_string_reference_patches_every_abi_and_missing_reference_writes_nothing(tmp_path: Path) -> None:
    tree = _copy_tree(tmp_path)
    originals = {
        path: path.read_bytes()
        for path in (tree / "lib").glob("*/libflutter.so")
    }
    assert len(originals) == 2
    for blob in originals.values():
        for prologue in STALE_PROLOGUES:
            assert prologue not in blob

    result = patch_flutter_ssl(tree, backup_dir=tmp_path / "ssl-bak")
    assert result["success"] is True
    assert result["engine_version"] == "3.16.9"
    assert result["patches_applied"] == 2
    assert set(result["architectures_patched"]) == {"arm64-v8a", "armeabi-v7a"}
    for path, original in originals.items():
        updated = path.read_bytes()
        assert updated[CODE_OFF:CODE_OFF + len(RET0)] == RET0
        assert len(updated) == len(original)
        assert (tmp_path / "ssl-bak" / f"libflutter_{path.parent.name}.so.bak").read_bytes() == original

    missing_root = tmp_path / "missing"
    missing_abi = missing_root / "lib" / "arm64-v8a"
    missing_abi.mkdir(parents=True)
    target = missing_abi / "libflutter.so"
    target.write_bytes(libflutter_without_verify())
    before = target.read_bytes()
    refused = patch_flutter_ssl(missing_root, backup_dir=tmp_path / "unused")
    assert refused["success"] is False
    assert refused["engine_version"] == "3.16.9"
    assert refused["patches_applied"] == 0
    assert refused["written"] is False
    assert target.read_bytes() == before

    mixed = _copy_tree(tmp_path / "mixed")
    bare = mixed / "lib" / "armeabi-v7a" / "libflutter.so"
    bare.write_bytes(libflutter_without_verify())
    mixed_before = {
        path: path.read_bytes()
        for path in (mixed / "lib").glob("*/libflutter.so")
    }
    mixed_result = patch_flutter_ssl(mixed)
    assert mixed_result["success"] is False
    assert mixed_result["engine_version"] == "3.16.9"
    assert mixed_result["written"] is False
    for path, blob in mixed_before.items():
        assert path.read_bytes() == blob


def test_discover_reports_every_artifact_and_build_kind(tmp_path: Path) -> None:
    index = tmp_path / "dart_aot_index.json"
    discovered = discover_flutter_artifacts(ROOT / "apk_tree", output_path=index)
    assert discovered["build_kind"] == "debug_kernel"
    assert discovered["engine_version"] == "3.16.9"
    assert {item["abi"] for item in discovered["libapp"]} == {"arm64-v8a", "armeabi-v7a"}
    assert {item["abi"] for item in discovered["libflutter"]} == {"arm64-v8a", "armeabi-v7a"}
    assert discovered["kernel_blob_path"]
    assert discovered["asset_manifest_bin"]
    assert discovered["asset_manifest_json"]
    assert discovered["isolate_snapshot_data"]
    assert discovered["vm_snapshot_data"]
    assert "not file offsets in libapp.so" in discovered["kernel_blob"]["note"]
    assert discovered["kernel_blob"]["libraries"][0]["name"] == "package:app/main.dart"
    assert discovered["kernel_blob"]["classes"][0]["name"] == "Gate"
    _no_string_table(discovered)
    saved = json.loads(index.read_text(encoding="utf-8"))
    assert any(item["strings"] for item in saved["files"])

    kernel = recover_dart_snapshot(ROOT / "kernel_blob.bin")
    assert kernel["support_level"] == "named"
    assert "not file offsets in libapp.so" in kernel["note"]
    assert kernel["functions"] == []

    release = _copy_tree(tmp_path)
    (release / "assets" / "flutter_assets" / "kernel_blob.bin").unlink()
    assert discover_flutter_artifacts(release)["build_kind"] == "release_aot"

    obfuscated = tmp_path / "obf" / "lib" / "arm64-v8a"
    obfuscated.mkdir(parents=True)
    (obfuscated / "libapp.so").write_bytes(build_elf(NOP * 4, obfuscated_snapshot(), with_sections=True))
    obfuscated_result = discover_flutter_artifacts(tmp_path / "obf")
    assert obfuscated_result["build_kind"] == "obfuscated_aot"
    assert obfuscated_result["libapp"][0]["snapshot_support"] == "structural"
    assert obfuscated_result["libapp"][0]["obfuscated"] is True
    structural = recover_dart_snapshot(obfuscated / "libapp.so")
    assert structural["support_level"] == "structural"
    assert structural["classes"][0]["name"] == ""
    assert structural["functions"][0]["name"] == ""
    assert structural["functions"][0]["function_size"] == 4

    empty = tmp_path / "empty"
    empty.mkdir()
    assert discover_flutter_artifacts(empty)["build_kind"] == "not_flutter"


def test_flutter_route_recovers_before_the_bounded_patch_and_smali() -> None:
    tools = [step["tool"] for step in _route_sequence({"name": "flutter_native_first"}, objective="")]
    assert tools[:2] == ["discover_flutter_artifacts", "recover_dart_snapshot"]
    assert tools.index("query_dart_snapshot") < tools.index("preview_dart_aot_patch")
    assert tools.index("xrefs_dart_code") < tools.index("preview_dart_aot_patch")
    assert tools.index("preview_dart_aot_patch") < tools.index("apply_dart_aot_patch")
    assert tools.index("apply_dart_aot_patch") < tools.index("apply_smali_patch")
    assert tools.index("recover_dart_snapshot") < tools.index("search_native_code")
    assert tools.index("search_native_code") < tools.index("apply_smali_patch")


def test_new_dart_tools_are_registered() -> None:
    from apk_agent.agent.tools_def import ALL_TOOLS

    names = {tool.name for tool in ALL_TOOLS}
    for name in (
        "discover_flutter_artifacts",
        "recover_dart_snapshot",
        "query_dart_snapshot",
        "xrefs_dart_code",
    ):
        assert name in names
