"""WS6: finite tool timeouts, cooperative cancellation, and parse pools."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from apk_agent.agent import tools_def
from apk_agent.agent.tools_def import _TOOL_TIMEOUT_OVERRIDES, _tool_timeout_seconds
from apk_agent.progress import check_cancelled, list_orphans
from apk_agent.tools.smali_analyzer import scan_smali_directory
from apk_agent.tools.smali_ir import build_index
from apk_agent.tools.strings_tool import _extract_printable


def _legacy_printable(data: bytes, min_length: int) -> list[str]:
    result: list[str] = []
    current: list[str] = []
    for byte in data:
        if 32 <= byte <= 126:
            current.append(chr(byte))
        else:
            if len(current) >= min_length:
                result.append("".join(current))
            current = []
    if len(current) >= min_length:
        result.append("".join(current))
    return result


def test_tool_timeouts_are_finite(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _TOOL_TIMEOUT_OVERRIDES:
        monkeypatch.delenv(f"TOOL_TIMEOUT_{name.upper()}", raising=False)
    assert all(isinstance(value, int) and value > 0 for value in _TOOL_TIMEOUT_OVERRIDES.values())
    for tool_name in (
        "build_behavior_graph",
        "recover_hidden_state_model",
        "find_dynamic_checks",
        "verify_bypass_completeness",
    ):
        assert _tool_timeout_seconds(tool_name) == 3600
    monkeypatch.setenv("TOOL_TIMEOUT_FIND_DYNAMIC_CHECKS", "42")
    assert _tool_timeout_seconds("find_dynamic_checks") == 42
    monkeypatch.setenv("TOOL_TIMEOUT_FIND_DYNAMIC_CHECKS", "not-a-number")
    assert _tool_timeout_seconds("find_dynamic_checks") == 3600


def test_printable_strings_match_legacy_scan_and_stop_early() -> None:
    blob = b"hello world\x00short\xff" + b"ABCDEFGHIJ" + bytes(range(256)) + b"printable-string-ok"
    assert _extract_printable(blob, 6) == _legacy_printable(blob, 6)
    many = b"\x00".join([b"abcdef"] * 50)
    assert _extract_printable(many, 6, max_strings=3) == ["abcdef", "abcdef", "abcdef"]


def test_scan_smali_directory_prioritizes_app_code_and_reports_truncation(tmp_path: Path) -> None:
    app_dir = tmp_path / "com" / "example"
    framework_dir = tmp_path / "android" / "app"
    app_dir.mkdir(parents=True)
    framework_dir.mkdir(parents=True)
    (app_dir / "A.smali").write_text(
        ".class public Lcom/example/A;\n"
        ".super Ljava/lang/Object;\n"
        ".method public a()V\n.end method\n"
        ".method public b()V\n.end method\n",
        encoding="utf-8",
    )
    (framework_dir / "B.smali").write_text(
        ".class public Landroid/app/B;\n"
        ".super Ljava/lang/Object;\n"
        ".method public only()V\n.end method\n",
        encoding="utf-8",
    )

    result = scan_smali_directory(tmp_path, max_files=1)

    assert result["success"] is True
    assert result["total_files"] == 2
    assert result["files_scanned"] == 1
    assert result["truncated"] is True
    assert result["method_count"] == 2


def test_checkpoint_tool_stops_and_clears_orphans(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_def, "_tool_timeout_seconds", lambda _name: 0.4)

    def _loop() -> str:
        while True:
            check_cancelled()
            time.sleep(0.05)
        return json.dumps({"success": True})

    started = time.monotonic()
    result = json.loads(tools_def._safe_call(_loop, "ws6_cancel_loop_tool"))
    elapsed = time.monotonic() - started

    assert result["success"] is False
    assert "timed out" in result["error"].lower()
    assert elapsed < 2.4
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and list_orphans():
        time.sleep(0.05)
    assert list_orphans() == []


def test_orphan_blocks_the_same_tool_until_it_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    monkeypatch.setattr(tools_def, "_tool_timeout_seconds", lambda _name: 0.3)

    def _sleeper() -> str:
        release.wait(5)
        return json.dumps({"success": True})

    try:
        first = json.loads(tools_def._safe_call(_sleeper, "ws6_orphan_tool"))
        assert first["success"] is False
        assert "timed out" in first["error"].lower()
        assert any("ws6_orphan_tool" in name for name in list_orphans())

        second = json.loads(tools_def._safe_call(_sleeper, "ws6_orphan_tool"))
        assert second["success"] is False
        assert "ws6_orphan_tool" in second["error"]
    finally:
        release.set()

    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and any("ws6_orphan_tool" in name for name in list_orphans()):
        time.sleep(0.05)
    assert not any("ws6_orphan_tool" in name for name in list_orphans())

    third = json.loads(tools_def._safe_call(lambda: json.dumps({"success": True, "done": True}), "ws6_orphan_tool"))
    assert third["success"] is True


def _index_snapshot(index) -> dict:
    methods = {}
    for signature in sorted(index.methods):
        method = index.methods[signature]
        methods[signature] = {
            "ops": [instr.opcode for instr in method.instructions],
            "strings": list(method.string_constants),
            "apis": sorted(method.api_calls),
            "blocks": [
                (block.start_idx, block.end_idx, list(block.successors))
                for block in method.basic_blocks
            ],
            "live_in": [sorted(regs) for regs in method.liveness_in],
        }
    return {
        "classes": sorted(index.classes),
        "methods": methods,
        "strings": {key: sorted(value) for key, value in index.string_index.items()},
        "files": index.total_files,
    }


def test_process_pool_parse_matches_thread_pool(tmp_path: Path) -> None:
    smali_root = tmp_path / "smali"
    app_dir = smali_root / "com" / "example"
    app_dir.mkdir(parents=True)
    (app_dir / "Example.smali").write_text(
        ".class public Lcom/example/Example;\n"
        ".super Ljava/lang/Object;\n"
        ".method public choose(Z)Ljava/lang/String;\n"
        "    .locals 1\n"
        "    if-eqz p1, :disabled\n"
        "    const-string v0, \"yes\"\n"
        "    return-object v0\n"
        "    :disabled\n"
        "    const-string v0, \"no\"\n"
        "    return-object v0\n"
        ".end method\n",
        encoding="utf-8",
    )
    (app_dir / "Other.smali").write_text(
        ".class public Lcom/example/Other;\n"
        ".super Ljava/lang/Object;\n"
        ".method public ping()V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    threaded = build_index([smali_root], pool="thread")
    processed = build_index([smali_root], pool="process")

    assert _index_snapshot(processed) == _index_snapshot(threaded)
    assert processed.total_files == 2
    assert "Lcom/example/Example;->choose(Z)Ljava/lang/String;" in processed.methods
