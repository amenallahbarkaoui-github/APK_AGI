"""WS8: valid tool JSON, read ranges, diff cleanup, and guess-only overrides."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from apk_agent.agent import tools_def
from apk_agent.tools import smali_ir
from apk_agent.tools.base import ToolResult
from apk_agent.tools.file_ops import read_file as read_file_range


def test_spill_limit_defaults_to_8000(monkeypatch):
    monkeypatch.delenv("TOOL_SPILL_CHARS", raising=False)
    spill_limit, inline_ceiling = tools_def._tool_output_limits()
    assert spill_limit == 8000
    assert inline_ceiling == 16000


def test_tool_spill_chars_overrides_both_limits(monkeypatch):
    monkeypatch.setenv("TOOL_SPILL_CHARS", "4000")
    assert tools_def._tool_output_limits() == (4000, 4000)
    monkeypatch.setenv("TOOL_SPILL_CHARS", "nope")
    assert tools_def._tool_output_limits() == (8000, 16000)


def test_dump_tool_payload_caps_lists_as_valid_json():
    payload = {"success": True, "items": [{"n": index, "text": "v" * 40} for index in range(400)]}
    text = tools_def._dump_tool_payload(payload, ensure_ascii=False, indent=2, max_chars=2500)
    parsed = json.loads(text)
    assert parsed["truncated"] is True
    assert parsed["success"] is True
    assert 0 < len(parsed["items"]) < 400
    assert text[:1] == "{"
    assert text.rstrip().endswith("}")


def test_oversized_json_spills_intact_bytes(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("TOOL_SPILL_CHARS", "8000")
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    tools_def.set_tool_context(
        SimpleNamespace(),
        SimpleNamespace(workspace_path=str(tmp_path), outputs_dir=outputs),
    )
    raw = json.dumps({"success": True, "items": ["x" * 40] * 300}, ensure_ascii=False)
    assert len(raw) > 8000
    envelope = json.loads(tools_def._materialize_tool_output("demo_tool", raw))
    assert envelope["tool_output_spilled"] is True
    assert envelope["content_format"] == "json"
    assert Path(envelope["output_file"]).read_text(encoding="utf-8") == raw


def test_json_between_spill_limit_and_legacy_ceiling_stays_inline(monkeypatch):
    monkeypatch.delenv("TOOL_SPILL_CHARS", raising=False)
    raw = json.dumps({"success": True, "note": "n" * 9000}, ensure_ascii=False)
    assert 8000 < len(raw) <= 16000
    assert tools_def._materialize_tool_output("demo_tool", raw) == raw


def test_spill_write_failure_returns_truncated_valid_json(monkeypatch):
    monkeypatch.setenv("TOOL_SPILL_CHARS", "80")

    def _boom():
        raise OSError("disk full")

    monkeypatch.setattr(tools_def, "_tool_payload_dir", _boom)
    raw = json.dumps({"success": True, "items": [f"row-{index}" for index in range(40)]})
    assert len(raw) > 80
    rendered = tools_def._materialize_tool_output("demo_tool", raw)
    parsed = json.loads(rendered)
    assert rendered != raw
    assert parsed["truncated"] is True
    assert parsed["tool_output_spilled"] is False
    assert "disk full" in parsed["spill_error"]


def test_read_file_range_is_capped_at_500_lines(tmp_path: Path):
    target = tmp_path / "Big.java"
    target.write_text("\n".join(f"line {index}" for index in range(1, 701)), encoding="utf-8")

    wide = read_file_range(target, start_line=1, end_line=5000)
    assert wide["success"] is True
    assert wide["total_lines"] == 700
    assert wide["truncated"] is True
    assert wide["start_line"] == 1
    assert wide["end_line"] == 500
    assert len(wide["content"].splitlines()) == 500

    exact = read_file_range(target, start_line=1, end_line=500)
    assert len(exact["content"].splitlines()) == 500
    assert exact["total_lines"] == 700

    tool_text = tools_def.read_file.invoke({
        "file_path": str(target),
        "start_line": 10,
        "end_line": 4000,
    })
    tool_payload = json.loads(tool_text)
    assert tool_payload["success"] is True
    assert tool_payload["total_lines"] == 700
    assert tool_payload["truncated"] is True
    assert len(tool_payload["content"].splitlines()) == 500


def _smali_pair(root: Path, name: str, body: str) -> None:
    path = root / "smali" / f"{name}.smali"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def test_diff_apk_variants_cleans_up_and_reports_file_cap(monkeypatch, tmp_path: Path):
    apk1 = tmp_path / "free.apk"
    apk2 = tmp_path / "paid.apk"
    apk1.write_bytes(b"apk1")
    apk2.write_bytes(b"apk2")
    created: list[str] = []
    commands: list[list[str]] = []

    def fake_mkdtemp(prefix: str = "", dir=None):
        path = tmp_path / f"{prefix}{len(created)}"
        path.mkdir()
        created.append(str(path))
        return str(path)

    def fake_run(cmd, **kwargs):
        commands.append(list(cmd))
        out = Path(cmd[cmd.index("-o") + 1])
        for index in range(501):
            body = (
                ".class public Lapp/Item;\n"
                ".super Ljava/lang/Object;\n"
                f".method public gate{index}()Z\n"
                "    const/4 v0, 0x0\n"
                "    return v0\n"
                ".end method\n"
            )
            if out.name.startswith("apk_diff_2") and index == 0:
                body = body.replace("0x0", "0x1")
            _smali_pair(out, f"Item{index}", body)
        return ToolResult(success=True, exit_code=0, stdout="ok", stderr="", command=" ".join(cmd))

    monkeypatch.setattr("tempfile.mkdtemp", fake_mkdtemp)
    monkeypatch.setattr("apk_agent.tools.base.run_tool_command", fake_run)

    class Config:
        def get_tool_path(self, name: str) -> str:
            assert name == "apktool"
            return "C:/tools/apktool.bat"

    tools_def.set_tool_context(Config(), SimpleNamespace(workspace_path=str(tmp_path), outputs_dir=tmp_path))
    payload = json.loads(tools_def.diff_apk_variants.invoke({
        "apk_path_1": str(apk1),
        "apk_path_2": str(apk2),
    }))

    assert payload["success"] is True
    assert payload["truncated"] is True
    assert payload["files_compared"] == 500
    assert payload["changed_methods"]
    assert commands[0][0] == "C:/tools/apktool.bat"
    assert commands[0][1:5] == ["d", str(apk1), "-o", commands[0][4]]
    assert "--no-res" in commands[0]
    assert created
    assert all(not Path(path).exists() for path in created)


def test_diff_apk_variants_cleans_temp_dirs_when_decompile_fails(monkeypatch, tmp_path: Path):
    apk1 = tmp_path / "a.apk"
    apk2 = tmp_path / "b.apk"
    apk1.write_bytes(b"a")
    apk2.write_bytes(b"b")
    created: list[str] = []

    def fake_mkdtemp(prefix: str = "", dir=None):
        path = tmp_path / f"{prefix}fail{len(created)}"
        path.mkdir()
        created.append(str(path))
        return str(path)

    def fake_run(cmd, **kwargs):
        return ToolResult(success=False, exit_code=1, stdout="", stderr="boom", command="apktool")

    monkeypatch.setattr("tempfile.mkdtemp", fake_mkdtemp)
    monkeypatch.setattr("apk_agent.tools.base.run_tool_command", fake_run)
    tools_def.set_tool_context(SimpleNamespace(get_tool_path=lambda name: ""), SimpleNamespace())

    payload = json.loads(tools_def.diff_apk_variants.invoke({
        "apk_path_1": str(apk1),
        "apk_path_2": str(apk2),
    }))
    assert payload["success"] is False
    assert "boom" in payload["error"]
    assert created
    assert all(not Path(path).exists() for path in created)


def _premium_index():
    index = smali_ir.SmaliIndex()
    method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/example/premium/PremiumState;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/example/premium/PremiumState;->premium:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        category="general",
    )
    index.classes["Lcom/example/premium/PremiumState;"] = smali_ir.SmaliClass(
        name="Lcom/example/premium/PremiumState;",
        file_path="smali/com/example/premium/PremiumState.smali",
        methods=[method],
    )
    index.methods[method.full_signature] = method
    return index


def _surfaces():
    return {
        "success": True,
        "role_summary": {"gate_method": 1, "revalidation_boundary": 1},
        "surfaces": [
            {
                "method": "Lcom/example/premium/PremiumState;->isPremiumUnlocked()Z",
                "class": "Lcom/example/premium/PremiumState;",
                "file": "smali/com/example/premium/PremiumState.smali",
                "surface_role": "gate_method",
                "score": 88,
                "reasons": ["gate"],
                "third_party_path": False,
                "direct_callers": [],
                "direct_callees": [],
                "api_categories": [],
            },
            {
                "method": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                "class": "Lcom/example/premium/PremiumRepository;",
                "file": "smali/com/example/premium/PremiumRepository.smali",
                "surface_role": "revalidation_boundary",
                "score": 74,
                "reasons": ["response boundary"],
                "third_party_path": False,
                "direct_callers": [],
                "direct_callees": [],
                "api_categories": ["billing"],
            },
        ],
    }


def _field(name: str, *, origin: str, safe: bool, value):
    return {
        "class": "Lcom/example/premium/PremiumState;",
        "field": name,
        "type": "Z" if isinstance(value, bool) else "Ljava/lang/String;",
        "likely_unlocked_value": value,
        "suggested_unlocked_value": value,
        "value_origin": origin,
        "safe_for_auto_override": safe,
        "confidence": 0.92,
        "score": 40.0,
        "semantic_guess": "subscription_plan",
        "recommended_patch_strategy": "constructor_or_response_override",
        "writer_tags": ["network", "serialization"],
        "reader_tags": ["ui"],
    }


def test_guess_only_fields_stay_out_of_response_overrides(monkeypatch):
    index = _premium_index()
    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(tools_def, "_ensure_graph", lambda: None)
    monkeypatch.setattr(
        "apk_agent.tools.semantic_graph.find_enforcement_surfaces",
        lambda *args, **kwargs: _surfaces(),
    )
    responses = [
        {
            "success": True,
            "summary": {"field_candidates": 2},
            "candidate_state_fields": [
                _field("premium", origin="writer_literal", safe=True, value=True),
                _field("role", origin="semantic_guess", safe=True, value="premium"),
            ],
        },
        {
            "success": True,
            "summary": {"field_candidates": 1},
            "candidate_state_fields": [
                _field("role", origin="semantic_guess", safe=False, value="premium"),
            ],
        },
    ]

    def recover(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr("apk_agent.tools.state_model_recovery.recover_hidden_state_model", recover)

    first = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "preview",
    }))
    flow = first["semantic_plan"]["auto_response_flow"]
    assert flow["eligible"] is True
    assert set(flow["field_overrides"]) == {"premium"}
    assert flow["field_overrides"]["premium"]["value"] is True
    assert flow["suppressed_guess_only_fields"] == ["role"]

    second = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "preview",
    }))
    blocked = second["semantic_plan"]["auto_response_flow"]
    assert blocked["eligible"] is False
    assert blocked["field_overrides"] == {}
    assert blocked["suppressed_guess_only_fields"] == ["role"]
    assert "heuristic field suggestions" in blocked["reason"]
    assert "will not synthesize enum/tier/string values" in second["instruction"]
    assert responses == []
