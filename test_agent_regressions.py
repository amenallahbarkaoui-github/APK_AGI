import json
import re
import shutil
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast

import apk_agent.agent.tools_def as tools_def
import apk_agent.tools.deep_analysis as deep_analysis_tool
import apk_agent.tools.deep_analyzer as deep_analyzer
import apk_agent.tools.smali_ir as smali_ir
import apk_agent.tools.signer as signer_tool
import apk_agent.ui as ui
import httpx
import pytest
import apk_agent.agent.orchestrator as orchestrator
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from apk_agent.agent import graph
from apk_agent.agent.graph import should_continue, tools_postprocess
from apk_agent.agent.prompts import SYSTEM_PROMPT
from apk_agent.agent.state import AgentState
from apk_agent.agent.tools_def import ALL_TOOLS, _tool_timeout_seconds
from apk_agent.compactor import _fallback_trim
from apk_agent.config import AppConfig, normalize_api_base_url
from apk_agent.llm import provider
from apk_agent.patch_engine import PatchEngine, PatchPlan
from apk_agent.session import export_messages_text
from apk_agent.tools.base import ToolResult
from apk_agent.tools.binary_patch import patch_binary_strings, search_binary_strings
from apk_agent.tools.dart_aot import analyze_dart_aot as analyze_dart_aot_file
from apk_agent.tools.dart_aot import build_dart_aot_index as build_dart_aot_file_index
from apk_agent.tools.dart_aot import locate_dart_aot_candidates as locate_dart_aot_regions
from apk_agent.tools.package_renamer import rename_package_identity as rename_manifest_package_identity
from apk_agent.tools.runtime_menu import (
    _overlay_mode_uses_in_app_attach,
    _overlay_mode_uses_system_overlay,
    build_runtime_menu_spec_from_hook_plan,
    configure_runtime_menu_manifest,
    inject_runtime_menu_scaffold,
)
from apk_agent.tools.semantic_graph import find_enforcement_surfaces
from apk_agent.tools.signer import sign_apk as sign_with_apksigner
from apk_agent.tools.validation_pipeline import run_patch_validation_pipeline


def test_export_messages_text_flattens_structured_content() -> None:
    messages = [
        HumanMessage(content=[{"type": "text", "text": "user says hi"}]),
        AIMessage(content=[
            {"type": "reasoning", "thinking": "internal reasoning"},
            {"type": "text", "text": "assistant says hi"},
        ]),
        ToolMessage(name="demo_tool", content=[{"type": "text", "text": "tool output"}], tool_call_id="call-1"),
    ]

    rendered = export_messages_text(messages)

    assert "[USER]: user says hi" in rendered
    assert "[ASSISTANT]: internal reasoning\nassistant says hi" in rendered
    assert "[TOOL demo_tool]: tool output" in rendered


def test_reasoning_capture_is_scoped_and_suppressible(monkeypatch) -> None:
    provider._get_reasoning_buffer().clear()
    sent_bodies: list[dict] = []

    def fake_send(self, request, **kwargs):
        sent_bodies.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={"choices": [{"message": {"reasoning_text": "captured reasoning"}}]},
            request=request,
        )

    monkeypatch.setattr(httpx.Client, "send", fake_send)

    client = provider._PatchedHttpClient()

    request = client.build_request(
        "POST",
        "https://example.com/v1/chat/completions",
        content=json.dumps({"messages": [{"role": "assistant", "content": ""}]}).encode("utf-8"),
    )
    client.send(request)

    assert sent_bodies[0]["messages"][0]["reasoning_content"] == "."
    assert provider.pop_last_reasoning() == "captured reasoning"

    provider._get_reasoning_buffer().clear()
    suppressed_request = client.build_request(
        "POST",
        "https://example.com/v1/chat/completions",
        content=json.dumps({"messages": [{"role": "assistant", "content": ""}]}).encode("utf-8"),
    )
    with provider.suppress_reasoning_capture():
        client.send(suppressed_request)

    assert provider.pop_last_reasoning() is None


def test_provider_output_budget_respects_context_window() -> None:
    assert provider._model_supports_thinking("glm-5.1") is True
    assert provider._model_supports_thinking("anthropic/claude-sonnet-4-6-20260218") is False
    assert provider._recommended_max_output_tokens("anthropic/claude-sonnet-4-6-20260218", 12_000) == 6_000
    assert provider._recommended_max_output_tokens("openai/gpt-5-mini", 0) == 32_768


def test_write_file_allows_valid_smali_descriptors_and_string_literals(tmp_path: Path) -> None:
    smali_path = tmp_path / "OkHttpClientBuilder.smali"
    content = """.class public Lses3/com/toyberman/Utils/OkHtt;
.super Ljava/lang/Object;

.method public static build(JLjava/util/concurrent/TimeUnit;)V
    .locals 1
    const-string v0, \"application/json;\"
    return-void
.end method
"""

    result = json.loads(tools_def.write_file.invoke({
        "file_path": str(smali_path),
        "content": content,
    }))

    assert result["success"] is True
    assert smali_path.read_text(encoding="utf-8") == content


def test_decompile_tools_use_safe_call_for_progress_tracking(monkeypatch, tmp_path: Path) -> None:
    safe_call_names: list[str] = []

    monkeypatch.setattr(
        tools_def,
        "_config",
        SimpleNamespace(get_tool_path=lambda name: f"{name}-bin"),
    )
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            workspace_path=str(tmp_path),
            apk_path=tmp_path / "original.apk",
            apktool_dir=tmp_path / "apktool",
            jadx_dir=tmp_path / "jadx_src",
        ),
    )

    def fake_safe_call(func, tool_name: str, *args, **kwargs):
        safe_call_names.append(tool_name)
        return func()

    monkeypatch.setattr(tools_def, "_safe_call", fake_safe_call)
    monkeypatch.setattr(
        "apk_agent.tools.apktool.decompile",
        lambda **kwargs: ToolResult(success=True, exit_code=0, stdout="apktool ok", stderr="", command="apktool"),
    )
    monkeypatch.setattr(
        "apk_agent.tools.jadx.decompile",
        lambda **kwargs: ToolResult(success=True, exit_code=1, stdout="jadx ok", stderr="", command="jadx"),
    )

    apktool_result = tools_def.apktool_decompile.invoke({})
    jadx_result = tools_def.jadx_decompile.invoke({})

    assert safe_call_names == ["apktool_decompile", "jadx_decompile"]
    assert "apktool ok" in apktool_result
    assert "jadx ok" in jadx_result


def test_write_file_blocks_smali_descriptor_missing_l_prefix(tmp_path: Path) -> None:
    smali_path = tmp_path / "Broken.smali"
    content = """.class public Lcom/example/Broken;
.super Ljava/lang/Object;

.field private broken:IF0/y;
"""

    result = json.loads(tools_def.write_file.invoke({
        "file_path": str(smali_path),
        "content": content,
    }))

    assert result["success"] is False
    assert "broken class descriptors missing 'L' prefix" in result["error"]
    assert "IF0/y;" in result["error"]


def test_api_error_classifier_distinguishes_quota_from_rate_limit() -> None:
    quota_err = "Error code: 429 - {'error': {'code': '1308', 'message': 'Usage limit reached for 5'}}"
    rate_err = "Error code: 429 - {'error': {'message': 'Rate limit exceeded, try again later'}}"

    assert provider.is_quota_exhausted_error(quota_err) is True
    assert provider.is_retryable_api_error(quota_err) is False
    assert provider.is_quota_exhausted_error(rate_err) is False
    assert provider.is_retryable_api_error(rate_err) is True


def test_get_llm_applies_context_capped_max_tokens(monkeypatch) -> None:
    captured = {}

    class DummyChatOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(provider, "ChatOpenAI", DummyChatOpenAI)

    config = AppConfig(
        api_key="test-key",
        api_base_url="https://example.com/v1",
        model_name="anthropic/claude-sonnet-4-6-20260218",
        context_window=12_000,
    )

    provider.get_llm(config, temperature=0.4, capture_reasoning=False)

    assert captured["max_tokens"] == 6_000
    assert captured["temperature"] == 0.4
    assert captured["http_client"]._capture_reasoning is False


def test_get_llm_keeps_thinking_enabled_when_capture_is_disabled(monkeypatch) -> None:
    captured = {}

    class DummyChatOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(provider, "ChatOpenAI", DummyChatOpenAI)

    config = AppConfig(
        api_key="test-key",
        api_base_url="https://example.com/v1",
        model_name="glm-5.1",
        context_window=128_000,
    )

    provider.get_llm(config, capture_reasoning=False)

    assert captured["http_client"]._capture_reasoning is False
    assert captured["http_client"]._enable_thinking is True


def test_get_llm_requires_explicit_base_url_and_model_name() -> None:
    with pytest.raises(ValueError, match="API_BASE_URL not set"):
        provider.get_llm(AppConfig(api_key="test-key", api_base_url="", model_name=""))

    with pytest.raises(ValueError, match="MODEL_NAME not set"):
        provider.get_llm(AppConfig(api_key="test-key", api_base_url="https://example.com/v1", model_name=""))


def test_normalize_api_base_url_strips_full_chat_completions_endpoint() -> None:
    normalized, warnings = normalize_api_base_url("https://example.com/zen/go/v1/chat/completions")

    assert normalized == "https://example.com/zen/go/v1"
    assert any("chat/completions endpoint" in warning for warning in warnings)


def test_appconfig_validate_normalizes_full_endpoint_url() -> None:
    config = AppConfig(
        api_key="test-key",
        api_base_url="https://example.com/v1/chat/completions",
        model_name="deepseek-v4-pro",
    )

    warnings = config.validate()

    assert config.api_base_url == "https://example.com/v1"
    assert any("chat/completions endpoint" in warning for warning in warnings)


def test_get_llm_normalizes_endpoint_url_before_client_init(monkeypatch) -> None:
    captured: dict[str, object] = {}

    class DummyChatOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(provider, "ChatOpenAI", DummyChatOpenAI)

    provider.get_llm(
        AppConfig(
            api_key="test-key",
            api_base_url="https://example.com/zen/go/v1/chat/completions",
            model_name="deepseek-v4-pro",
            context_window=128_000,
        ),
        capture_reasoning=False,
    )

    assert captured["base_url"] == "https://example.com/zen/go/v1"


def test_appconfig_load_has_no_silent_llm_fallbacks(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")

    monkeypatch.delenv("API_BASE_URL", raising=False)
    monkeypatch.delenv("MODEL_NAME", raising=False)

    config = AppConfig.load(str(env_file))
    warnings = config.validate()

    assert config.api_base_url == ""
    assert config.model_name == ""
    assert any("API_BASE_URL not set" in warning for warning in warnings)
    assert any("MODEL_NAME not set" in warning for warning in warnings)


def test_tools_postprocess_persists_tool_history_summary() -> None:
    state = cast(AgentState, {
        "messages": [
            AIMessage(content="calling tools"),
            ToolMessage(
                name="graph_security_scan",
                tool_call_id="call-1",
                content=json.dumps({
                    "success": True,
                    "target_file": "src/A.smali",
                    "findings": [{"id": "f-1"}],
                }),
            ),
        ],
        "tool_history": [],
        "patch_registry": [],
        "findings": [],
        "patch_results": [],
    })

    updates = tools_postprocess(state)

    assert "tool_history" in updates
    assert updates["tool_history"][0]["tool"] == "graph_security_scan"
    assert updates["tool_history"][0]["success"] is True
    assert "target_file=src/A.smali" in updates["tool_history"][0]["summary"]
    assert "findings=1" in updates["tool_history"][0]["summary"]


def _make_fake_arm64_elf(payload: bytes) -> bytes:
    elf = bytearray(4096)
    elf[:4] = b"\x7fELF"
    elf[4] = 2  # 64-bit
    elf[5] = 1  # little-endian
    elf[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 3, 0xB7, 1, 0, 0, 0x500, 0, 64, 0, 0, 64, 4, 3)

    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    text_off = 0x200
    rodata_off = 0x300
    shstr_off = 0x400
    elf[text_off:text_off + 32] = b"\x00" * 32
    elf[rodata_off:rodata_off + len(payload)] = payload
    elf[shstr_off:shstr_off + len(shstr)] = shstr

    struct.pack_into("<IIQQQQIIQQ", elf, 0x500 + 64, 1, 1, 0x6, 0x1000, text_off, 32, 0, 0, 16, 0)
    struct.pack_into("<IIQQQQIIQQ", elf, 0x500 + 128, 7, 1, 0x2, 0x2000, rodata_off, len(payload), 0, 0, 8, 0)
    struct.pack_into("<IIQQQQIIQQ", elf, 0x500 + 192, 15, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(elf)


def test_analyze_dart_aot_detects_flutter_markers(tmp_path: Path) -> None:
    lib = tmp_path / "libapp.so"
    payload = (
        b"flutter\x00dart\x00MethodChannel\x00paywall_vm_purchase_error\x00"
        b"wallet\x00purchase\x00RevenueCat\x00"
    )
    lib.write_bytes(_make_fake_arm64_elf(payload))

    result = analyze_dart_aot_file(lib)

    assert result["success"] is True
    assert result["arch"] == "arm64"
    assert result["support_level"] == "strong"
    assert result["has_flutter_markers"] is True
    assert result["has_dart_markers"] is True
    assert any(section == ".rodata" for section in result["section_names"])


def test_build_dart_aot_index_and_locate_candidates(tmp_path: Path) -> None:
    lib = tmp_path / "libapp.so"
    index_file = tmp_path / "dart_aot_index.json"
    payload = (
        b"flutter\x00wallet\x00purchasePackage\x00subscription_active\x00"
        b"paywall_vm_purchase_error\x00smsVerificationWallet\x00"
    )
    lib.write_bytes(_make_fake_arm64_elf(payload))

    index = build_dart_aot_file_index(lib, output_path=index_file)
    located = locate_dart_aot_regions(index, query="wallet purchase", anchors=["paywall_vm_purchase_error"])

    assert index["success"] is True
    assert index["output_file"] == str(index_file)
    assert index["stats"]["matched_hint_strings"] >= 3
    assert located["success"] is True
    assert located["matches_returned"] >= 1
    assert any("candidate_business_logic_gate" == item["suggested_patch_kind"] for item in located["matches"])


def test_dart_aot_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert "analyze_dart_aot" in tool_names
    assert "build_dart_aot_index" in tool_names
    assert "locate_dart_aot_candidates" in tool_names


def test_build_dart_aot_index_tool_writes_project_output(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    lib = tmp_path / "libapp.so"
    payload = b"flutter\x00dart\x00wallet\x00purchase\x00"
    lib.write_bytes(_make_fake_arm64_elf(payload))

    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            outputs_dir=outputs_dir,
            workspace_path=str(tmp_path),
            apktool_dir=tmp_path,
        ),
    )
    monkeypatch.setattr(tools_def, "_resolve_project_path", lambda value: Path(value))

    result = json.loads(tools_def.build_dart_aot_index.invoke({"file_path": str(lib)}))

    assert result["success"] is True
    assert Path(result["output_file"]).is_file()
    saved = json.loads(Path(result["output_file"]).read_text(encoding="utf-8"))
    assert saved["fingerprint"]["support_level"] == "strong"


def test_update_scratchpad_persists_freeform_runtime_notes(tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    project = SimpleNamespace(workspace_path=str(tmp_path), outputs_dir=outputs_dir)
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.update_scratchpad.invoke({
        "key": "planner_context",
        "value": "Server flips state after account creation; inspect response writers first.",
        "mode": "set",
    }))

    assert result["success"] is True
    assert tools_def._get_scratchpad()["planner_context"] == "Server flips state after account creation; inspect response writers first."

    appended = json.loads(tools_def.update_scratchpad.invoke({
        "key": "planner_context",
        "value": "Check lifecycle revalidation on onResume too.",
        "mode": "append",
    }))

    assert appended["success"] is True
    assert "Check lifecycle revalidation on onResume too." in tools_def._get_scratchpad()["planner_context"]


def test_fallback_trim_includes_recent_tool_history() -> None:
    trimmed = _fallback_trim(
        original=[HumanMessage(content="old context")],
        system_msg=SystemMessage(content="system"),
        recent=[HumanMessage(content="recent context")],
        old=[ToolMessage(name="read_file", tool_call_id="call-1", content="{}")],
        agent_state={
            "tool_history": [
                {
                    "tool": "graph_security_scan",
                    "success": True,
                    "summary": "target_file=src/A.smali; findings=1",
                    "timestamp": "2026-04-21 23:09:28",
                }
            ]
        },
    )

    assert len(trimmed) == 3
    summary = trimmed[1].content
    assert "## Recent Tool Results" in summary
    assert "graph_security_scan" in summary
    assert "target_file=src/A.smali; findings=1" in summary


def test_agent_node_caps_durable_state_prompt_and_stops_repeating_catalog(monkeypatch) -> None:
    captured: dict[str, list] = {}

    class DummyLLM:
        def invoke(self, messages):
            captured["messages"] = list(messages)
            return AIMessage(content="done")

    monkeypatch.setattr(graph, "_llm_with_tools", DummyLLM(), raising=False)
    monkeypatch.setattr(graph, "_compactor", None)
    monkeypatch.setattr(orchestrator, "_sanitize_messages", lambda messages: messages)

    state = cast(AgentState, {
        "messages": [HumanMessage(content="analyze this")],
        "graph_ready": True,
        "target_packages": ["com.example.app"],
        "excluded_packages": ["com.sdk.one", "com.sdk.two"],
        "findings": [
            {"severity": "HIGH", "name": f"Finding {idx} " + ("X" * 80), "file": f"src/File{idx}.smali"}
            for idx in range(6)
        ],
        "patch_results": [{"success": True} for _ in range(3)],
        "patch_registry": [
            {
                "id": idx,
                "tool": "apply_smali_patch",
                "target": f"target-{idx}",
                "pattern": "pattern-" + ("Y" * 60),
                "status": "user_rejected" if idx % 4 == 0 else "applied",
                "user_feedback": "feedback-" + ("Z" * 60),
            }
            for idx in range(12)
        ],
        "scratchpad": {f"note_{idx}": "state-" + ("Q" * 80) for idx in range(12)},
        "tool_history": [
            {
                "tool": f"tool_{idx}",
                "success": True,
                "summary": "summary-" + (str(idx) * 120),
                "timestamp": "2026-04-24 00:00:00",
            }
            for idx in range(12)
        ],
        "task_plan": [{"id": idx, "status": "pending", "desc": f"plan item {idx}"} for idx in range(10)],
        "patch_registry": [
            {
                "id": idx,
                "tool": "apply_smali_patch",
                "target": f"target-{idx}",
                "pattern": "pattern-" + ("Y" * 60),
                "status": "user_rejected" if idx % 4 == 0 else "applied",
                "user_feedback": "feedback-" + ("Z" * 60),
            }
            for idx in range(12)
        ],
    })

    graph.agent_node(state)

    durable = next(
        msg for msg in captured["messages"]
        if isinstance(msg, HumanMessage)
        and isinstance(msg.content, str)
        and msg.content.startswith("[DURABLE STATE")
    )

    assert len(durable.content) <= 3100
    assert "tool_11" in durable.content
    assert "tool_4" not in durable.content
    assert "target-11" in durable.content
    assert "#1 [apply_smali_patch] target-1" not in durable.content
    assert "[DYNAMIC TOOL CATALOG]" in "\n".join(
        str(msg.content) for msg in captured["messages"] if isinstance(msg, HumanMessage)
    )

    captured.clear()
    follow_up_state = cast(AgentState, {
        **state,
        "messages": [
            AIMessage(content="calling tools", tool_calls=[{"id": "call-1", "name": "read_file", "args": {}}]),
            ToolMessage(name="read_file", tool_call_id="call-1", content="{\"success\": true}"),
            HumanMessage(content="continue"),
        ],
    })

    graph.agent_node(follow_up_state)

    rendered_human = "\n".join(
        str(msg.content) for msg in captured["messages"] if isinstance(msg, HumanMessage)
    )
    assert "[DYNAMIC TOOL CATALOG]" not in rendered_human


def test_agent_node_does_not_retry_usage_limit_errors(monkeypatch) -> None:
    attempts = {"count": 0}

    class DummyLLM:
        def invoke(self, messages):
            attempts["count"] += 1
            raise RuntimeError("Error code: 429 - {'error': {'code': '1308', 'message': 'Usage limit reached for 5'}}")

    monkeypatch.setattr(graph, "_llm_with_tools", DummyLLM(), raising=False)
    monkeypatch.setattr(graph, "_compactor", None)
    monkeypatch.setattr(orchestrator, "_sanitize_messages", lambda messages: messages)

    state = cast(AgentState, {
        "messages": [HumanMessage(content="analyze this")],
    })

    with pytest.raises(RuntimeError, match="Usage limit reached"):
        graph.agent_node(state)

    assert attempts["count"] == 1


def test_orchestrator_route_message_ignores_other_projects_history(monkeypatch) -> None:
    orchestrator.Orchestrator._previous_results_by_project = {
        "project-a": [{"role": "recon", "result": "found things"}]
    }
    orchestrator.Orchestrator._conversation_history_by_project = {}

    orch = orchestrator.Orchestrator(
        AppConfig(api_key="k", api_base_url="https://example.com/v1", model_name="glm-5.1"),
        cast(object, SimpleNamespace(id="project-b", apk_name="B.apk", workspace_path="/tmp/b")),
    )

    assert orch.route_message("what did you find?") == "dispatch"


def test_orchestrator_route_message_handles_block_content(monkeypatch) -> None:
    orchestrator.Orchestrator._previous_results_by_project = {
        "project-a": [{"role": "recon", "result": "found things"}]
    }
    orchestrator.Orchestrator._conversation_history_by_project = {}

    class DummyLLM:
        def invoke(self, _messages):
            return AIMessage(content=[{"type": "text", "text": "CHAT"}])

    monkeypatch.setattr(orchestrator, "get_llm", lambda *args, **kwargs: DummyLLM())

    orch = orchestrator.Orchestrator(
        AppConfig(api_key="k", api_base_url="https://example.com/v1", model_name="glm-5.1"),
        cast(object, SimpleNamespace(id="project-a", apk_name="A.apk", workspace_path="/tmp/a")),
    )

    assert orch.route_message("what did you find?") == "chat"


def test_orchestrator_create_plan_handles_block_content(monkeypatch) -> None:
    class DummyLLM:
        def invoke(self, _messages):
            return AIMessage(content=[{
                "type": "text",
                "text": json.dumps({
                    "parallel": [{"agent": "recon", "task": "collect metadata"}],
                    "sequential": [{"agent": "reporter", "task": "write report"}],
                }),
            }])

    monkeypatch.setattr(orchestrator, "get_llm", lambda *args, **kwargs: DummyLLM())

    orch = orchestrator.Orchestrator(
        AppConfig(api_key="k", api_base_url="https://example.com/v1", model_name="glm-5.1"),
        cast(object, SimpleNamespace(id="project-a", apk_name="A.apk", workspace_path="/tmp/a")),
    )

    plan = orch._create_plan("scan the app")

    assert plan["parallel"][0]["agent"] == "recon"
    assert plan["sequential"][0]["agent"] == "reporter"


def test_run_agent_turn_does_not_replay_stream_after_partial_output(monkeypatch, tmp_path: Path) -> None:
    calls = {"count": 0}

    class DummyGraph:
        def get_state(self, _graph_config):
            return None

        def stream(self, *_args, **_kwargs):
            calls["count"] += 1

            def _events():
                yield {"tools": {"messages": []}}
                raise RuntimeError("429 rate_limit")

            return _events()

    dummy_token_tracker = SimpleNamespace(
        start_turn=lambda: None,
        set_agent_phase=lambda _label: None,
        clear_active_tool=lambda *_args, **_kwargs: None,
    )
    dummy_live_bar = SimpleNamespace(start=lambda: None, stop=lambda: None, update=lambda: None)

    monkeypatch.setattr("apk_agent.cli.token_tracker", dummy_token_tracker)
    monkeypatch.setattr("apk_agent.cli.live_bar", dummy_live_bar)
    monkeypatch.setattr("apk_agent.cli.print_turn_summary", lambda: None)
    monkeypatch.setattr("apk_agent.cli.print_warning", lambda _msg: None)
    monkeypatch.setattr("apk_agent.cli.print_error", lambda _msg: None)
    monkeypatch.setattr("apk_agent.cli._process_stream_event", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("apk_agent.cli.is_retryable_api_error", lambda _err: True)
    monkeypatch.setattr("apk_agent.progress.progress_manager", SimpleNamespace(set_overall_task=lambda _task: None))
    monkeypatch.setattr("apk_agent.cli.progress_manager", SimpleNamespace(set_overall_task=lambda _task: None), raising=False)

    project = SimpleNamespace(
        id="project-1",
        workspace_path=str(tmp_path),
        apk_name="demo.apk",
        apktool_dir=tmp_path / "apktool",
        jadx_dir=tmp_path / "jadx",
    )
    session_meta = SimpleNamespace(compact_count=0)

    from apk_agent.cli import _run_agent_turn

    _run_agent_turn(DummyGraph(), {"configurable": {"thread_id": "t-1"}}, "analyze", cast(object, project), cast(object, session_meta))

    assert calls["count"] == 1


def test_run_agent_turn_retries_stream_when_no_event_was_seen(monkeypatch, tmp_path: Path) -> None:
    calls = {"count": 0}

    class DummyGraph:
        def get_state(self, _graph_config):
            return None

        def stream(self, *_args, **_kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError("429 rate_limit")
            return iter(())

    dummy_token_tracker = SimpleNamespace(
        start_turn=lambda: None,
        set_agent_phase=lambda _label: None,
        clear_active_tool=lambda *_args, **_kwargs: None,
    )
    dummy_live_bar = SimpleNamespace(start=lambda: None, stop=lambda: None, update=lambda: None)

    monkeypatch.setattr("apk_agent.cli.token_tracker", dummy_token_tracker)
    monkeypatch.setattr("apk_agent.cli.live_bar", dummy_live_bar)
    monkeypatch.setattr("apk_agent.cli.print_turn_summary", lambda: None)
    monkeypatch.setattr("apk_agent.cli.print_warning", lambda _msg: None)
    monkeypatch.setattr("apk_agent.cli.print_error", lambda _msg: None)
    monkeypatch.setattr("apk_agent.cli._process_stream_event", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("apk_agent.cli.is_retryable_api_error", lambda _err: True)
    monkeypatch.setattr("apk_agent.progress.progress_manager", SimpleNamespace(set_overall_task=lambda _task: None))
    monkeypatch.setattr("apk_agent.cli.progress_manager", SimpleNamespace(set_overall_task=lambda _task: None), raising=False)

    project = SimpleNamespace(
        id="project-1",
        workspace_path=str(tmp_path),
        apk_name="demo.apk",
        apktool_dir=tmp_path / "apktool",
        jadx_dir=tmp_path / "jadx",
    )
    session_meta = SimpleNamespace(compact_count=0)

    from apk_agent.cli import _run_agent_turn

    _run_agent_turn(DummyGraph(), {"configurable": {"thread_id": "t-1"}}, "analyze", cast(object, project), cast(object, session_meta))

    assert calls["count"] == 2


def test_human_review_rejects_patch_but_keeps_non_patch_tools(monkeypatch) -> None:
    patch_call = {
        "id": "patch-1",
        "name": "apply_smali_patch",
        "args": {
            "patch_plan_json": json.dumps({
                "target_file": "a.smali",
                "description": "patch",
                "steps": [{"operation": "replace_line"}],
            })
        },
    }
    read_call = {
        "id": "read-1",
        "name": "read_file",
        "args": {"file_path": "a.smali"},
    }
    last_msg = AIMessage(
        content="",
        tool_calls=[patch_call.copy(), read_call.copy()],
        additional_kwargs={"tool_calls": [patch_call.copy(), read_call.copy()]},
    )
    state = cast(AgentState, {"messages": [last_msg]})

    monkeypatch.setattr(graph, "interrupt", lambda _prompt: "no")

    result = graph.human_review_node(state)

    assert result["human_feedback"] == "approved"
    assert [tc["name"] for tc in last_msg.tool_calls] == ["read_file"]
    assert len(result["messages"]) == 1
    assert isinstance(result["messages"][0], ToolMessage)
    assert result["messages"][0].tool_call_id == "patch-1"
    assert [tc["name"] for tc in last_msg.additional_kwargs["tool_calls"]] == ["read_file"]


def test_should_continue_allows_patch_tool_without_task_plan() -> None:
    graph.set_active_thread("test-plan-before-patch")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "patch-1",
            "name": "apply_smali_patch",
            "args": {"patch_plan_json": "{}"},
        }])],
        "task_plan": [],
    })

    assert should_continue(state) == "human_review"


def test_tools_post_router_keeps_human_mode_running_within_subtask(monkeypatch) -> None:
    monkeypatch.setattr(tools_def, "_human_mode", True)

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[{"id": "read-1", "name": "read_file", "args": {"file_path": "a.smali"}}]),
            ToolMessage(tool_call_id="read-1", name="read_file", content=json.dumps({"success": True, "content": "ok"})),
        ],
    })

    assert graph._tools_post_router(state) == "agent"


def test_tools_post_router_pauses_human_mode_when_subtask_finishes(monkeypatch) -> None:
    monkeypatch.setattr(tools_def, "_human_mode", True)

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[{"id": "done-1", "name": "mark_task_done", "args": {"task_id": 3}}]),
            ToolMessage(
                tool_call_id="done-1",
                name="mark_task_done",
                content=json.dumps({
                    "success": True,
                    "updated": {"id": 3, "title": "Find how pro is activated", "status": "done"},
                }),
            ),
        ],
        "execution_plan": {"active_task_id": 4, "active_task_path": ["Explain enforcement path"]},
        "active_task_id": 4,
        "active_task_path": ["Explain enforcement path"],
    })

    prompts: list[str] = []
    monkeypatch.setattr(graph, "interrupt", lambda prompt: prompts.append(prompt) or "continue with next subtask")

    assert graph._tools_post_router(state) == "human_step"

    result = graph.human_step_node(state)

    assert len(prompts) == 1
    assert "Subtask completed: Find how pro is activated" in prompts[0]
    assert "Next active task: Explain enforcement path" in prompts[0]
    assert isinstance(result["messages"][0], HumanMessage)
    assert result["messages"][0].content == "continue with next subtask"


def test_tools_post_router_pauses_for_clarification_blocker_without_plan_tool(monkeypatch) -> None:
    monkeypatch.setattr(tools_def, "_human_mode", True)

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[{"id": "scan-1", "name": "search_in_code", "args": {"pattern": "premium"}}]),
            ToolMessage(
                tool_call_id="scan-1",
                name="search_in_code",
                content=json.dumps({
                    "success": False,
                    "error": "BLOCKED: multiple candidate classes matched. Choose the exact target class before continuing.",
                    "recovery_hint": "Choose one class_descriptor and rerun the workflow.",
                }),
            ),
            HumanMessage(content="[SYSTEM] advisory after tool batch"),
        ],
    })

    prompts: list[str] = []
    monkeypatch.setattr(graph, "interrupt", lambda prompt: prompts.append(prompt) or "choose the first candidate")

    assert graph._tools_post_router(state) == "human_step"

    result = graph.human_step_node(state)

    assert len(prompts) == 1
    assert "Clarification needed: multiple candidate classes matched. Choose the exact target class before continuing." in prompts[0]
    assert isinstance(result["messages"][0], HumanMessage)
    assert result["messages"][0].content == "choose the first candidate"


def test_tools_post_router_does_not_pause_for_generic_recoverable_tool_error(monkeypatch) -> None:
    monkeypatch.setattr(tools_def, "_human_mode", True)

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[{"id": "read-1", "name": "read_file", "args": {"file_path": "missing.smali"}}]),
            ToolMessage(
                tool_call_id="read-1",
                name="read_file",
                content=json.dumps({
                    "success": False,
                    "error": "File not found: missing.smali",
                    "recovery_hint": "Check the file path. Use list_files or directory_overview to find correct paths.",
                }),
            ),
        ],
    })

    assert graph._tools_post_router(state) == "agent"


def test_should_continue_allows_task_plan_tool_before_existing_plan() -> None:
    graph.set_active_thread("test-plan-tool-without-plan")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "plan-1",
            "name": "update_task_plan",
            "args": {"plan_json": "[]"},
        }])],
        "task_plan": [],
    })

    assert should_continue(state) == "tools"


def test_should_continue_allows_patch_tool_without_analysis_ready() -> None:
    graph.set_active_thread("test-analysis-before-patch")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "patch-1",
            "name": "apply_smali_patch",
            "args": {"patch_plan_json": "{}"},
        }])],
        "task_plan": [{"id": 1, "desc": "Patch auth gate", "status": "in_progress"}],
        "planning_started": True,
        "analysis_complete_for_patching": False,
        "patch_plan_ready": False,
    })

    assert should_continue(state) == "human_review"


def test_should_continue_allows_speculative_patch_tool_without_preview() -> None:
    graph.set_active_thread("test-preview-before-patch")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "patch-1",
            "name": "apply_text_patch",
            "args": {"patch_plan_json": "{}"},
        }])],
        "task_plan": [{"id": 1, "desc": "Patch config", "status": "in_progress"}],
        "planning_started": True,
        "analysis_complete_for_patching": True,
        "patch_plan_ready": False,
    })

    assert should_continue(state) == "tools"


def test_tools_postprocess_emits_advisory_for_patch_without_readiness() -> None:
    patch_call = {
        "id": "patch-1",
        "name": "apply_text_patch",
        "args": {"target_file": "a.txt", "patch_plan_json": "{}"},
    }
    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[patch_call.copy()], additional_kwargs={"tool_calls": [patch_call.copy()]}),
            ToolMessage(name="apply_text_patch", tool_call_id="patch-1", content=json.dumps({"success": True, "target_file": "a.txt"})),
        ],
        "task_plan": [],
        "patch_registry": [],
        "patch_results": [],
        "tool_history": [],
        "scratchpad": {},
    })

    result = tools_postprocess(state)

    assert "messages" in result
    assert len(result["messages"]) == 1
    assert isinstance(result["messages"][0], HumanMessage)
    assert "Advisory only" in result["messages"][0].content
    assert "task_plan" in result["messages"][0].content


def test_should_continue_allows_patch_tool_once_task_plan_exists() -> None:
    graph.set_active_thread("test-patch-with-plan")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "patch-1",
            "name": "apply_smali_patch",
            "args": {"patch_plan_json": "{}"},
        }])],
        "task_plan": [{"id": 1, "desc": "Patch auth check", "status": "in_progress"}],
        "planning_started": True,
        "analysis_complete_for_patching": True,
        "patch_plan_ready": True,
    })

    assert should_continue(state) == "human_review"


def test_should_continue_allows_build_when_validation_not_ready() -> None:
    graph.set_active_thread("test-build-needs-validation")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "build-1",
            "name": "apktool_build",
            "args": {},
        }])],
        "task_plan": [{"id": 1, "desc": "Rebuild apk", "status": "in_progress"}],
        "planning_started": True,
        "analysis_complete_for_patching": True,
        "patch_plan_ready": True,
        "prebuild_validation_ready": False,
        "runtime_validation_ready": False,
        "patch_registry": [{"id": 1, "tool": "apply_smali_patch", "status": "applied"}],
    })

    assert should_continue(state) == "tools"


def test_should_continue_allows_build_after_validation_ready() -> None:
    graph.set_active_thread("test-build-validation-ready")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[{
            "id": "build-1",
            "name": "apktool_build",
            "args": {},
        }])],
        "task_plan": [{"id": 1, "desc": "Rebuild apk", "status": "in_progress"}],
        "planning_started": True,
        "analysis_complete_for_patching": True,
        "patch_plan_ready": True,
        "prebuild_validation_ready": True,
        "runtime_validation_ready": True,
        "patch_registry": [{"id": 1, "tool": "apply_smali_patch", "status": "applied"}],
    })

    assert should_continue(state) == "tools"


def test_auto_continue_helper_stops_on_plain_nonempty_final_text() -> None:
    from apk_agent.cli import _should_auto_continue_after_turn

    last_ai = AIMessage(content="Here is the final report for the current task.")

    assert _should_auto_continue_after_turn(last_ai, [{"status": "pending"}]) is False


def test_auto_continue_helper_continues_for_announcing_text_with_pending_plan() -> None:
    from apk_agent.cli import _should_auto_continue_after_turn

    last_ai = AIMessage(content="I will now inspect the remaining targets.")

    assert _should_auto_continue_after_turn(last_ai, [{"status": "pending"}]) is True


def test_should_continue_nudges_when_task_plan_is_pending() -> None:
    graph.set_active_thread("test-pending-plan")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="I found likely targets and will continue analysis.")],
        "task_plan": [{"id": 1, "status": "in_progress", "desc": "continue analysis"}],
    })

    assert should_continue(state) == "nudge"


def test_should_continue_allows_explicit_final_completion() -> None:
    graph.set_active_thread("test-final-completion")
    graph._set_nudge_count(0)

    state = cast(AgentState, {
        "messages": [AIMessage(content="Task completed successfully. Final report generated.")],
        "task_plan": [{"id": 1, "status": "pending", "desc": "old plan item"}],
    })

    assert should_continue(state) == "__end__"


def test_open_command_returns_guidance_to_use_project_flag(monkeypatch, tmp_path) -> None:
    from apk_agent import cli

    info_messages: list[str] = []
    error_messages: list[str] = []
    monkeypatch.setattr(cli, "print_info", info_messages.append)
    monkeypatch.setattr(cli, "print_error", error_messages.append)

    project = SimpleNamespace(
        id="current-project",
        apk_name="current.apk",
        status="active",
        workspace_path=str(tmp_path / "current"),
    )
    session_meta = SimpleNamespace(auto_mode=False, human_mode=False)
    pm = SimpleNamespace(
        open_project=lambda project_id: SimpleNamespace(id=project_id, apk_name="other.apk"),
    )
    config = SimpleNamespace(max_apk_size_mb=512)

    result = cli._handle_command("/open demo-project", project, pm, config, session_meta)

    assert result is None
    assert not error_messages
    assert info_messages == [
        "Project demo-project (other.apk) is available. Restart with --project demo-project to make it the active session."
    ]


def test_task_plan_tools_are_registered() -> None:
    names = {tool.name for tool in ALL_TOOLS}

    assert "update_task_plan" in names
    assert "update_execution_plan" in names
    assert "edit_task_plan" in names
    assert "mark_task_done" in names
    assert "set_active_plan_task" in names
    assert "record_plan_outcome" in names
    assert "get_execution_plan_status" in names
    assert "update_scratchpad" in names


def test_update_execution_plan_builds_hierarchy_and_compat_task_plan() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())

    raw = tools_def.update_execution_plan.invoke({
        "plan_json": json.dumps({
            "tasks": [
                {
                    "title": "Diagnose build failure",
                    "subtasks": [
                        {
                            "title": "Verify dex overflow cause",
                            "selected_tools": ["apktool_build", "read_file"],
                            "success_criteria": ["identify exact failing dex"],
                        },
                        {"title": "Choose remediation branch"},
                    ],
                }
            ]
        }),
    })
    result = json.loads(raw)

    assert result["success"] is True
    assert result["execution_plan_summary"]["total_tasks"] == 3
    assert result["execution_plan"]["active_task_path"] == [
        "Diagnose build failure",
        "Verify dex overflow cause",
    ]
    compat = tools_def._get_task_plan()
    assert compat[0] == {
        "id": 1,
        "desc": "Diagnose build failure",
        "label": "Diagnose build failure",
        "task": "Diagnose build failure",
        "status": "pending",
    }
    assert compat[1]["desc"] == "Diagnose build failure > Verify dex overflow cause"
    execution_tasks = result["execution_plan"]["tasks"]
    verify_task = next(task for task in execution_tasks if task["title"] == "Verify dex overflow cause")
    assert verify_task["selected_tools"] == ["apktool_build", "read_file"]
    assert verify_task["success_criteria"] == ["identify exact failing dex"]


def test_record_plan_outcome_adds_followup_tasks_and_journal() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())
    tools_def.update_execution_plan.invoke({
        "plan_json": json.dumps({
            "tasks": [
                {
                    "title": "Diagnose build failure",
                    "subtasks": [
                        {"title": "Verify dex overflow cause"},
                    ],
                }
            ]
        }),
    })

    raw = tools_def.record_plan_outcome.invoke({
        "task_text": "Verify dex overflow cause",
        "status": "failed",
        "note": "Need exact method-ref evidence",
        "failure_kind": "no_evidence",
        "add_tasks_json": json.dumps([
            {"title": "Measure method refs per dex", "selected_tools": ["apktool_build"]},
            {"title": "Compare before/after dex ordering"},
        ]),
        "insert_mode": "after",
    })
    result = json.loads(raw)

    assert result["success"] is True
    assert result["execution_plan_summary"]["last_replan_reason"].startswith("no_evidence")
    titles = [task["title"] for task in result["execution_plan"]["tasks"]]
    assert "Measure method refs per dex" in titles
    assert "Compare before/after dex ordering" in titles
    assert any(entry["kind"] == "task_outcome" for entry in result["plan_journal"])


def test_tools_postprocess_syncs_adaptive_execution_plan_fields() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())
    tools_def.update_execution_plan.invoke({
        "plan_json": json.dumps({
            "tasks": [
                {
                    "title": "Diagnose build failure",
                    "subtasks": [
                        {"title": "Verify dex overflow cause"},
                    ],
                }
            ]
        }),
    })

    state = cast(AgentState, {
        "messages": [AIMessage(content="", tool_calls=[])],
        "patch_registry": [],
        "patch_results": [],
        "tool_history": [],
        "task_plan": [],
        "scratchpad": {},
    })

    result = tools_postprocess(state)

    assert result["planning_started"] is True
    assert result["plan_revision"] >= 1
    assert result["execution_plan"]["tasks"]
    assert result["active_task_path"] == [
        "Diagnose build failure",
        "Verify dex overflow cause",
    ]
    assert result["execution_plan_summary"]["task_count"] == 2


def test_tools_postprocess_records_failed_tool_against_active_plan_task() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())
    tools_def.update_execution_plan.invoke({
        "plan_json": json.dumps({
            "tasks": [
                {
                    "title": "Diagnose build failure",
                    "subtasks": [
                        {"title": "Verify dex overflow cause"},
                    ],
                }
            ]
        }),
    })

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[]),
            ToolMessage(
                name="apktool_build",
                tool_call_id="build-1",
                content=json.dumps({
                    "success": False,
                    "error": "Unsigned short value out of range: 65536",
                }),
            ),
        ],
        "patch_registry": [],
        "patch_results": [],
        "tool_history": [],
        "task_plan": [],
        "scratchpad": {},
    })

    result = tools_postprocess(state)

    assert result["last_replan_reason"].startswith("apktool_build failed")
    assert any(entry["kind"] == "tool_failure" for entry in result["plan_journal"])


def test_print_dashboard_uses_execution_plan_when_task_plan_missing() -> None:
    state = {
        "findings": [],
        "patch_results": [],
        "patch_registry": [],
        "scratchpad": {},
        "graph_ready": False,
        "target_packages": [],
        "execution_plan": {
            "tasks": [
                {"id": 1, "title": "Diagnose build failure", "status": "in_progress"},
                {"id": 2, "title": "Verify dex overflow cause", "status": "done"},
            ],
            "active_task_path": ["Diagnose build failure"],
            "revision": 3,
            "mode": "adaptive",
        },
        "execution_plan_summary": {
            "done": 1,
            "total_tasks": 2,
            "active_task_path": ["Diagnose build failure"],
            "revision": 3,
            "mode": "adaptive",
        },
    }

    with ui.console.capture() as capture:
        ui.print_dashboard(state)

    rendered = capture.get()

    assert "Adaptive Plan" in rendered
    assert "1/2" in rendered
    assert "Diagnose build failure" in rendered
    assert "Plan rev: 3" in rendered


def test_task_plan_tools_mutate_execution_context() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())

    update_raw = tools_def.update_task_plan.invoke({
        "plan_json": json.dumps([
            {"id": 1, "task": "Map architecture", "status": "not-started"},
            {"id": 2, "label": "Trace revalidation loop", "status": "in_progress"},
        ]),
    })
    update_result = json.loads(update_raw)

    assert update_result["success"] is True
    assert tools_def._get_task_plan() == [
        {"id": 1, "desc": "Map architecture", "label": "Map architecture", "task": "Map architecture", "status": "pending"},
        {"id": 2, "desc": "Trace revalidation loop", "label": "Trace revalidation loop", "task": "Trace revalidation loop", "status": "in_progress"},
    ]

    done_raw = tools_def.mark_task_done.invoke({"task_id": 1})
    done_result = json.loads(done_raw)

    assert done_result["success"] is True
    assert tools_def._get_task_plan()[0]["status"] == "done"

    edit_raw = tools_def.edit_task_plan.invoke({
        "task_text": "revalidation",
        "new_text": "Trace lifecycle revalidation loop",
        "new_status": "pending",
    })
    edit_result = json.loads(edit_raw)

    assert edit_result["success"] is True
    assert tools_def._get_task_plan()[1] == {
        "id": 2,
        "desc": "Trace lifecycle revalidation loop",
        "label": "Trace lifecycle revalidation loop",
        "task": "Trace lifecycle revalidation loop",
        "status": "pending",
    }


def test_analyze_method_deep_resolves_accessor_and_single_lifecycle_fallback(tmp_path: Path) -> None:
    smali_file = tmp_path / "EntitlementInfo.smali"
    smali_file.write_text(
        ".class public final Lcom/example/EntitlementInfo;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public getWillRenew()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n"
        ".end method\n\n"
        ".method protected onStart()V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    accessor_result = deep_analyzer.analyze_method_deep(smali_file, "willrenew")
    lifecycle_result = deep_analyzer.analyze_method_deep(smali_file, "oncreate")

    assert accessor_result["success"] is True
    assert "getWillRenew()Z" in accessor_result["method"]
    assert accessor_result["resolution_reason"] == "accessor_alias"
    assert lifecycle_result["success"] is True
    assert "onStart()V" in lifecycle_result["method"]
    assert lifecycle_result["resolution_reason"] == "single_lifecycle_fallback"


def test_validate_smali_syntax_ignores_negative_sparse_switch_payload_entries(tmp_path: Path) -> None:
    smali_file = tmp_path / "EntitlementInfoFactoriesKt.smali"
    smali_file.write_text(
        ".class public final Lcom/example/EntitlementInfoFactoriesKt;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static choose(I)I\n"
        "    .locals 1\n"
        "    sparse-switch p0, :sswitch_data_0\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n\n"
        "    :sswitch_data_0\n"
        "    .sparse-switch\n"
        "        -0x1 -> :sswitch_1\n"
        "        0x7f -> :sswitch_2\n"
        "    .end sparse-switch\n\n"
        "    :sswitch_1\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n\n"
        "    :sswitch_2\n"
        "    const/4 v0, 0x2\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = deep_analysis_tool.validate_smali_syntax(smali_file)

    assert result["valid"] is True
    assert not result["errors"]
    assert not any("Unknown opcode" in item["message"] for item in result["warnings"])


def test_validate_smali_syntax_ignores_negative_array_data_payload_entries(tmp_path: Path) -> None:
    smali_file = tmp_path / "EntitlementInfo.smali"
    smali_file.write_text(
        ".class public final Lcom/example/EntitlementInfo;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static values()[B\n"
        "    .locals 1\n"
        "    fill-array-data v0, :array_0\n"
        "    return-object v0\n\n"
        "    :array_0\n"
        "    .array-data 1\n"
        "        -0x1t\n"
        "        0x7ft\n"
        "    .end array-data\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = deep_analysis_tool.validate_smali_syntax(smali_file)

    assert result["valid"] is True
    assert not result["errors"]
    assert not any("Unknown opcode" in item["message"] for item in result["warnings"])


def test_validate_smali_syntax_accepts_nested_annotation_blocks(tmp_path: Path) -> None:
    smali_file = tmp_path / "NestedAnnotations.smali"
    smali_file.write_text(
        ".class public final Lcom/example/NestedAnnotations;\n"
        ".super Ljava/lang/Object;\n\n"
        ".annotation system Ldalvik/annotation/AnnotationDefault;\n"
        "    value = .subannotation Lcom/example/Inner;\n"
        "        name = \"demo\"\n"
        "    .end subannotation\n"
        ".end annotation\n\n"
        ".method public constructor <init>()V\n"
        "    .locals 0\n"
        "    invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = deep_analysis_tool.validate_smali_syntax(smali_file)

    assert result["valid"] is True
    assert not result["errors"]


def test_update_task_plan_accepts_text_field_alias() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())

    update_raw = tools_def.update_task_plan.invoke({
        "plan_json": json.dumps({
            "items": [
                {"id": 1, "text": "Inspect signer failure", "status": "in_progress"},
                {"text": "Regenerate corrupt keystore", "status": "pending"},
            ]
        }),
    })
    update_result = json.loads(update_raw)

    assert update_result["success"] is True
    assert tools_def._get_task_plan() == [
        {"id": 1, "desc": "Inspect signer failure", "label": "Inspect signer failure", "task": "Inspect signer failure", "status": "in_progress"},
        {"id": 2, "desc": "Regenerate corrupt keystore", "label": "Regenerate corrupt keystore", "task": "Regenerate corrupt keystore", "status": "pending"},
    ]


def test_tools_postprocess_promotes_planning_and_validation_flags() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())
    tools_def.update_task_plan.invoke({
        "plan_json": json.dumps([
            {"id": 1, "task": "Map auth architecture", "status": "in_progress"},
            {"id": 2, "task": "Preview patch order", "status": "pending"},
        ]),
    })

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[]),
            ToolMessage(
                name="smart_entity_patch",
                tool_call_id="plan-1",
                content=json.dumps({
                    "success": True,
                    "mode": "preview",
                    "semantic_plan": {
                        "execution_order": [{"phase": "pre_gate_followup", "recommended_tool": "patch_api_response_flow"}],
                        "preferred_first_action": {"recommended_tool": "patch_api_response_flow"},
                    },
                    "patches_preview": [{"method": "isPremium()Z"}],
                }),
            ),
            ToolMessage(
                name="validate_patch_pipeline",
                tool_call_id="validate-1",
                content=json.dumps({
                    "success": True,
                    "syntax": {"invalid_smali_count": 0},
                }),
            ),
            ToolMessage(
                name="generate_runtime_validation_plan",
                tool_call_id="runtime-1",
                content=json.dumps({
                    "success": True,
                    "scenarios": [{"name": "Cold start smoke test"}],
                }),
            ),
        ],
        "patch_registry": [],
        "patch_results": [],
        "tool_history": [],
        "task_plan": [],
        "scratchpad": {},
    })

    result = tools_postprocess(state)

    assert result["planning_started"] is True
    assert result["analysis_complete_for_patching"] is True
    assert result["patch_plan_ready"] is True
    assert result["prebuild_validation_ready"] is True
    assert result["runtime_validation_ready"] is True
    assert len(result["task_plan"]) == 2


def test_tools_postprocess_invalidates_validation_flags_after_new_patch() -> None:
    tools_def.set_tool_context(SimpleNamespace(), SimpleNamespace())
    tools_def.update_task_plan.invoke({
        "plan_json": json.dumps([
            {"id": 1, "task": "Apply response patch", "status": "in_progress"},
        ]),
    })

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="", tool_calls=[]),
            ToolMessage(
                name="patch_api_response_flow",
                tool_call_id="patch-1",
                content=json.dumps({
                    "success": True,
                    "patches_applied": 2,
                    "files_modified": ["smali/com/example/Auth.smali"],
                    "validation": {"status": "ok"},
                }),
            ),
        ],
        "patch_registry": [],
        "patch_results": [],
        "tool_history": [],
        "task_plan": [{"id": 1, "task": "Apply response patch", "status": "in_progress"}],
        "scratchpad": {},
        "planning_started": True,
        "analysis_complete_for_patching": True,
        "patch_plan_ready": True,
        "prebuild_validation_ready": True,
        "runtime_validation_ready": True,
    })

    result = tools_postprocess(state)

    assert result["analysis_complete_for_patching"] is True
    assert result["patch_plan_ready"] is True
    assert result["prebuild_validation_ready"] is False
    assert result["runtime_validation_ready"] is False


def test_validation_pipeline_reports_plan_consistency_gaps(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    apktool_dir.mkdir()
    backup_dir.mkdir()

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "apply_smali_patch",
                "target_file": "smali/com/example/Auth.smali",
                "description": "Patch premium gate",
            }
        ],
        task_plan=[
            {"id": 1, "desc": "Patch premium gate", "status": "done"},
            {"id": 2, "desc": "Validate runtime re-entry", "status": "pending"},
        ],
    )

    assert result["plan_consistency_score"] < 100
    assert any("Validate runtime re-entry" in gap for gap in result["coverage_gaps"])
    assert any("response/state-boundary" in gap for gap in result["missing_followups"])


def test_validation_pipeline_adds_soft_prior_lifecycle_warnings(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    apktool_dir.mkdir()
    backup_dir.mkdir()

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "smart_entity_patch",
                "target_file": "smali/com/example/Auth.smali",
                "description": "smart_entity_patch: isPremiumUnlocked()Z",
                "source_of_truth_soft_prior": {
                    "surface_ref": "Lcom/example/premium/PremiumState;->isPremiumUnlocked()Z",
                    "overwrite_probability": 0.82,
                    "durability_risk": 0.79,
                    "recommended_interception_ref": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                },
            }
        ],
        task_plan=[
            {"id": 1, "desc": "Patch premium gate", "status": "done"},
        ],
        source_of_truth_pack={"source_of_truth": {"patch_target_advisories": []}},
    )

    assert result["plan_consistency_score"] < 100
    assert result["advisory_only"] is True
    assert result["decision_owner"] == "agent"
    assert result["plan_consistency"]["signals"]["source_of_truth_available"] is True
    assert result["plan_consistency"]["score_advisory_only"] is True
    assert result["plan_consistency"]["decision_owner"] == "agent"
    assert any("overwrite probability" in item.lower() for item in result["missing_followups"])
    assert any("source-of-truth soft prior" in item.lower() or "durability risk" in item.lower() for item in result["soft_prior_warnings"])
    assert result["lifecycle_risks"][0]["recommended_interception_ref"] == "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V"


def test_validation_pipeline_warns_when_framework_bundle_may_still_own_state(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    assets_dir = apktool_dir / "assets"
    assets_dir.mkdir(parents=True)
    backup_dir.mkdir()
    (assets_dir / "index.android.bundle").write_text(
        "selector premium trial offer hydration",
        encoding="utf-8",
    )

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "apply_smali_patch",
                "target_file": "smali/com/example/react/PremiumBridgeMapper.smali",
                "description": "Patch premium bridge mapper return path",
            }
        ],
        task_plan=[
            {"id": 1, "desc": "Patch native bridge layer", "status": "done"},
        ],
    )

    assert any("bridge/mirror layers" in item for item in result["missing_followups"])
    assert any("state authority or only a bridge/mirror" in step for step in result["next_actions"])
    assert result["plan_consistency"]["signals"]["framework_bundle_state_evidence"] is True
    assert result["plan_consistency"]["signals"]["framework_bridge_or_mirror_patch_seen"] is True
    assert result["plan_consistency"]["signals"]["framework_state_followup_seen"] is False


def test_validation_pipeline_warns_when_flutter_runtime_may_still_own_state(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    lib_dir = apktool_dir / "lib" / "arm64-v8a"
    assets_dir = apktool_dir / "assets" / "flutter_assets"
    lib_dir.mkdir(parents=True)
    assets_dir.mkdir(parents=True)
    backup_dir.mkdir()
    (lib_dir / "libapp.so").write_bytes(b"flutter\x00dart\x00MethodChannel\x00")

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "apply_smali_patch",
                "target_file": "smali/com/example/flutter/PremiumMethodChannelBridge.smali",
                "description": "Patch premium method channel bridge result",
            }
        ],
        task_plan=[
            {"id": 1, "desc": "Patch Flutter bridge layer", "status": "done"},
        ],
    )

    assert any("native-runtime" in item for item in result["missing_followups"])
    assert any("native payload authorities" in step for step in result["next_actions"])
    assert result["plan_consistency"]["signals"]["framework_bundle_state_evidence"] is True
    assert result["plan_consistency"]["signals"]["framework_bridge_or_mirror_patch_seen"] is True
    assert result["plan_consistency"]["signals"]["framework_state_followup_seen"] is False


def test_validation_pipeline_warns_when_unity_runtime_may_still_own_state(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    assets_dir = apktool_dir / "assets" / "bin" / "Data"
    lib_dir = apktool_dir / "lib" / "arm64-v8a"
    assets_dir.mkdir(parents=True)
    lib_dir.mkdir(parents=True)
    backup_dir.mkdir()
    (assets_dir / "global-metadata.dat").write_bytes(b"unity\x00il2cpp\x00premium\x00")
    (lib_dir / "libil2cpp.so").write_bytes(b"\x7fELFunity")

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "apply_smali_patch",
                "target_file": "smali/com/example/unity/PremiumBridgeProjection.smali",
                "description": "Patch premium bridge projection before Unity handoff",
            }
        ],
        task_plan=[
            {"id": 1, "desc": "Patch Unity bridge layer", "status": "done"},
        ],
    )

    assert any("native authority" in item for item in result["missing_followups"])
    assert any("native payload authorities" in step for step in result["next_actions"])
    assert result["plan_consistency"]["signals"]["framework_bundle_state_evidence"] is True
    assert result["plan_consistency"]["signals"]["framework_bridge_or_mirror_patch_seen"] is True
    assert result["plan_consistency"]["signals"]["framework_state_followup_seen"] is False


def test_validation_pipeline_flags_unsafe_multi_tool_overlap(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    apktool_dir.mkdir()
    backup_dir.mkdir()

    target_file = apktool_dir / "smali" / "com" / "example" / "Auth.smali"
    target_file.parent.mkdir(parents=True)
    target_file.write_text(".class public Lcom/example/Auth;\n", encoding="utf-8")

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "success": True,
                "tool": "apply_smali_patch",
                "target_file": "smali/com/example/Auth.smali",
                "description": "Patch premium gate",
            },
            {
                "success": True,
                "tool": "patch_api_response_flow",
                "target_file": "smali/com/example/Auth.smali",
                "description": "Normalize response boundary",
            },
        ],
        task_plan=[
            {"id": 1, "desc": "Patch premium gate", "status": "done"},
        ],
    )

    assert result["unsafe_overlaps"] == [
        {
            "target_file": "smali/com/example/Auth.smali",
            "tools": ["apply_smali_patch", "patch_api_response_flow"],
            "risk": "multiple_patch_tools_same_target",
        }
    ]
    assert result["plan_consistency_score"] < 100


def test_heavy_index_build_tools_have_extended_timeouts() -> None:
    graph_timeout = _tool_timeout_seconds("build_graph_and_index")
    smali_timeout = _tool_timeout_seconds("build_smali_index")

    assert graph_timeout is not None
    assert smali_timeout is not None
    assert graph_timeout >= 5400
    assert smali_timeout >= 7200
    assert _tool_timeout_seconds("read_file") == 3000


def test_long_running_verification_tools_can_run_without_timeout() -> None:
    for tool_name in (
        "build_behavior_graph",
        "recover_hidden_state_model",
        "find_dynamic_checks",
        "verify_bypass_completeness",
    ):
        timeout = _tool_timeout_seconds(tool_name)
        assert isinstance(timeout, int)
        assert timeout == 3600


def test_build_graph_and_index_captures_project_paths_before_parallel_workers(monkeypatch, tmp_path: Path) -> None:
    smali_dir = tmp_path / "decompiled" / "apktool" / "smali"
    smali_dir.mkdir(parents=True, exist_ok=True)
    jadx_dir = tmp_path / "decompiled" / "jadx_src"
    jadx_dir.mkdir(parents=True, exist_ok=True)

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=tmp_path / "decompiled" / "apktool",
        jadx_dir=jadx_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    captured: dict[str, object] = {}

    class DummyGraph:
        pass

    def fake_build_code_graph(smali_dirs, progress_callback=None):
        captured["graph_smali_dirs"] = list(smali_dirs)
        return DummyGraph()

    def fake_save_graph(graph, graph_path):
        captured["graph_path"] = Path(graph_path)
        return {"nodes": 1, "edges": 0, "components": 1}

    def fake_build_code_index(smali_dirs, jadx_dir=None, progress_callback=None):
        captured["index_smali_dirs"] = list(smali_dirs)
        captured["jadx_dir"] = Path(jadx_dir) if jadx_dir is not None else None
        return {"classes": 1}

    def fake_save_index(index, index_path):
        captured["index_path"] = Path(index_path)
        return {"classes": 1, "methods": 2, "strings": 0, "packages": 1}

    monkeypatch.setattr(tools_def, "_get_all_smali_dirs", lambda: [smali_dir])
    monkeypatch.setattr("apk_agent.tools.code_graph.build_code_graph", fake_build_code_graph)
    monkeypatch.setattr("apk_agent.tools.code_graph.save_graph", fake_save_graph)
    monkeypatch.setattr("apk_agent.tools.index_cache.build_code_index", fake_build_code_index)
    monkeypatch.setattr("apk_agent.tools.index_cache.save_index", fake_save_index)

    result = json.loads(tools_def.build_graph_and_index.invoke({}))

    assert result["success"] is True
    assert captured["graph_path"] == tmp_path / "outputs" / "call_graph.pickle"
    assert captured["index_path"] == tmp_path / "outputs" / "code_index.json"
    assert captured["jadx_dir"] == jadx_dir


def test_smart_search_rebases_stale_absolute_directory(monkeypatch, tmp_path: Path) -> None:
    smali_dir = tmp_path / "decompiled" / "apktool" / "smali"
    target_dir = smali_dir / "com" / "example"
    target_dir.mkdir(parents=True, exist_ok=True)
    jadx_dir = tmp_path / "decompiled" / "jadx_src"
    jadx_dir.mkdir(parents=True, exist_ok=True)

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=tmp_path / "decompiled" / "apktool",
        jadx_dir=jadx_dir,
        outputs_dir=tmp_path / "outputs",
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    captured: dict[str, object] = {}
    stale_dir = Path("C:/old/session/workspace123/decompiled/apktool/smali/com/example")

    def fake_smart(query, base_dirs, **kwargs):
        captured["query"] = query
        captured["base_dirs"] = list(base_dirs)
        return {"success": True, "files_searched": 1, "dirs_searched": base_dirs, "matches": []}

    monkeypatch.setattr("apk_agent.tools.advanced_search.smart_search", fake_smart)

    result = json.loads(tools_def.smart_search.invoke({
        "query": "VIP",
        "search_type": "code",
        "directory": str(stale_dir),
    }))

    assert result["success"] is True
    assert captured["base_dirs"] == [str(target_dir)]


def test_search_in_code_rebases_stale_absolute_file_path_as_directory(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    actual_dir = apktool_dir / "smali" / "apkagi" / "menu"
    actual_dir.mkdir(parents=True, exist_ok=True)
    (actual_dir / "MenuPanelDragTouchListener.smali").write_text(
        ".class public Lapkagi/menu/MenuPanelDragTouchListener;\n.super Ljava/lang/Object;\n",
        encoding="utf-8",
    )
    jadx_dir = tmp_path / "decompiled" / "jadx_src"
    jadx_dir.mkdir(parents=True, exist_ok=True)

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=apktool_dir,
        jadx_dir=jadx_dir,
        outputs_dir=tmp_path / "outputs",
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    captured: dict[str, object] = {}
    stale_file = Path(
        "Z:/definitely-missing/session-123/decompiled/apktool/smali/apkagi/menu/MenuPanelDragTouchListener.smali"
    )

    monkeypatch.setattr(tools_def, "_safe_call", lambda fn, name, _cache_hint=None: fn())

    def fake_search_in_files(directory, pattern, **kwargs):
        captured["directory"] = str(directory)
        captured["pattern"] = pattern
        return {"success": True, "matches": [], "total": 0}

    monkeypatch.setattr("apk_agent.tools.file_ops.search_in_files", fake_search_in_files)

    result = json.loads(tools_def.search_in_code.invoke({
        "pattern": "drag",
        "directory": str(stale_file),
    }))

    assert result["success"] is True
    assert captured["pattern"] == "drag"
    assert captured["directory"] == str(actual_dir)


def test_analyze_smali_class_resolves_wrong_smali_root_paths(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    actual_file = apktool_dir / "smali_classes3" / "com" / "scottyab" / "rootbeer" / "RootBeer.smali"
    actual_file.parent.mkdir(parents=True, exist_ok=True)
    actual_file.write_text(
        ".class public Lcom/scottyab/rootbeer/RootBeer;\n"
        ".super Ljava/lang/Object;\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=apktool_dir,
        jadx_dir=tmp_path / "decompiled" / "jadx_src",
        outputs_dir=tmp_path / "outputs",
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    monkeypatch.setattr(
        "apk_agent.tools.smali_analyzer.parse_smali_class",
        lambda path: {"success": True, "resolved_path": str(path)},
    )

    wrong_relative = "smali_classes2/com/scottyab/rootbeer/RootBeer.smali"
    wrong_absolute = apktool_dir / wrong_relative

    relative_result = json.loads(tools_def.analyze_smali_class.invoke({"file_path": wrong_relative}))
    absolute_result = json.loads(tools_def.analyze_smali_class.invoke({"file_path": str(wrong_absolute)}))

    assert relative_result["success"] is True
    assert absolute_result["success"] is True
    assert relative_result["resolved_path"] == str(actual_file)
    assert absolute_result["resolved_path"] == str(actual_file)


def test_prompt_aligned_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert {
        "find_entry_points",
        "analyze_shared_prefs",
        "map_hierarchy",
        "validate_patch",
        "diff_patched_file",
        "extract_native_strings",
        "scan_assets_secrets",
    }.issubset(tool_names)


def test_patch_engine_replace_all_replaces_every_literal_match(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    diffs_dir = tmp_path / "diffs"
    apktool_dir.mkdir()

    manifest = apktool_dir / "AndroidManifest.xml"
    manifest.write_text(
        '<uses-permission android:name="android.permission.INTERNET"/>\n'
        '<uses-permission android:name="android.permission.INTERNET"/>\n',
        encoding="utf-8",
    )

    plan = PatchPlan.from_dict({
        "target_file": "AndroidManifest.xml",
        "description": "Rename duplicate permissions",
        "steps": [{
            "operation": "replace_all",
            "match_pattern": "android.permission.INTERNET",
            "replacement": "android.permission.ACCESS_NETWORK_STATE",
            "description": "Replace all repeated permissions",
        }],
    })

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).apply_plan(plan)

    updated = manifest.read_text(encoding="utf-8")
    assert result.success is True
    assert result.steps_applied == 1
    assert updated.count("android.permission.ACCESS_NETWORK_STATE") == 2
    assert "android.permission.INTERNET" not in updated


def test_patch_engine_replace_block_falls_back_to_unique_method_name(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    diffs_dir = tmp_path / "diffs"
    apktool_dir.mkdir()

    smali_file = apktool_dir / "smali_classes3" / "com" / "scottyab" / "rootbeer" / "RootBeerNative.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    smali_file.write_text(
        ".class public Lcom/scottyab/rootbeer/RootBeerNative;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public native checkForRoot([Ljava/lang/Object;)I\n"
        ".end method\n",
        encoding="utf-8",
    )

    plan = PatchPlan.from_dict({
        "target_file": "smali_classes3/com/scottyab/rootbeer/RootBeerNative.smali",
        "description": "Stub RootBeer native root check",
        "steps": [{
            "operation": "replace_block",
            "match_pattern": ".method public checkForRoot([Ljava/lang/String;)I",
            "replacement": (
                ".method public checkForRoot([Ljava/lang/Object;)I\n"
                "    .locals 1\n"
                "    const/4 v0, 0x0\n"
                "    return v0\n"
                ".end method\n"
            ),
            "description": "Replace the native method with a safe stub",
        }],
    })

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).apply_plan(plan)

    updated = smali_file.read_text(encoding="utf-8")
    assert result.success is True
    assert result.steps_applied == 1
    assert ".method public checkForRoot([Ljava/lang/Object;)I" in updated
    assert "const/4 v0, 0x0" in updated
    assert "native checkForRoot" not in updated


def test_patch_engine_apply_plan_is_transactional_on_partial_failure(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    diffs_dir = tmp_path / "diffs"
    smali_file = apktool_dir / "smali_classes2" / "com" / "example" / "Guard.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)

    original = (
        ".class public Lcom/example/Guard;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isAllowed()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n"
    )
    smali_file.write_text(original, encoding="utf-8")

    plan = PatchPlan.from_dict({
        "target_file": "smali_classes2/com/example/Guard.smali",
        "description": "One valid step and one missing step",
        "steps": [
            {
                "operation": "replace_line",
                "match_pattern": "const/4 v0, 0x0",
                "replacement": "    const/4 v0, 0x1",
                "description": "Force allowed=true",
            },
            {
                "operation": "replace_line",
                "match_pattern": "return p9",
                "replacement": "    return p9",
                "description": "Missing line should abort the transaction",
            },
        ],
    })

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).apply_plan(plan)

    assert result.success is False
    assert result.steps_applied == 1
    assert result.files_modified == []
    assert "Patch plan aborted without modifying the file" in result.errors[-1]
    assert smali_file.read_text(encoding="utf-8") == original


def test_patch_engine_replace_line_supports_adjacent_multiline_literal_match(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "backups"
    diffs_dir = tmp_path / "diffs"
    smali_file = apktool_dir / "smali" / "apkagi" / "menu" / "MenuPanelDragTouchListener.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)

    original = (
        ".class public final Lapkagi/menu/MenuPanelDragTouchListener;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public onTouch(Landroid/view/View;Landroid/view/MotionEvent;)Z\n"
        "    .locals 1\n"
        ":apkagi_drag_fallthrough\n"
        ":apkagi_drag_unhandled\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n"
    )
    smali_file.write_text(original, encoding="utf-8")

    plan = PatchPlan.from_dict({
        "target_file": "apkagi/menu/MenuPanelDragTouchListener.smali",
        "description": "Collapse duplicate labels into one",
        "steps": [
            {
                "operation": "replace_line",
                "match_pattern": ":apkagi_drag_fallthrough\n:apkagi_drag_unhandled",
                "replacement": ":apkagi_drag_unhandled",
                "description": "Remove duplicate label pair",
            }
        ],
    })

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).apply_plan(plan)

    updated = smali_file.read_text(encoding="utf-8")

    assert result.success is True
    assert result.steps_applied == 1
    assert ":apkagi_drag_fallthrough\n:apkagi_drag_unhandled" not in updated
    assert updated.count(":apkagi_drag_unhandled") == 1


def test_batch_patch_methods_rewrites_unique_native_method_by_name_fallback(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    smali_file = apktool_dir / "smali_classes3" / "com" / "scottyab" / "rootbeer" / "RootBeerNative.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    smali_file.write_text(
        ".class public Lcom/scottyab/rootbeer/RootBeerNative;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public native checkForRoot([Ljava/lang/Object;)I\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes3/com/scottyab/rootbeer/RootBeerNative.smali",
                "method": "checkForRoot()I",
                "return_type": "int",
                "value": 0,
                "description": "RootBeerNative checkForRoot -> always false",
            }
        ])
    }))

    updated = smali_file.read_text(encoding="utf-8")
    assert result["success"] is True
    assert result["results"][0]["resolution"] == "unique_name_fallback"
    assert result["results"][0]["rewrite_mode"] == "bodyless_method_rewrite"
    assert ".locals 1" in updated
    assert "const/4 v0, 0x0" in updated
    assert "native checkForRoot" not in updated


def test_batch_patch_methods_bumps_locals_for_boolean_return_patch(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    smali_file = apktool_dir / "smali_classes2" / "com" / "example" / "RootCheck.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    smali_file.write_text(
        ".class public Lcom/example/RootCheck;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isRooted()Z\n"
        "    .locals 0\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes2/com/example/RootCheck.smali",
                "method": "isRooted()Z",
                "return_type": "boolean",
                "value": False,
                "description": "RootCheck isRooted -> always false",
            }
        ])
    }))

    updated = smali_file.read_text(encoding="utf-8")
    assert result["success"] is True
    assert ".locals 1" in updated
    assert "const/4 v0, 0x0" in updated


def test_batch_patch_methods_handles_react_promise_bridge_fallback(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    smali_file = apktool_dir / "smali_classes2" / "com" / "gantix" / "JailMonkey" / "JailMonkeyModule.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    smali_file.write_text(
        ".class public Lcom/gantix/JailMonkey/JailMonkeyModule;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isDebuggedMode(Lcom/facebook/react/bridge/Promise;)V\n"
        "    .locals 0\n"
        "    .annotation runtime Lcom/facebook/react/bridge/ReactMethod;\n"
        "    .end annotation\n"
        "    invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z\n"
        "    move-result v0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes2/com/gantix/JailMonkey/JailMonkeyModule.smali",
                "method": "isDebuggedMode()Z",
                "return_type": "boolean",
                "value": False,
                "description": "JailMonkey isDebuggedMode -> false",
            }
        ])
    }))

    updated = smali_file.read_text(encoding="utf-8")
    assert result["success"] is True
    assert result["results"][0]["resolution"] == "promise_bridge_fallback"
    assert result["results"][0]["rewrite_mode"] == "promise_resolve_rewrite"
    assert "Boolean;->valueOf(Z)Ljava/lang/Boolean;" in updated
    assert "Promise;->resolve(Ljava/lang/Object;)V" in updated
    assert "const/4 v0, 0x0" in updated
    assert (backup_dir / "smali_classes2" / "com" / "gantix" / "JailMonkey" / "JailMonkeyModule.smali").is_file()


def test_batch_patch_methods_applies_out_of_order_requests_without_corrupting_file(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    smali_file = apktool_dir / "smali_classes2" / "com" / "example" / "Flags.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    smali_file.write_text(
        ".class public Lcom/example/Flags;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public first()Z\n"
        "    .locals 1\n"
        "    .annotation runtime Lcom/example/Anno;\n"
        "    .end annotation\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n\n"
        ".method public second()I\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes2/com/example/Flags.smali",
                "method": "second()I",
                "return_type": "int",
                "value": 7,
                "description": "second -> 7",
            },
            {
                "file": "smali_classes2/com/example/Flags.smali",
                "method": "first()Z",
                "return_type": "boolean",
                "value": True,
                "description": "first -> true",
            },
        ])
    }))

    updated = smali_file.read_text(encoding="utf-8")
    first_block = updated.split(".method public first()Z", 1)[1].split(".end method", 1)[0]
    second_block = updated.split(".method public second()I", 1)[1].split(".end method", 1)[0]

    assert result["success"] is True
    assert updated.count(".method public first()Z") == 1
    assert updated.count(".method public second()I") == 1
    assert updated.count(".end method") == 2
    assert first_block.count(".locals") == 1
    assert "# APK-AGI batch patch: first -> true" in first_block
    assert "const/4 v0, 0x1" in first_block
    assert "# APK-AGI batch patch: second -> 7" in second_block
    assert "const/4 v0, 0x7" in second_block


def test_batch_patch_methods_preserves_original_backup_across_repeated_runs(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    smali_file = apktool_dir / "smali_classes2" / "com" / "example" / "Guard.smali"
    smali_file.parent.mkdir(parents=True, exist_ok=True)
    original = (
        ".class public Lcom/example/Guard;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isAllowed()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n"
    )
    smali_file.write_text(original, encoding="utf-8")

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    first = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes2/com/example/Guard.smali",
                "method": "isAllowed()Z",
                "return_type": "boolean",
                "value": True,
                "description": "force true",
            }
        ])
    }))
    second = json.loads(tools_def.batch_patch_methods.invoke({
        "patches_json": json.dumps([
            {
                "file": "smali_classes2/com/example/Guard.smali",
                "method": "isAllowed()Z",
                "return_type": "boolean",
                "value": False,
                "description": "force false",
            }
        ])
    }))

    backup_file = backup_dir / "smali_classes2" / "com" / "example" / "Guard.smali"

    assert first["success"] is True
    assert second["success"] is True
    assert backup_file.read_text(encoding="utf-8") == original


def test_resource_and_binary_patch_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert {
        "apply_text_patch",
        "preview_text_patch",
        "patch_binary_hex",
        "rename_package_identity",
        "find_resource_colors",
        "find_resource_styles",
        "replace_resource_colors",
        "list_resource_drawables",
        "search_binary_strings",
        "patch_binary_strings",
    }.issubset(tool_names)


def test_behavior_graph_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert {
        "build_behavior_graph",
        "summarize_behavior_graph",
        "query_behavior_graph",
        "locate_feature_controls",
        "recover_state_transitions",
        "map_security_surfaces",
        "plan_runtime_hooks",
        "analyze_network_behavior",
        "recover_semantic_symbols",
    }.issubset(tool_names)


def test_runtime_menu_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert {
        "plan_runtime_menu_workflow",
        "draft_runtime_menu_from_hooks",
        "inject_runtime_menu_scaffold",
        "configure_runtime_menu_manifest",
    }.issubset(tool_names)


def test_dex_tools_are_registered() -> None:
    tool_names = {tool.name for tool in ALL_TOOLS}

    assert {
        "analyze_dex_method_pressure",
        "map_dex_topology",
        "extract_dependency_graph",
        "resolve_dex_target",
        "plan_dex_injection",
        "emit_smali_helper_bundle",
        "relocate_smali_tree",
        "rewrite_smali_references",
        "validate_dex_integrity",
        "plan_dex_auto_remediation",
        "plan_injection_fallback_strategies",
        "plan_self_healing_build_loop",
    }.issubset(tool_names)


def test_runtime_menu_scaffold_generates_overlay_primary_helpers(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    hook_smali = apktool_dir / "smali" / "com" / "example" / "Hooks.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App">
        <activity android:name="com.example.MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )
    hook_smali.write_text(
        """.class public final Lcom/example/Hooks;
.super Ljava/lang/Object;

.method public static enableVip(Landroid/content/Context;)V
    .locals 0
    return-void
.end method

.method public static setPremiumEnabled(Landroid/content/Context;Z)V
    .locals 0
    return-void
.end method

.method public static setSpeedLevel(Landroid/content/Context;I)V
    .locals 0
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Premium Runtime Menu",
            "launcher_label": "VIP",
            "start_collapsed": True,
            "buttons": [
                {
                    "id": "premium_pref",
                    "label": "Force Premium Pref",
                    "section": "State",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                    "persist_on_resume": True,
                },
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "section": "Runtime Hooks",
                    "ui_kind": "toggle",
                    "kind": "dispatcher",
                    "method_descriptor": "Lcom/example/Hooks;->setPremiumEnabled(Landroid/content/Context;Z)V",
                    "persist_on_resume": True,
                    "default_state": True,
                },
                {
                    "id": "speed_slider",
                    "label": "Speed Level",
                    "section": "Runtime Hooks",
                    "ui_kind": "slider",
                    "kind": "dispatcher",
                    "method_descriptor": "Lcom/example/Hooks;->setSpeedLevel(Landroid/content/Context;I)V",
                    "min_value": 1,
                    "max_value": 5,
                    "initial_value": 3,
                    "persist_on_resume": True,
                },
                {
                    "label": "Call Premium Hook",
                    "section": "Runtime Hooks",
                    "kind": "invoke_static",
                    "method_descriptor": "Lcom/example/Hooks;->enableVip(Landroid/content/Context;)V",
                },
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True
    assert result["requested_overlay_mode"] == "overlay_primary"
    assert result["effective_overlay_mode"] == "overlay_primary"
    assert result["launcher_label"] == "VIP"
    assert result["start_collapsed"] is True
    assert result["auto_reapply_actions"] is False
    assert result["restore_open_state"] is False
    assert "premium_pref" in result["actions_generated"]
    assert "premium_toggle" in result["actions_generated"]
    assert "speed_slider" in result["actions_generated"]
    assert set(result["control_types"]) == {"button", "toggle", "slider"}
    assert result["section_count"] == 2

    bridge_smali = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    actions_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuActions.smali"
    overlay_service_smali = apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuService.smali"
    overlay_drag_smali = apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuDragTouchListener.smali"
    compat_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuCompat.smali"
    attach_runnable_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuAttachRunnable.smali"
    lifecycle_callbacks_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuLifecycleCallbacks.smali"
    visibility_listener_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuVisibilityClickListener.smali"
    toggle_listener_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuToggleCheckedChangeListener.smali"
    slider_listener_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuSliderChangeListener.smali"
    drag_listener_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuPanelDragTouchListener.smali"

    assert bridge_smali.is_file()
    assert actions_smali.is_file()
    assert compat_smali.is_file()
    assert attach_runnable_smali.is_file()
    assert lifecycle_callbacks_smali.is_file()
    assert visibility_listener_smali.is_file()
    assert toggle_listener_smali.is_file()
    assert slider_listener_smali.is_file()
    assert drag_listener_smali.is_file()
    assert not overlay_service_smali.exists()
    assert not overlay_drag_smali.exists()
    bridge_text = bridge_smali.read_text(encoding="utf-8")
    actions_text = actions_smali.read_text(encoding="utf-8")
    compat_text = compat_smali.read_text(encoding="utf-8")
    toggle_listener_text = toggle_listener_smali.read_text(encoding="utf-8")
    assert "attachUnsafe" in bridge_text
    assert "scheduleAttachUnsafe(Landroid/app/Activity;I)V" in bridge_text
    assert "Lapkagi/menu/MenuCompat;->resolveAttachRoot(Landroid/app/Activity;)Landroid/view/ViewGroup;" in bridge_text
    assert "VIP" in bridge_text
    assert "Runtime Hooks" in bridge_text
    assert "MenuVisibilityClickListener" in bridge_text
    assert "resolveAttachRoot(Landroid/app/Activity;)Landroid/view/ViewGroup;" in compat_text
    assert "installUnsafe" in bridge_text
    assert "startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;" not in bridge_text
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" in app_smali.read_text(encoding="utf-8")
    assert "Lcom/example/Hooks;->enableVip(Landroid/content/Context;)V" in actions_text
    assert "Lcom/example/Hooks;->setPremiumEnabled(Landroid/content/Context;Z)V" in actions_text
    assert "Lcom/example/Hooks;->setSpeedLevel(Landroid/content/Context;I)V" in actions_text
    assert "dispatchToggleUnsafe" in actions_text
    assert "dispatchSliderUnsafe" in actions_text
    assert "setMenuOpen" in actions_text
    assert "rememberMenuPosition" in actions_text
    assert "resetControls" in actions_text
    assert "getApplicationContext" not in toggle_listener_text


def test_runtime_menu_scaffold_accepts_more_than_eight_buttons(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    manifest_path = apktool_dir / "AndroidManifest.xml"
    startup_smali = apktool_dir / "smali" / "com" / "example" / "MainActivity.smali"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    startup_smali.parent.mkdir(parents=True, exist_ok=True)

    manifest_path.write_text(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">\n"
        "    <application android:label=\"Demo\">\n"
        "        <activity android:name=\"com.example.MainActivity\">\n"
        "            <intent-filter>\n"
        "                <action android:name=\"android.intent.action.MAIN\" />\n"
        "                <category android:name=\"android.intent.category.LAUNCHER\" />\n"
        "            </intent-filter>\n"
        "        </activity>\n"
        "    </application>\n"
        "</manifest>\n",
        encoding="utf-8",
    )
    startup_smali.write_text(
        ".class public Lcom/example/MainActivity;\n"
        ".super Landroid/app/Activity;\n\n"
        ".method protected onCreate(Landroid/os/Bundle;)V\n"
        "    .locals 0\n"
        "    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Extended Menu",
            "launcher_label": "RUN",
            "buttons": [
                {
                    "id": f"action_{index}",
                    "label": f"Action {index}",
                    "kind": "shared_pref",
                    "prefs_name": "demo",
                    "key": f"feature_{index}",
                    "type": "boolean",
                    "value": bool(index % 2),
                    "section": "Primary" if index < 5 else "Secondary",
                }
                for index in range(10)
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    actions_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuActions.smali"

    assert result["success"] is True
    assert result["user_buttons"] == 10
    assert result["start_collapsed"] is True
    assert result["persistent_buttons"] == 10
    assert len(result["actions_generated"]) == 11
    assert actions_smali.is_file()
    actions_text = actions_smali.read_text(encoding="utf-8")
    assert 'const-string v0, "action_0"' in actions_text
    assert 'const-string v0, "action_9"' in actions_text


def test_configure_runtime_menu_manifest_is_idempotent(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = apktool_dir / "AndroidManifest.xml"
    manifest_path.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )

    first = configure_runtime_menu_manifest(
        apktool_dir,
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
        add_overlay_permission=True,
        require_foreground_service=True,
    )
    second = configure_runtime_menu_manifest(
        apktool_dir,
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
        add_overlay_permission=True,
        require_foreground_service=True,
    )

    updated = manifest_path.read_text(encoding="utf-8")

    assert first["success"] is True
    assert first["requested_overlay_mode"] == "system_overlay"
    assert first["effective_overlay_mode"] == "system_overlay"
    assert first["risk_level"] == "high"
    assert "android.permission.SYSTEM_ALERT_WINDOW" in first["permissions_added"]
    assert "android.permission.FOREGROUND_SERVICE" in first["permissions_added"]
    assert "apkagi.menu.OverlayMenuService" in first["components_added"]
    assert second["success"] is True
    assert second["permissions_added"] == []
    assert second["components_added"] == []
    assert updated.count("android.permission.SYSTEM_ALERT_WINDOW") == 1
    assert updated.count("android.permission.FOREGROUND_SERVICE") == 1
    assert updated.count("apkagi.menu.OverlayMenuService") == 1


def test_runtime_menu_system_overlay_returns_explicit_tier_b_warnings(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True
    assert result["requested_overlay_mode"] == "system_overlay"
    assert result["effective_overlay_mode"] == "system_overlay"
    assert result["manifest_auto_configured"] is True
    assert result["manifest_followup_required"] is False
    assert result["manifest_config"]["success"] is True
    warnings = result["tier_b_requirements"]["warnings"]
    service_smali = apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuService.smali"
    bridge_smali = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    overlay_drag_smali = apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuDragTouchListener.smali"
    updated_manifest = (apktool_dir / "AndroidManifest.xml").read_text(encoding="utf-8")

    assert service_smali.is_file()
    assert overlay_drag_smali.is_file()
    assert "TYPE_APPLICATION_OVERLAY" in service_smali.read_text(encoding="utf-8")
    assert "Landroid/view/WindowManager;->addView" in service_smali.read_text(encoding="utf-8")
    assert "Landroid/view/WindowManager;->updateViewLayout" in service_smali.read_text(encoding="utf-8")
    assert "Lapkagi/menu/OverlayMenuDragTouchListener;" in service_smali.read_text(encoding="utf-8")
    assert "APKAGI_SYSTEM_OVERLAY_ICON" in service_smali.read_text(encoding="utf-8")
    assert "rememberMenuPosition" in service_smali.read_text(encoding="utf-8")
    assert "MANAGE_OVERLAY_PERMISSION" in bridge_smali.read_text(encoding="utf-8")
    assert "android.permission.SYSTEM_ALERT_WINDOW" in updated_manifest
    assert "apkagi.menu.OverlayMenuService" in updated_manifest
    assert any("permission friction" in warning for warning in warnings)
    assert any("TYPE_APPLICATION_OVERLAY" in warning for warning in warnings)


def test_runtime_menu_overlay_primary_dry_run_defaults_to_attach_first_without_tier_b_requirements(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    apktool_dir.mkdir(parents=True, exist_ok=True)

    spec = {
        "title": "Overlay Menu",
        "buttons": [
            {
                "id": "premium_toggle",
                "label": "Premium Toggle",
                "ui_kind": "toggle",
                "kind": "shared_pref",
                "prefs_name": "user_state",
                "key": "is_premium",
                "type": "boolean",
                "value": True,
            }
        ],
    }

    default_result = inject_runtime_menu_scaffold(
        apktool_dir,
        spec,
        overlay_mode="overlay_primary",
        dry_run=True,
    )
    forced_false_result = inject_runtime_menu_scaffold(
        apktool_dir,
        spec,
        overlay_mode="overlay_primary",
        require_foreground_service=False,
        dry_run=True,
    )

    assert default_result["success"] is True
    assert forced_false_result["success"] is True
    assert default_result["tier_b_requirements"]["permissions"] == []
    assert forced_false_result["tier_b_requirements"]["permissions"] == []


def test_runtime_menu_overlay_mode_contract_defaults_to_attach_first() -> None:
    assert _overlay_mode_uses_in_app_attach("overlay_primary") is True
    assert _overlay_mode_uses_system_overlay("overlay_primary") is False
    assert _overlay_mode_uses_system_overlay("system_overlay") is True


def test_runtime_menu_scaffold_reports_manifest_followup_when_auto_config_disabled(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    manifest_path = apktool_dir / "AndroidManifest.xml"
    manifest_path.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
        auto_configure_manifest=False,
    )

    updated_manifest = manifest_path.read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["manifest_auto_configured"] is False
    assert result["manifest_followup_required"] is True
    assert result["recommended_next_tool"] == "configure_runtime_menu_manifest"
    assert result["recommended_next_args"]["overlay_mode"] == "system_overlay"
    assert "android.permission.SYSTEM_ALERT_WINDOW" not in updated_manifest
    assert "apkagi.menu.OverlayMenuService" not in updated_manifest


def test_runtime_menu_scaffold_reports_manifest_autoconfig_failure_cleanly(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    manifest_path = apktool_dir / "AndroidManifest.xml"
    manifest_path.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    def _fail_manifest(*args, **kwargs):
        return {"success": False, "error": "boom", "notes": []}

    monkeypatch.setattr("apk_agent.tools.runtime_menu.configure_runtime_menu_manifest", _fail_manifest)

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is False
    assert result["manifest_auto_configured"] is False
    assert result["manifest_config"]["success"] is False
    assert any("Manifest configuration failed: boom" == error for error in result["errors"])
    assert result["rolled_back_files"]
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" not in app_smali.read_text(encoding="utf-8")


def test_configure_runtime_menu_manifest_rejects_removed_legacy_modes(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = apktool_dir / "AndroidManifest.xml"
    manifest_path.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )

    for legacy_mode in ("in_app", "hybrid"):
        result = configure_runtime_menu_manifest(apktool_dir, overlay_mode=legacy_mode, backup_dir=tmp_path / "backups")

        assert result["success"] is False
        assert "overlay_mode must be one of ['overlay_primary', 'system_overlay']" in result["error"]


def test_runtime_menu_scaffold_keeps_overlay_registers_in_4bit_range(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Menu",
            "launcher_label": "RUN",
            "start_collapsed": True,
            "buttons": [
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "ui_kind": "toggle",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        require_foreground_service=True,
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True

    bridge_text = (apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali").read_text(encoding="utf-8")
    service_text = (apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuService.smali").read_text(encoding="utf-8")

    overlay_block = re.search(
        r"\.method private buildOverlayView\(Landroid/content/Context;\)Landroid/view/View;\n(?P<body>.*?)\n\.end method",
        service_text,
        re.S,
    )

    assert overlay_block is not None
    assert "    .locals 14" in overlay_block.group("body")
    assert "attachUnsafe(Landroid/app/Activity;)V" not in bridge_text
    assert "MenuAttachRunnable" not in bridge_text
    assert not re.search(r"\bv1[6-9]\b", overlay_block.group("body"))
    assert "startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;" in bridge_text
    assert "MenuActions;->isMenuOpen(Landroid/content/Context;Z)Z" not in overlay_block.group("body")


def test_runtime_menu_scaffold_generates_unified_helper_package_settings(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Helper Menu",
            "buttons": [
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "ui_kind": "toggle",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
            "menu_settings": {
                "attach_delay_ms": 375,
                "attach_retry_count": 3,
                "attach_retry_delay_ms": 125,
                "attach_root_strategy": "decor_first",
                "overlay_fallback_on_attach_failure": True,
                "request_overlay_permission_on_fallback": True,
                "auto_start_overlay": False,
            },
        },
        overlay_mode="system_overlay",
        require_foreground_service=True,
        backup_dir=tmp_path / "backups",
    )

    bridge_smali = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    actions_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuActions.smali"
    overlay_service_smali = apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuService.smali"
    compat_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuCompat.smali"
    attach_runnable_smali = apktool_dir / "smali" / "apkagi" / "menu" / "MenuAttachRunnable.smali"

    assert result["success"] is True
    assert result["menu_settings"] == {
        "attach_delay_ms": 375,
        "attach_retry_count": 3,
        "attach_retry_delay_ms": 125,
        "attach_root_strategy": "decor_first",
        "overlay_fallback_on_attach_failure": False,
        "request_overlay_permission_on_fallback": True,
        "auto_start_overlay": False,
        "include_helper_actions": True,
        "helper_section_title": "Menu Tools",
        "add_reset_position_button": True,
        "add_overlay_permission_button": True,
        "add_overlay_settings_button": True,
        "add_restart_overlay_button": True,
    }
    assert "Lapkagi/menu/OverlayMenuService;" in result["helper_classes"]
    assert "Lapkagi/menu/OverlayMenuDragTouchListener;" in result["helper_classes"]
    assert "Lapkagi/menu/MenuCompat;" not in result["helper_classes"]
    assert "Lapkagi/menu/MenuAttachRunnable;" not in result["helper_classes"]
    assert overlay_service_smali.exists()
    assert not compat_smali.exists()
    assert not attach_runnable_smali.exists()
    assert "premium_toggle" in result["actions_generated"]

    bridge_text = bridge_smali.read_text(encoding="utf-8")
    actions_text = actions_smali.read_text(encoding="utf-8")
    assert "__apkagi_request_overlay_access" in actions_text
    assert "__apkagi_open_overlay_settings" in actions_text
    assert "__apkagi_restart_overlay_service" in actions_text
    assert "__apkagi_reset_menu_position" in actions_text
    service_text = overlay_service_smali.read_text(encoding="utf-8")
    install_block = re.search(
        r"\.method private static installUnsafe\(Landroid/content/Context;\)V\n(?P<body>.*?)\n\.end method",
        bridge_text,
        re.S,
    )

    assert install_block is not None
    assert "scheduleAttachUnsafe(Landroid/app/Activity;I)V" not in bridge_text
    assert "attachAttempt(Landroid/app/Activity;I)V" not in bridge_text
    assert "handleAttachMiss(Landroid/app/Activity;I)V" not in bridge_text
    assert "Lapkagi/menu/MenuCompat;->resolveAttachRoot(Landroid/app/Activity;)Landroid/view/ViewGroup;" not in bridge_text
    assert "Lapkagi/menu/MenuAttachRunnable;-><init>(Landroid/app/Activity;I)V" not in bridge_text
    assert "invoke-static {p0}, Lapkagi/menu/InAppMenuBridge;->ensureSystemOverlay(Landroid/content/Context;)V" not in install_block.group("body")
    assert "Grant Overlay Permission / Start Overlay" in service_text
    assert "Open Overlay Settings" in service_text
    assert "Restart Overlay Service" in service_text
    assert "Reset Menu Position" in service_text
    assert "requestOverlayAccessOrStart(Landroid/content/Context;)V" in bridge_text
    assert "openOverlaySettings(Landroid/content/Context;)V" in bridge_text
    assert "restartSystemOverlay(Landroid/content/Context;)V" in bridge_text
    assert "startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;" in bridge_text
    assert "MenuActions;->resetMenuPosition(Landroid/content/Context;)V" in actions_text
    assert "InAppMenuBridge;->requestOverlayAccessOrStart(Landroid/content/Context;)V" in actions_text
    assert "InAppMenuBridge;->openOverlaySettings(Landroid/content/Context;)V" in actions_text
    assert "InAppMenuBridge;->restartSystemOverlay(Landroid/content/Context;)V" in actions_text


def test_build_runtime_menu_spec_defaults_to_overlay_primary_profile() -> None:
    result = build_runtime_menu_spec_from_hook_plan(
        {
            "success": True,
            "runtime_hooks": [{
                "class": "Lcom/example/Hooks;",
                "method": "enableVip",
                "strategy": "runtime_hooks",
            }],
        }
    )

    assert result["success"] is True
    assert result["spec"]["overlay_mode"] == "overlay_primary"
    assert result["spec"]["menu_settings"]["auto_start_overlay"] is False
    assert "add_overlay_permission_button" not in result["spec"]["menu_settings"]
    assert "add_overlay_settings_button" not in result["spec"]["menu_settings"]
    assert "add_restart_overlay_button" not in result["spec"]["menu_settings"]


def test_runtime_menu_scaffold_defaults_to_overlay_primary_attach_first(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    manifest_path = apktool_dir / "AndroidManifest.xml"
    manifest_path.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Primary Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        backup_dir=tmp_path / "backups",
    )

    bridge_text = (apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali").read_text(encoding="utf-8")
    updated_manifest = manifest_path.read_text(encoding="utf-8")
    compat_text = (apktool_dir / "smali" / "apkagi" / "menu" / "MenuCompat.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["requested_overlay_mode"] == "overlay_primary"
    assert result["effective_overlay_mode"] == "overlay_primary"
    assert result["manifest_auto_configured"] is False
    assert result["menu_settings"]["auto_start_overlay"] is False
    assert result["menu_settings"]["overlay_fallback_on_attach_failure"] is False
    assert "scheduleAttachUnsafe(Landroid/app/Activity;I)V" in bridge_text
    assert "resolveAttachRoot(Landroid/app/Activity;)Landroid/view/ViewGroup;" in compat_text
    assert "startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;" not in bridge_text
    assert "android.permission.SYSTEM_ALERT_WINDOW" not in updated_manifest
    assert "android.permission.FOREGROUND_SERVICE" not in updated_manifest
    assert "apkagi.menu.OverlayMenuService" not in updated_manifest


def test_runtime_menu_scaffold_can_disable_builtin_helper_actions(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Helper Menu",
            "buttons": [
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "ui_kind": "toggle",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
            "menu_settings": {
                "include_helper_actions": False,
            },
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bridge_text = (apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali").read_text(encoding="utf-8")
    actions_text = (apktool_dir / "smali" / "apkagi" / "menu" / "MenuActions.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["menu_settings"]["include_helper_actions"] is False
    assert result["menu_settings"]["add_overlay_permission_button"] is False
    assert result["menu_settings"]["add_overlay_settings_button"] is False
    assert result["menu_settings"]["add_restart_overlay_button"] is False
    assert result["menu_settings"]["add_reset_position_button"] is False
    assert "Grant Overlay Permission / Start Overlay" not in bridge_text
    assert "Open Overlay Settings" not in bridge_text
    assert "Restart Overlay Service" not in bridge_text
    assert "Reset Menu Position" not in bridge_text
    assert "requestOverlayAccessOrStart(Landroid/content/Context;)V" not in actions_text
    assert "openOverlaySettings(Landroid/content/Context;)V" not in actions_text
    assert "restartSystemOverlay(Landroid/content/Context;)V" not in actions_text


def test_runtime_menu_scaffold_bootstraps_relative_manifest_application_name(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name=".App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Relative App Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True
    assert result["bootstrap_targets"]
    assert result["bootstrap_targets"][0]["result"]["success"] is True
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" in app_smali.read_text(encoding="utf-8")


def test_runtime_menu_scaffold_bootstraps_relative_manifest_launcher_activity(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    activity_smali = apktool_dir / "smali" / "com" / "example" / "MainActivity.smali"
    activity_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application>
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
        encoding="utf-8",
    )
    activity_smali.write_text(
        """.class public Lcom/example/MainActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .locals 0
    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Relative Launcher Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True
    assert result["bootstrap_targets"]
    assert result["bootstrap_targets"][0]["result"]["success"] is True
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" in activity_smali.read_text(encoding="utf-8")


def test_runtime_menu_scaffold_uses_valid_new_task_flag_for_overlay_settings(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Settings Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
    )

    bridge_text = (apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert "const v1, 0x10000000" in bridge_text
    assert "const/high16 v1, 0x1000" not in bridge_text


def test_runtime_menu_scaffold_supports_builtin_toast_buttons(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Toast Menu",
            "buttons": [
                {
                    "label": "Show Toast",
                    "kind": "toast",
                    "message": "Toast fired",
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    actions_text = (apktool_dir / "smali" / "apkagi" / "menu" / "MenuActions.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert "show_toast" in result["actions_generated"]
    assert 'const-string v0, "Toast fired"' in actions_text
    assert "MenuActions;->toast(Landroid/content/Context;Ljava/lang/String;)V" in actions_text


def test_runtime_menu_scaffold_rolls_back_all_touched_files_on_invalid_custom_helper(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Broken Menu",
            "buttons": [
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "ui_kind": "toggle",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
            "custom_helper_files": {
                "InAppMenuBridge.smali": (
                    ".class public final Lapkagi/menu/InAppMenuBridge;\n"
                    ".super Ljava/lang/Object;\n\n"
                    ".method public static install(Landroid/content/Context;)V\n"
                    "    .locals 0\n"
                    "    return-void\n"
                ),
            },
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bridge_smali = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    app_text = app_smali.read_text(encoding="utf-8")

    assert result["success"] is False
    assert result["rolled_back_files"]
    assert str(bridge_smali) in result["rolled_back_files"]
    assert bridge_smali.exists() is False
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" not in app_text


def test_runtime_menu_drag_listeners_do_not_emit_duplicate_labels(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        """.class public Lcom/example/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 0
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
""",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Overlay Menu",
            "buttons": [
                {
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="system_overlay",
        backup_dir=tmp_path / "backups",
    )

    assert result["success"] is True

    overlay_text = (apktool_dir / "smali" / "apkagi" / "menu" / "OverlayMenuDragTouchListener.smali").read_text(encoding="utf-8")
    panel_path = apktool_dir / "smali" / "apkagi" / "menu" / "MenuPanelDragTouchListener.smali"

    overlay_labels = re.findall(r"^:(\S+)$", overlay_text, re.M)

    assert not panel_path.exists()
    assert len(overlay_labels) == len(set(overlay_labels))


def test_build_runtime_menu_spec_from_hook_plan_groups_candidates() -> None:
    with TemporaryDirectory() as td:
        apktool_dir = Path(td) / "apktool"
        hook_smali = apktool_dir / "smali" / "com" / "example" / "PremiumGuard.smali"
        bridge_smali = apktool_dir / "smali" / "com" / "example" / "DynamicBridge.smali"
        hook_smali.parent.mkdir(parents=True, exist_ok=True)
        hook_smali.write_text(
            ".class public final Lcom/example/PremiumGuard;\n"
            ".super Ljava/lang/Object;\n\n"
            ".method public static revalidatePremium(Landroid/content/Context;)V\n"
            "    .locals 0\n"
            "    return-void\n"
            ".end method\n",
            encoding="utf-8",
        )
        bridge_smali.write_text(
            ".class public final Lcom/example/DynamicBridge;\n"
            ".super Ljava/lang/Object;\n\n"
            ".method public static loadFlags(I)V\n"
            "    .locals 0\n"
            "    return-void\n"
            ".end method\n",
            encoding="utf-8",
        )

        result = build_runtime_menu_spec_from_hook_plan(
            {
                "success": True,
                "focus_hint": "premium",
                "runtime_hooks": [
                    {
                        "class": "Lcom/example/PremiumGuard;",
                        "file": str(hook_smali),
                        "method": "revalidatePremium",
                        "strategy": "hook_feature_revalidation",
                        "recommended_tools": ["inject_runtime_override_layer"],
                        "observe": ["runtime_check"],
                        "mutate": ["override"],
                        "reasons": ["late premium revalidation"],
                    },
                    {
                        "class": "Lcom/example/DynamicBridge;",
                        "file": str(bridge_smali),
                        "method": "loadFlags",
                        "strategy": "probe_runtime_boundary",
                        "recommended_tools": ["frida_script_generator"],
                        "observe": ["dynamic_or_native_boundary"],
                        "mutate": ["inspect hidden runtime branch"],
                        "reasons": ["dynamic feature load"],
                    },
                ],
            },
            title="Hook Menu",
            overlay_mode="overlay_primary",
            apktool_dir=apktool_dir,
        )

        assert result["success"] is True
        assert result["draft_mode"] == "real_dispatcher_bindings"
        assert result["resolved_bindings"] == 2
        assert result["spec"]["launcher_label"] == "HOOK"
        assert result["spec"]["start_collapsed"] is True
        assert result["spec"]["overlay_mode"] == "overlay_primary"
        assert result["spec"]["buttons"][0]["section"] == "Hook Feature Revalidation"
        assert result["spec"]["buttons"][1]["ui_kind"] == "slider"
        assert result["binding_hints"][0]["binding_status"] == "resolved_static_target"
        assert result["binding_hints"][0]["hook_target_method"] == "revalidatePremium"
        assert "RuntimeHookBindings" in result["spec_json"]


def test_runtime_menu_scaffold_generates_real_runtime_hook_bindings_helper(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    hook_smali = apktool_dir / "smali" / "com" / "example" / "RuntimeHooks.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name="com.example.App" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    hook_smali.write_text(
        ".class public final Lcom/example/RuntimeHooks;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static pulse(Landroid/content/Context;)V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    draft = build_runtime_menu_spec_from_hook_plan(
        {
            "success": True,
            "runtime_hooks": [
                {
                    "class": "Lcom/example/RuntimeHooks;",
                    "file": str(hook_smali),
                    "method": "pulse",
                    "strategy": "probe_runtime_boundary",
                }
            ],
        },
        apktool_dir=apktool_dir,
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        draft["spec"],
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bindings_smali = apktool_dir / "smali" / "apkagi" / "menu" / "RuntimeHookBindings.smali"

    assert result["success"] is True
    assert result["hook_binding_count"] == 1
    assert bindings_smali.is_file()
    assert "Lcom/example/RuntimeHooks;->pulse(Landroid/content/Context;)V" in bindings_smali.read_text(encoding="utf-8")


def test_runtime_menu_scaffold_accepts_full_custom_helper_code(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">\n"
        "    <application android:name=\"com.example.App\" />\n"
        "</manifest>\n""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Custom Menu",
            "overlay_mode": "overlay_primary",
            "include_default_helpers": False,
            "custom_helper_files": {
                "InAppMenuBridge.smali": ".class public final Lapkagi/menu/InAppMenuBridge;\n"
                ".super Ljava/lang/Object;\n\n"
                ".method public static install(Landroid/content/Context;)V\n"
                "    .locals 0\n"
                "    return-void\n"
                ".end method\n",
                "CustomPanel.smali": ".class public final Lapkagi/menu/CustomPanel;\n"
                ".super Ljava/lang/Object;\n\n"
                ".method public static build()V\n"
                "    .locals 0\n"
                "    return-void\n"
                ".end method\n",
            },
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bridge_smali = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    custom_panel = apktool_dir / "smali" / "apkagi" / "menu" / "CustomPanel.smali"

    assert result["success"] is True
    assert result["user_buttons"] == 0
    assert bridge_smali.is_file()
    assert custom_panel.is_file()
    assert "MenuActions" not in "\n".join(result["files_modified"])


def test_runtime_menu_scaffold_can_target_secondary_dex_root(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">
    <application android:name=\"com.example.App\" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Secondary Dex Menu",
            "buttons": [
                {
                    "id": "premium_pref",
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="overlay_primary",
        target_smali_root="smali_classes5",
        backup_dir=tmp_path / "backups",
    )

    secondary_bridge = apktool_dir / "smali_classes5" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    primary_bridge = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"

    assert result["success"] is True
    assert result["target_smali_root"] == "smali_classes5"
    assert secondary_bridge.is_file()
    assert not primary_bridge.exists()
    assert "Lapkagi/menu/InAppMenuBridge;->install(Landroid/content/Context;)V" in app_smali.read_text(encoding="utf-8")


def test_runtime_menu_scaffold_auto_co_locates_with_primary_startup_root(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    secondary_root = apktool_dir / "smali_classes5"
    app_smali.parent.mkdir(parents=True, exist_ok=True)
    secondary_root.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">
    <application android:name=\"com.example.App\" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Auto Dex Menu",
            "buttons": [
                {
                    "id": "premium_pref",
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    secondary_bridge = apktool_dir / "smali_classes5" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    primary_bridge = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"

    assert result["success"] is True
    assert result["requested_target_smali_root"] == "auto"
    assert result["target_smali_root"] == "smali"
    assert primary_bridge.is_file()
    assert not secondary_bridge.exists()


def test_runtime_menu_scaffold_auto_co_locates_with_secondary_startup_root(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    secondary_root = apktool_dir / "smali_classes5"
    app_smali = secondary_root / "com" / "example" / "App.smali"
    (apktool_dir / "smali").mkdir(parents=True, exist_ok=True)
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">
    <application android:name=\"com.example.App\" />
</manifest>
""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Secondary Startup Dex Menu",
            "buttons": [
                {
                    "id": "premium_pref",
                    "label": "Force Premium Pref",
                    "kind": "shared_pref",
                    "prefs_name": "user_state",
                    "key": "is_premium",
                    "type": "boolean",
                    "value": True,
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    secondary_bridge = apktool_dir / "smali_classes5" / "apkagi" / "menu" / "InAppMenuBridge.smali"
    primary_bridge = apktool_dir / "smali" / "apkagi" / "menu" / "InAppMenuBridge.smali"

    assert result["success"] is True
    assert result["requested_target_smali_root"] == "auto"
    assert result["target_smali_root"] == "smali_classes5"
    assert secondary_bridge.is_file()
    assert not primary_bridge.exists()


def test_build_runtime_menu_spec_from_hook_plan_adapts_reflection_target(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    hook_smali = apktool_dir / "smali" / "com" / "example" / "RuntimeHooks.smali"
    hook_smali.parent.mkdir(parents=True, exist_ok=True)
    hook_smali.write_text(
        ".class public final Lcom/example/RuntimeHooks;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static setPremium(Ljava/lang/Boolean;)V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = build_runtime_menu_spec_from_hook_plan(
        {
            "success": True,
            "runtime_hooks": [{
                "class": "Lcom/example/RuntimeHooks;",
                "file": str(hook_smali),
                "method": "setPremium",
                "strategy": "observe_and_override_state",
            }],
        },
        apktool_dir=apktool_dir,
    )

    assert result["success"] is True
    assert result["resolved_bindings"] == 1
    assert result["binding_hints"][0]["binding_status"] == "reflection_target"
    assert result["unsupported_bindings"] == []
    assert result["spec"]["buttons"][0]["ui_kind"] == "toggle"
    assert result["spec"]["buttons"][0]["persist_on_resume"] is False


def test_build_runtime_menu_spec_from_hook_plan_adapts_deferred_lookup_targets(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    apktool_dir.mkdir(parents=True, exist_ok=True)

    result = build_runtime_menu_spec_from_hook_plan(
        {
            "success": True,
            "runtime_hooks": [{
                "class": "Lcom/example/MissingBridge;",
                "file": str(tmp_path / "missing" / "MissingBridge.smali"),
                "method": "pulse",
                "strategy": "probe_runtime_boundary",
            }],
        },
        apktool_dir=apktool_dir,
    )

    assert result["success"] is True
    assert result["resolved_bindings"] == 1
    assert result["binding_hints"][0]["binding_status"] == "deferred_lookup_target"
    assert result["unsupported_bindings"] == []
    assert result["spec"]["buttons"][0]["ui_kind"] == "button"
    assert result["spec"]["buttons"][0]["persist_on_resume"] is False


def test_runtime_menu_scaffold_generates_adaptive_hook_helpers(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    reflect_smali = apktool_dir / "smali" / "com" / "example" / "RuntimeHooks.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">\n"
        "    <application android:name=\"com.example.App\" />\n"
        "</manifest>\n""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    reflect_smali.write_text(
        ".class public final Lcom/example/RuntimeHooks;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static setPremium(Ljava/lang/Boolean;)V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    draft = build_runtime_menu_spec_from_hook_plan(
        {
            "success": True,
            "runtime_hooks": [
                {
                    "class": "Lcom/example/RuntimeHooks;",
                    "file": str(reflect_smali),
                    "method": "setPremium",
                    "strategy": "observe_and_override_state",
                },
                {
                    "class": "Lcom/example/MissingBridge;",
                    "file": str(tmp_path / "missing" / "MissingBridge.smali"),
                    "method": "pulse",
                    "strategy": "probe_runtime_boundary",
                },
            ],
        },
        apktool_dir=apktool_dir,
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        draft["spec"],
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bindings_smali = (apktool_dir / "smali" / "apkagi" / "menu" / "RuntimeHookBindings.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["hook_binding_count"] == 2
    assert "invokeResolvedToggle" in bindings_smali
    assert "invokeDeferredButton" in bindings_smali


def test_runtime_menu_scaffold_auto_wraps_manual_reflective_dispatcher_descriptor(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    app_smali = apktool_dir / "smali" / "com" / "example" / "App.smali"
    hook_smali = apktool_dir / "smali" / "com" / "example" / "RuntimeHooks.smali"
    app_smali.parent.mkdir(parents=True, exist_ok=True)

    (apktool_dir / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example\">\n"
        "    <application android:name=\"com.example.App\" />\n"
        "</manifest>\n""",
        encoding="utf-8",
    )
    app_smali.write_text(
        ".class public Lcom/example/App;\n"
        ".super Landroid/app/Application;\n\n"
        ".method public onCreate()V\n"
        "    .locals 0\n"
        "    invoke-super {p0}, Landroid/app/Application;->onCreate()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    hook_smali.write_text(
        ".class public final Lcom/example/RuntimeHooks;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public static setPremium(Ljava/lang/Boolean;)V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    result = inject_runtime_menu_scaffold(
        apktool_dir,
        {
            "title": "Manual Hook Menu",
            "buttons": [
                {
                    "id": "premium_toggle",
                    "label": "Premium Toggle",
                    "ui_kind": "toggle",
                    "kind": "dispatcher",
                    "method_descriptor": "Lcom/example/RuntimeHooks;->setPremium(Ljava/lang/Boolean;)V",
                }
            ],
        },
        overlay_mode="overlay_primary",
        backup_dir=tmp_path / "backups",
    )

    bindings_smali = (apktool_dir / "smali" / "apkagi" / "menu" / "RuntimeHookBindings.smali").read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["hook_binding_count"] == 1
    assert "manual_hook_1(Landroid/content/Context;Z)V" in bindings_smali
    assert "com.example.RuntimeHooks" in bindings_smali
    assert "setPremium" in bindings_smali
    assert "Ljava/lang/Boolean;" in bindings_smali


def test_plan_runtime_menu_workflow_tool_returns_step_chain(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: tmp_path / "outputs" / "behavior_graph.json")
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": "enableVip"}],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "real_dispatcher_bindings",
            "resolved_bindings": 1,
            "unsupported_bindings": [],
            "binding_hints": [{"binding_status": "resolved_static_target"}],
            "spec": {
                "buttons": [{
                    "id": "hook_1",
                    "ui_kind": "toggle",
                    "kind": "dispatcher",
                    "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook_1(Landroid/content/Context;Z)V",
                    "persist_on_resume": True,
                    "default_state": False,
                }],
                "overlay_mode": kwargs.get("overlay_mode", "system_overlay"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": '{"title": "Runtime Hook Menu"}',
        },
    )

    result = json.loads(tools_def.plan_runtime_menu_workflow.invoke({
        "focus_hint": "premium",
        "overlay_mode": "system_overlay",
    }))

    assert result["success"] is True
    assert result["workflow_mode"] == "step_by_step_runtime_menu"
    assert result["recommended_next_tool"] == "inject_runtime_menu_scaffold"
    assert result["recommended_next_strategy"] == "runtime_menu_good_fit"
    assert result["tool_chain"][0]["tool"] == "plan_runtime_hooks"
    assert result["tool_chain"][1]["tool"] == "draft_runtime_menu_from_hooks"
    assert result["tool_chain"][2]["tool"] == "inject_runtime_menu_scaffold"
    assert result["tool_chain"][2]["args"]["overlay_mode"] == "system_overlay"
    assert result["draft_summary"]["resolved_bindings"] == 1
    assert "spec_json" in result["recommended_next_args"]
    assert result["recommended_next_args"]["target_smali_root"] == "auto"
    assert result["recommended_next_args"]["require_foreground_service"] is False
    assert result["tool_chain"][2]["args"]["target_smali_root"] == "auto"


def test_plan_runtime_menu_workflow_defaults_to_overlay_primary(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: tmp_path / "outputs" / "behavior_graph.json")
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": "enableVip"}],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "real_dispatcher_bindings",
            "resolved_bindings": 1,
            "unsupported_bindings": [],
            "binding_hints": [{"binding_status": "resolved_static_target"}],
            "spec": {
                "buttons": [{
                    "id": "hook_1",
                    "ui_kind": "toggle",
                    "kind": "dispatcher",
                    "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook_1(Landroid/content/Context;Z)V",
                    "persist_on_resume": True,
                    "default_state": False,
                }],
                "overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": '{"title": "Runtime Hook Menu"}',
        },
    )

    result = json.loads(tools_def.plan_runtime_menu_workflow.invoke({
        "focus_hint": "premium",
    }))

    assert result["success"] is True
    assert result["overlay_mode"] == "overlay_primary"
    assert result["recommended_next_args"]["overlay_mode"] == "overlay_primary"
    assert result["recommended_next_args"]["auto_configure_manifest"] is False
    assert result["recommended_next_args"]["require_foreground_service"] is False
    assert result["tool_chain"][2]["args"]["overlay_mode"] == "overlay_primary"
    assert result["tool_chain"][2]["args"]["auto_configure_manifest"] is False
    assert result["tool_chain"][2]["args"]["require_foreground_service"] is False


def test_plan_runtime_menu_workflow_keeps_provisional_menu_hooks_out_of_menu_lane(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: tmp_path / "outputs" / "behavior_graph.json")
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": "enableVip"}],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "placeholder_dispatchers",
            "resolved_bindings": 0,
            "unsupported_bindings": [{"binding_status": "unknown_without_index"}],
            "binding_hints": [{"binding_status": "unknown_without_index", "success": False}],
            "spec": {
                "buttons": [{
                    "id": "hook_1",
                    "ui_kind": "button",
                    "kind": "dispatcher",
                    "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook_1(Landroid/content/Context;)V",
                }],
                "overlay_mode": kwargs.get("overlay_mode", "system_overlay"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": '{"title": "Runtime Hook Menu"}',
        },
    )

    result = json.loads(tools_def.plan_runtime_menu_workflow.invoke({
        "focus_hint": "premium",
        "overlay_mode": "system_overlay",
    }))

    assert result["success"] is True
    assert result["recommended_next_strategy"] == "runtime_override_good_fit"
    assert result["recommended_next_tool"] == "inject_runtime_override_layer"
    assert result["tool_chain"][1]["tool"] == "inject_runtime_override_layer"
    assert result["routing_analysis"]["runtime_menu_binding_ready_candidate_count"] == 0
    assert result["routing_analysis"]["runtime_menu_provisional_candidate_count"] == 1


def test_plan_runtime_menu_workflow_routes_override_coupled_hooks_to_override_first(monkeypatch, tmp_path: Path) -> None:
    bindable_method = SimpleNamespace(
        name="refreshFromResponse",
        full_signature="Lcom/example/UserState;->refreshFromResponse(Landroid/content/Context;)V",
        access_flags={"public", "static"},
        return_type="V",
        param_types=["Landroid/content/Context;"],
    )
    fake_index = SimpleNamespace(
        get_method=lambda full_sig: bindable_method if full_sig == bindable_method.full_signature else None,
        get_class=lambda name: SimpleNamespace(methods=[bindable_method]) if name == "Lcom/example/UserState;" else None,
        search_methods=lambda pattern: [bindable_method] if pattern == "refreshFromResponse" else [],
    )

    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: tmp_path / "outputs" / "behavior_graph.json")
    monkeypatch.setattr(tools_def, "get_runtime_slot", lambda name, default=None: fake_index if name == "smali_index" else default)
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/UserState;",
            "runtime_hooks": [{
                "class": "Lcom/example/UserState;",
                "method": bindable_method.full_signature,
                "strategy": "observe_and_override_state",
                "observe": ["lifecycle_reapply_hook"],
                "recommended_tools": ["inject_runtime_override_layer"],
                "reasons": ["state writes: 2"],
            }],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "real_dispatcher_bindings",
            "resolved_bindings": 1,
            "unsupported_bindings": [],
            "binding_hints": [{"binding_status": "resolved_static_target"}],
            "spec": {
                "buttons": [{
                    "id": "hook_1",
                    "ui_kind": "toggle",
                    "kind": "dispatcher",
                    "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook_1(Landroid/content/Context;Z)V",
                    "persist_on_resume": True,
                    "default_state": False,
                }],
                "overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": '{"title": "Runtime Hook Menu"}',
        },
    )

    result = json.loads(tools_def.plan_runtime_menu_workflow.invoke({
        "focus_hint": "premium",
        "overlay_mode": "overlay_primary",
    }))

    assert result["success"] is True
    assert result["recommended_next_strategy"] == "hybrid_required"
    assert result["recommended_next_tool"] == "inject_runtime_override_layer"
    assert result["tool_chain"][1]["tool"] == "inject_runtime_override_layer"
    assert result["routing_analysis"]["runtime_menu_candidate_count"] == 1
    assert result["routing_analysis"]["runtime_override_candidate_count"] == 1
    assert '"kind": "dispatcher"' in result["recommended_next_args"]["rules_json"]


def test_plan_runtime_menu_workflow_does_not_autobuild_behavior_graph(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())

    observed_auto_build: list[bool] = []

    def fake_ensure_behavior_graph_pack(*, auto_build=True, focus_hint=""):
        observed_auto_build.append(auto_build)
        return None

    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", fake_ensure_behavior_graph_pack)

    result = json.loads(tools_def.plan_runtime_menu_workflow.invoke({
        "focus_hint": "premium",
        "overlay_mode": "overlay_primary",
    }))

    assert result["success"] is True
    assert result["behavior_graph_ready"] is False
    assert result["recommended_next_tool"] == "build_behavior_graph"
    assert observed_auto_build == [False]


def test_draft_runtime_menu_from_hooks_returns_build_step_when_graph_missing(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())

    observed_auto_build: list[bool] = []

    def fake_ensure_behavior_graph_pack(*, auto_build=True, focus_hint=""):
        observed_auto_build.append(auto_build)
        return None

    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", fake_ensure_behavior_graph_pack)

    result = json.loads(tools_def.draft_runtime_menu_from_hooks.invoke({
        "focus_hint": "premium",
        "overlay_mode": "overlay_primary",
    }))

    assert result["success"] is False
    assert result["recommended_next_tool"] == "build_behavior_graph"
    assert observed_auto_build == [False]


def test_draft_runtime_menu_from_hooks_recommends_override_for_provisional_bindings(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path / "apktool", patch_backup_dir=tmp_path / "backups"),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: tmp_path / "outputs" / "behavior_graph.json")
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": "enableVip"}],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "placeholder_dispatchers",
            "resolved_bindings": 0,
            "unsupported_bindings": [{"binding_status": "unknown_without_index"}],
            "binding_hints": [{"binding_status": "unknown_without_index", "success": False}],
            "spec": {
                "buttons": [{
                    "id": "hook_1",
                    "ui_kind": "button",
                    "kind": "dispatcher",
                    "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook_1(Landroid/content/Context;)V",
                }],
                "overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": '{"title": "Runtime Hook Menu"}',
        },
    )

    result = json.loads(tools_def.draft_runtime_menu_from_hooks.invoke({
        "focus_hint": "premium",
        "overlay_mode": "overlay_primary",
    }))

    assert result["success"] is True
    assert result["recommended_next_strategy"] == "runtime_override_good_fit"
    assert result["recommended_next_tool"] == "inject_runtime_override_layer"
    assert result["recommended_next_args"]["reapply_on_resume"] is True


def test_plan_runtime_menu_workflow_spills_large_output_losslessly(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            apktool_dir=tmp_path / "apktool",
            patch_backup_dir=tmp_path / "backups",
            workspace_path=str(tmp_path),
            outputs_dir=outputs_dir,
        ),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: outputs_dir / "behavior_graph.json")
    monkeypatch.setattr(tools_def, "_TOOL_OUTPUT_SPILL_THRESHOLD", 300)
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": f"enableVip{i}"} for i in range(30)],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "real_dispatcher_bindings",
            "resolved_bindings": 1,
            "unsupported_bindings": [],
            "binding_hints": [{"binding_status": "resolved_static_target"}],
            "spec": {
                "buttons": [
                    {
                        "id": f"hook_{i}",
                        "ui_kind": "toggle",
                        "kind": "dispatcher",
                        "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook(Landroid/content/Context;Z)V",
                        "persist_on_resume": True,
                        "default_state": False,
                    }
                    for i in range(30)
                ],
                "overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": json.dumps({"title": "Runtime Hook Menu", "buttons": list(range(200))}, ensure_ascii=False),
        },
    )

    envelope = json.loads(tools_def.plan_runtime_menu_workflow.invoke({"focus_hint": "premium"}))

    assert envelope["tool_output_spilled"] is True
    assert envelope["content_format"] == "json"
    assert Path(envelope["output_file"]).is_file()
    spilled = json.loads(Path(envelope["output_file"]).read_text(encoding="utf-8"))
    assert spilled["success"] is True
    assert spilled["overlay_mode"] == "overlay_primary"


def test_draft_runtime_menu_from_hooks_spills_large_output_losslessly(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            apktool_dir=tmp_path / "apktool",
            patch_backup_dir=tmp_path / "backups",
            workspace_path=str(tmp_path),
            outputs_dir=outputs_dir,
        ),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_ensure_behavior_graph_pack", lambda auto_build=True, focus_hint="": {"ready": True})
    monkeypatch.setattr(tools_def, "_behavior_graph_path", lambda: outputs_dir / "behavior_graph.json")
    monkeypatch.setattr(tools_def, "_TOOL_OUTPUT_SPILL_THRESHOLD", 300)
    monkeypatch.setattr(
        "apk_agent.tools.behavior_engine.plan_runtime_hooks",
        lambda pack, focus_hint="", class_name="", max_results=6: {
            "success": True,
            "focus_hint": focus_hint,
            "class_name": class_name or "Lcom/example/Hooks;",
            "runtime_hooks": [{"class": "Lcom/example/Hooks;", "method": f"enableVip{i}"} for i in range(30)],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.build_runtime_menu_spec_from_hook_plan",
        lambda plan, **kwargs: {
            "success": True,
            "draft_mode": "real_dispatcher_bindings",
            "resolved_bindings": 1,
            "unsupported_bindings": [],
            "binding_hints": [{"binding_status": "resolved_static_target"}],
            "spec": {
                "buttons": [
                    {
                        "id": f"hook_{i}",
                        "ui_kind": "button",
                        "kind": "dispatcher",
                        "method_descriptor": "Lapkagi/menu/RuntimeHookBindings;->hook(Landroid/content/Context;)V",
                    }
                    for i in range(30)
                ],
                "overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
                "start_collapsed": kwargs.get("start_collapsed", True),
                "launcher_label": "HOOK",
            },
            "spec_json": json.dumps({"title": "Runtime Hook Menu", "buttons": list(range(200))}, ensure_ascii=False),
        },
    )

    envelope = json.loads(tools_def.draft_runtime_menu_from_hooks.invoke({"focus_hint": "premium"}))

    assert envelope["tool_output_spilled"] is True
    assert envelope["content_format"] == "json"
    assert Path(envelope["output_file"]).is_file()
    spilled = json.loads(Path(envelope["output_file"]).read_text(encoding="utf-8"))
    assert spilled["success"] is True
    assert spilled["recommended_next_tool"] == "inject_runtime_menu_scaffold"


def test_inject_runtime_menu_scaffold_wrapper_spills_large_output_losslessly(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            apktool_dir=tmp_path / "apktool",
            patch_backup_dir=tmp_path / "backups",
            workspace_path=str(tmp_path),
            outputs_dir=outputs_dir,
        ),
    )
    monkeypatch.setattr(tools_def, "_safe_call", lambda func, tool_name, *args, **kwargs: func())
    monkeypatch.setattr(tools_def, "_patch_journal", [])
    monkeypatch.setattr(tools_def, "_TOOL_OUTPUT_SPILL_THRESHOLD", 300)
    monkeypatch.setattr(
        "apk_agent.tools.runtime_menu.inject_runtime_menu_scaffold",
        lambda *args, **kwargs: {
            "success": True,
            "requested_overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
            "effective_overlay_mode": kwargs.get("overlay_mode", "overlay_primary"),
            "files_modified": [f"file_{i}.smali" for i in range(40)],
            "user_buttons": 25,
            "notes": ["note" * 40 for _ in range(40)],
        },
    )

    envelope = json.loads(tools_def.inject_runtime_menu_scaffold.invoke({
        "spec_json": json.dumps({"title": "Menu", "buttons": [{"label": "A", "kind": "toast", "message": "A"}]}, ensure_ascii=False),
        "overlay_mode": "overlay_primary",
    }))

    assert envelope["tool_output_spilled"] is True
    assert envelope["content_format"] == "json"
    spilled = json.loads(Path(envelope["output_file"]).read_text(encoding="utf-8"))
    assert spilled["success"] is True
    assert spilled["effective_overlay_mode"] == "overlay_primary"


def test_system_prompt_documents_tier_b_overlay_risks() -> None:
    assert "TYPE_APPLICATION_OVERLAY" in SYSTEM_PROMPT
    assert "higher detectability" in SYSTEM_PROMPT
    assert "higher crash risk" in SYSTEM_PROMPT


def test_apktool_build_tool_description_documents_forced_rebuild_syntax() -> None:
    apktool_build_tool = next(tool for tool in ALL_TOOLS if tool.name == "apktool_build")
    description = apktool_build_tool.description or ""

    assert "apktool_build()" in description
    assert "takes NO arguments" in description
    assert "/force build" in description
    assert "--force-all" in description


def test_search_binary_strings_finds_bounded_url_strings(tmp_path) -> None:
    target = tmp_path / "libnative.so"
    target.write_bytes(b"\x00https://old.example/api\x00Java_test_call\x00")

    result = search_binary_strings(target, query="old\\.example", categories=["url"])

    assert result["success"] is True
    assert result["search_mode"] == "file"
    assert result["file_type"] == ".so"
    assert result["matches_returned"] == 1
    assert result["matches"][0]["value"] == "https://old.example/api"
    assert result["matches"][0]["category"] == "url"


def test_search_binary_strings_accepts_directory_targets(tmp_path: Path) -> None:
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    nested = assets_dir / "config.bin"
    nested.write_bytes(b"\x00https://api.example.com/v1/premium\x00token_abc123\x00")
    other_file = assets_dir / "image.png"
    other_file.write_bytes(b"\x89PNG\r\n\x1a\n")

    result = search_binary_strings(assets_dir, query="premium", categories=["url"])

    assert result["success"] is True
    assert result["search_mode"] == "directory"
    assert result["file_type"] == "directory"
    assert result["files_scanned"] == 2
    assert result["matches_returned"] == 1
    assert result["matches"][0]["value"] == "https://api.example.com/v1/premium"
    assert result["matches"][0]["relative_file"] == "config.bin"


def test_search_binary_strings_tool_rebases_stale_absolute_apktool_file_path(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    assets_dir = apktool_dir / "assets"
    outputs_dir = tmp_path / "outputs"
    patch_backup_dir = tmp_path / "backups"
    assets_dir.mkdir(parents=True)
    outputs_dir.mkdir(parents=True)
    patch_backup_dir.mkdir(parents=True)

    target = assets_dir / "index.android.bundle"
    target.write_bytes(b"\x00https://api.example.com/v1/premium\x00")

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=patch_backup_dir,
        jadx_dir=tmp_path / "decompiled" / "jadx_src",
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    stale_path = Path(
        r"C:\Users\Amenallah\Downloads\tst\workspaceHHI\e083bb3272af\decompiled\apktool\assets\index.android.bundle"
    )

    result = json.loads(tools_def.search_binary_strings.invoke({
        "file_path": str(stale_path),
        "query": "premium",
        "categories": "url",
    }))

    assert result["success"] is True
    assert Path(result["path"]) == target
    assert result["matches_returned"] == 1
    assert result["matches"][0]["value"] == "https://api.example.com/v1/premium"


def test_smart_search_rebases_stale_absolute_smali_directory(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    target_dir = apktool_dir / "smali_classes6" / "ai" / "tarteel"
    outputs_dir = tmp_path / "outputs"
    jadx_dir = tmp_path / "decompiled" / "jadx_src"
    target_dir.mkdir(parents=True)
    outputs_dir.mkdir(parents=True)
    jadx_dir.mkdir(parents=True)

    target_file = target_dir / "PremiumState.smali"
    target_file.write_text(
        ".class public Lai/tarteel/PremiumState;\n"
        ".super Ljava/lang/Object;\n"
        ".method public isPremium()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=tmp_path / "backups",
        jadx_dir=jadx_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    stale_dir = Path(
        r"C:\Users\Amenallah\Downloads\tst\workspaceHHI\e083bb3277af\decompiled\apktool\smali_classes6\ai\tarteel"
    )

    result = json.loads(tools_def.smart_search.invoke({
        "query": "isPremium",
        "search_type": "code",
        "directory": str(stale_dir),
        "max_results": 10,
    }))

    assert result["success"] is True
    assert result["files_searched"] == 1
    assert result["files_matched"] == 1
    assert result["total_matches"] == 1
    assert "warning" not in result
    assert str(target_file) in result["results_by_file"]


def test_smart_search_rebases_stale_absolute_apktool_directory(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    smali_dir = apktool_dir / "smali_classes6" / "ai" / "tarteel"
    outputs_dir = tmp_path / "outputs"
    smali_dir.mkdir(parents=True)
    outputs_dir.mkdir(parents=True)

    target = smali_dir / "PremiumGate.smali"
    target.write_text(
        ".class public Lai/tarteel/PremiumGate;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isPremium()Z\n"
        "    const/4 v0, 0x1\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=tmp_path / "backups",
        jadx_dir=tmp_path / "decompiled" / "jadx_src",
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    stale_dir = Path(
        r"C:\Users\Amenallah\Downloads\tst\workspaceHHI\e083bb3277af\decompiled\apktool\smali_classes6\ai\tarteel"
    )

    result = json.loads(tools_def.smart_search.invoke({
        "query": "isPremium",
        "search_type": "code",
        "directory": str(stale_dir),
        "max_results": 30,
    }))

    assert result["success"] is True
    assert result["files_searched"] == 1
    assert result["files_matched"] == 1
    assert result["total_matches"] == 1
    assert "warning" not in result
    assert str(target) in result["results_by_file"]


def test_patch_binary_strings_patches_so_with_padding_and_backup(tmp_path) -> None:
    target = tmp_path / "libnative.so"
    backup = tmp_path / "libnative.so.bak"
    target.write_bytes(b"\x00https://old.example/api\x00Java_test_call\x00")

    result = patch_binary_strings(
        target,
        [{"old_string": "https://old.example/api", "new_string": "https://n.io/api"}],
        backup_path=backup,
    )

    patched = target.read_bytes()

    assert result["success"] is True
    assert result["exact_length_required"] is False
    assert result["patched_operations"] == 1
    assert backup.exists()
    assert b"https://n.io/api" in patched
    assert b"https://old.example/api" not in patched
    assert result["replacements"][0]["mode"] == "null_padded"


def test_patch_binary_strings_requires_equal_length_for_dex(tmp_path) -> None:
    target = tmp_path / "classes.dex"
    backup = tmp_path / "classes.dex.bak"
    target.write_bytes(b"dex\n035\x00com.old.Api\x00")

    success = patch_binary_strings(
        target,
        [{"old_string": "com.old.Api", "new_string": "com.new.Api"}],
        backup_path=backup,
    )

    assert success["success"] is True
    assert success["exact_length_required"] is True
    assert b"com.new.Api" in target.read_bytes()
    assert backup.exists()

    failure = patch_binary_strings(
        target,
        [{"old_string": "com.new.Api", "new_string": "short"}],
        backup_path=backup,
    )

    assert failure["success"] is False
    assert failure["exact_length_required"] is True
    assert "identical UTF-8 byte length" in failure["replacements"][0]["error"]


def test_search_binary_strings_rejects_keystore_artifacts(tmp_path: Path) -> None:
    target = tmp_path / "debug.keystore"
    target.write_bytes(b"keystore-data-not-elf")

    result = search_binary_strings(target, query="key")

    assert result["success"] is False
    assert result["file_type"] == ".keystore"
    assert "keystore/certificate/private-key artifact" in result["error"]


def test_patch_binary_strings_rejects_keystore_artifacts(tmp_path: Path) -> None:
    target = tmp_path / "debug.keystore"
    target.write_bytes(b"keystore-data-not-elf")

    result = patch_binary_strings(
        target,
        [{"old_string": "key", "new_string": "k"}],
        backup_path=tmp_path / "debug.keystore.bak",
    )

    assert result["success"] is False
    assert result["file_type"] == ".keystore"
    assert "keystore/certificate/private-key artifact" in result["error"]


def test_patch_binary_hex_tool_rejects_keystore_artifacts(monkeypatch, tmp_path: Path) -> None:
    target = tmp_path / "debug.keystore"
    target.write_bytes(b"keystore-data-not-elf")

    monkeypatch.setattr(tools_def, "_safe_call", lambda func, *args, **kwargs: func())
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(
            workspace_path=str(tmp_path),
            apktool_dir=tmp_path,
            patch_backup_dir=tmp_path / "backups",
        ),
    )

    result = json.loads(tools_def.patch_binary_hex.invoke({
        "file_path": str(target),
        "search_hex": "6b6579",
        "replace_hex": "6b0000",
    }))

    assert result["success"] is False
    assert result["file_type"] == ".keystore"
    assert "keystore/certificate/private-key artifact" in result["error"]


def test_save_smali_index_degrades_gracefully_on_memory_error(monkeypatch, tmp_path: Path) -> None:
    target = tmp_path / "smali_index.pickle"

    def _boom(*args, **kwargs):
        raise MemoryError("out of memory")

    monkeypatch.setattr(smali_ir.pickle, "dump", _boom)

    result = smali_ir.save_index(smali_ir.SmaliIndex(), target)

    assert result["success"] is False
    assert result["error_type"] == "MemoryError"
    assert target.exists() is False


def test_load_smali_index_ignores_corrupt_pickle(tmp_path: Path) -> None:
    target = tmp_path / "smali_index.pickle"
    target.write_bytes(b"not-a-valid-pickle")

    assert smali_ir.load_index(target) is None


def test_large_tool_output_is_spilled_losslessly(tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    project = SimpleNamespace(workspace_path=str(tmp_path), outputs_dir=outputs_dir)
    tools_def.set_tool_context(SimpleNamespace(), project)

    raw = json.dumps({"success": True, "items": list(range(10000))}, ensure_ascii=False)
    materialized = tools_def._materialize_tool_output("demo_tool", raw)
    envelope = json.loads(materialized)

    assert envelope["tool_output_spilled"] is True
    assert envelope["content_format"] == "json"
    assert "important_preview" in envelope
    assert "read_file(output_file" in envelope["recovery_hint"]
    assert "outputs/tool_payloads" in envelope["recovery_hint"]
    assert Path(envelope["output_file"]).read_text(encoding="utf-8") == raw


def test_tools_postprocess_uses_spilled_preview_without_loading_full_output(tmp_path: Path) -> None:
    payload_file = tmp_path / "missing_unified_scan.json"
    spilled = json.dumps({
        "tool_output_spilled": True,
        "output_file": str(payload_file),
        "success": True,
        "important_preview": {
            "findings": [{
                "id": "f-1",
                "rule_id": "rule-1",
                "severity": "high",
                "category": "crypto",
                "title": "Hardcoded key",
                "cwe": "CWE-321",
                "class": "Lcom/example/Sec;",
                "method": "check()V",
                "exploitability": "easy",
                "confidence_score": 0.9,
                "risk_score": 0.8,
                "evidence_strength": "strong",
                "validation_state": "pending",
                "threat_level": "basic",
                "auto_patchable": False,
            }],
        },
    }, ensure_ascii=False)

    state = cast(AgentState, {
        "messages": [
            AIMessage(content="calling tools"),
            ToolMessage(name="unified_scan", tool_call_id="call-1", content=spilled),
        ],
        "tool_history": [],
        "patch_registry": [],
        "findings": [],
        "patch_results": [],
    })

    updates = tools_postprocess(state)

    assert updates["findings"][0]["id"] == "f-1"
    assert updates["findings"][0]["rule_id"] == "rule-1"
    assert updates["tool_history"][0]["success"] is True


def test_rename_package_identity_rewrites_conflicting_manifest_identity(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    apktool_dir.mkdir()
    manifest = apktool_dir / "AndroidManifest.xml"
    manifest.write_text(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"\n"
        "    package=\"tn.mobipost\"\n"
        "    android:sharedUserId=\"tn.mobipost.uid\">\n"
        "    <permission android:name=\"tn.mobipost.permission.C2D_MESSAGE\" />\n"
        "    <uses-permission android:name=\"tn.mobipost.permission.C2D_MESSAGE\" />\n"
        "    <application\n"
        "        android:name=\".App\"\n"
        "        android:backupAgent=\".Agent\"\n"
        "        android:taskAffinity=\"tn.mobipost\">\n"
        "        <activity android:name=\".MainActivity\" />\n"
        "        <service android:name=\"SyncService\" android:process=\"tn.mobipost:remote\" />\n"
        "        <provider\n"
        "            android:name=\"androidx.core.content.FileProvider\"\n"
        "            android:authorities=\"tn.mobipost.fileprovider;tn.mobipost.startup\"\n"
        "            android:permission=\"tn.mobipost.permission.PROVIDER\" />\n"
        "        <activity-alias\n"
        "            android:name=\".Alias\"\n"
        "            android:targetActivity=\".MainActivity\" />\n"
        "    </application>\n"
        "</manifest>\n",
        encoding="utf-8",
    )

    result = rename_manifest_package_identity(apktool_dir, "tn.mobipost.mod")
    updated = manifest.read_text(encoding="utf-8")

    assert result["success"] is True
    assert result["old_package"] == "tn.mobipost"
    assert result["new_package"] == "tn.mobipost.mod"
    assert "package=\"tn.mobipost.mod\"" in updated
    assert "android:sharedUserId=\"tn.mobipost.mod.uid\"" in updated
    assert "android:name=\"tn.mobipost.App\"" in updated
    assert "android:backupAgent=\"tn.mobipost.Agent\"" in updated
    assert "android:name=\"tn.mobipost.MainActivity\"" in updated
    assert "android:name=\"tn.mobipost.SyncService\"" in updated
    assert "android:targetActivity=\"tn.mobipost.MainActivity\"" in updated
    assert "android:taskAffinity=\"tn.mobipost.mod\"" in updated
    assert "android:process=\"tn.mobipost.mod:remote\"" in updated
    assert "android:authorities=\"tn.mobipost.mod.fileprovider;tn.mobipost.mod.startup\"" in updated
    assert "tn.mobipost.mod.permission.C2D_MESSAGE" in updated
    assert "tn.mobipost.permission.C2D_MESSAGE" not in updated


def test_system_prompt_documents_spilled_output_recovery() -> None:
    assert "tool_output_spilled=true" in SYSTEM_PROMPT
    assert "read_file(output_file, start_line, end_line)" in SYSTEM_PROMPT
    assert "outputs/tool_payloads" in SYSTEM_PROMPT
    assert "update_scratchpad()" in SYSTEM_PROMPT


def test_system_prompt_mentions_behavior_graph_stack() -> None:
    assert "build_behavior_graph" in SYSTEM_PROMPT
    assert "locate_feature_controls" in SYSTEM_PROMPT
    assert "recover_state_transitions" in SYSTEM_PROMPT
    assert "query_behavior_graph" in SYSTEM_PROMPT
    assert "map_security_surfaces" in SYSTEM_PROMPT
    assert "plan_runtime_hooks" in SYSTEM_PROMPT
    assert "analyze_network_behavior" in SYSTEM_PROMPT
    assert "recover_semantic_symbols" in SYSTEM_PROMPT


def test_system_prompt_mentions_source_of_truth_uncertainty_and_routes() -> None:
    assert "build_source_of_truth_pack" in SYSTEM_PROMPT
    assert "query_source_of_truth" in SYSTEM_PROMPT
    assert "classification_confidence" in SYSTEM_PROMPT
    assert "counter_signals" in SYSTEM_PROMPT
    assert "propagation depth" in SYSTEM_PROMPT.lower()
    assert "interception options" in SYSTEM_PROMPT.lower()
    assert "soft prior" in SYSTEM_PROMPT.lower()


def test_system_prompt_demands_authority_checks_after_major_decisions() -> None:
    assert "AUTHORITY CHECK AFTER EVERY MAJOR DECISION" in SYSTEM_PROMPT
    assert "true state authority" in SYSTEM_PROMPT
    assert "bridge, mirror, wrapper, mapper, projection, or cache" in SYSTEM_PROMPT
    assert "What result would falsify my current belief" in SYSTEM_PROMPT


def test_system_prompt_treats_framework_routes_as_packaging_not_success() -> None:
    assert "framework-managed bundle/runtime layer" in SYSTEM_PROMPT
    assert "packaging success only" in SYSTEM_PROMPT
    assert "bundle-side selectors" in SYSTEM_PROMPT


def test_system_prompt_mentions_runtime_menu_stack() -> None:
    assert "plan_runtime_menu_workflow" in SYSTEM_PROMPT
    assert "draft_runtime_menu_from_hooks" in SYSTEM_PROMPT
    assert "inject_runtime_menu_scaffold" in SYSTEM_PROMPT
    assert "configure_runtime_menu_manifest" in SYSTEM_PROMPT
    assert "step-by-step" in SYSTEM_PROMPT
    assert "manual runtime menu" in SYSTEM_PROMPT
    assert "dispatcher" in SYSTEM_PROMPT


def test_system_prompt_mentions_dart_aot_stack() -> None:
    assert "analyze_dart_aot" in SYSTEM_PROMPT
    assert "build_dart_aot_index" in SYSTEM_PROMPT
    assert "locate_dart_aot_candidates" in SYSTEM_PROMPT
    assert "libapp.so" in SYSTEM_PROMPT


def test_system_prompt_mentions_dex_64k_overflow_guidance() -> None:
    assert "DexIndexOverflow" in SYSTEM_PROMPT
    assert "Too many method references" in SYSTEM_PROMPT
    assert "64K method-reference ceiling" in SYSTEM_PROMPT
    assert "avoid optional runtime-menu scaffolding" in SYSTEM_PROMPT


def test_sign_apk_fails_if_apksigner_verify_fails(monkeypatch, tmp_path: Path) -> None:
    unsigned_apk = tmp_path / "unsigned.apk"
    output_apk = tmp_path / "signed.apk"
    keystore = tmp_path / "debug.keystore"
    unsigned_apk.write_bytes(b"apk")
    keystore.write_bytes(b"keystore")

    calls: list[list[str]] = []

    def fake_run_tool_command(cmd, **kwargs):
        calls.append(list(cmd))
        if len(cmd) > 1 and cmd[1] == "sign":
            output_apk.write_bytes(b"signed")
            return ToolResult(
                success=True,
                exit_code=0,
                stdout="signed",
                stderr="",
                command=" ".join(cmd),
            )
        return ToolResult(
            success=False,
            exit_code=1,
            stdout="",
            stderr="DOES NOT VERIFY",
            command=" ".join(cmd),
        )

    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake_run_tool_command)

    result = sign_with_apksigner(
        signer_bin="apksigner",
        unsigned_apk=unsigned_apk,
        output_apk=output_apk,
        keystore_path=keystore,
    )

    assert result.success is False
    assert output_apk.exists() is False
    assert any(len(cmd) > 1 and cmd[1] == "verify" for cmd in calls)
    assert "Signature verification failed" in result.stderr


def test_sign_apk_records_verified_signature_schemes(monkeypatch, tmp_path: Path) -> None:
    unsigned_apk = tmp_path / "unsigned.apk"
    output_apk = tmp_path / "signed.apk"
    keystore = tmp_path / "debug.keystore"
    unsigned_apk.write_bytes(b"apk")
    keystore.write_bytes(b"keystore")

    def fake_run_tool_command(cmd, **kwargs):
        if len(cmd) > 1 and cmd[1] == "sign":
            output_apk.write_bytes(b"signed")
            return ToolResult(
                success=True,
                exit_code=0,
                stdout="signed",
                stderr="",
                command=" ".join(cmd),
            )
        return ToolResult(
            success=True,
            exit_code=0,
            stdout=(
                "Verified using v1 scheme (JAR signing): true\n"
                "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "Verified using v3 scheme (APK Signature Scheme v3): true\n"
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): false\n"
            ),
            stderr="",
            command=" ".join(cmd),
        )

    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake_run_tool_command)

    result = sign_with_apksigner(
        signer_bin="apksigner",
        unsigned_apk=unsigned_apk,
        output_apk=output_apk,
        keystore_path=keystore,
    )

    assert result.success is True
    assert result.artifacts["signature_schemes"] == "v1,v2,v3"
    assert result.artifacts["signature_scheme_details"] == {
        "v1": True,
        "v2": True,
        "v3": True,
        "v3.1": False,
    }



def test_sign_apk_accepts_modern_signatures_when_v1_is_missing(monkeypatch, tmp_path: Path) -> None:
    unsigned_apk = tmp_path / "unsigned.apk"
    output_apk = tmp_path / "signed.apk"
    keystore = tmp_path / "debug.keystore"
    unsigned_apk.write_bytes(b"apk")
    keystore.write_bytes(b"keystore")

    def fake_run_tool_command(cmd, **kwargs):
        if len(cmd) > 1 and cmd[1] == "sign":
            output_apk.write_bytes(b"signed")
            return ToolResult(
                success=True,
                exit_code=0,
                stdout="signed",
                stderr="",
                command=" ".join(cmd),
            )
        return ToolResult(
            success=True,
            exit_code=0,
            stdout=(
                "Verified using v1 scheme (JAR signing): false\n"
                "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "Verified using v3 scheme (APK Signature Scheme v3): true\n"
            ),
            stderr="",
            command=" ".join(cmd),
        )

    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake_run_tool_command)

    result = sign_with_apksigner(
        signer_bin="apksigner",
        unsigned_apk=unsigned_apk,
        output_apk=output_apk,
        keystore_path=keystore,
    )

    assert result.success is True
    assert output_apk.exists() is True
    assert result.artifacts["signature_verified"] is True
    assert result.artifacts["signature_schemes"] == "v2,v3"
    assert "v1/JAR signing" in result.artifacts["signature_compatibility_warning"]


def test_sign_apk_verifies_jarsigner_output_with_apksigner_when_available(monkeypatch, tmp_path: Path) -> None:
    unsigned_apk = tmp_path / "unsigned.apk"
    output_apk = tmp_path / "signed.apk"
    keystore = tmp_path / "debug.keystore"
    unsigned_apk.write_bytes(b"apk")
    keystore.write_bytes(b"keystore")

    calls: list[list[str]] = []

    def fake_run_tool_command(cmd, **kwargs):
        cmd = [str(part) for part in cmd]
        calls.append(cmd)
        if cmd[0] == "jarsigner" and "-verify" not in cmd:
            return ToolResult(
                success=True,
                exit_code=0,
                stdout="signed",
                stderr="",
                command=" ".join(cmd),
            )
        if cmd[0] == "apksigner" and len(cmd) > 1 and cmd[1] == "verify":
            return ToolResult(
                success=True,
                exit_code=0,
                stdout=(
                    "Verified using v1 scheme (JAR signing): true\n"
                    "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                ),
                stderr="",
                command=" ".join(cmd),
            )
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(shutil, "copy2", lambda src, dst: Path(dst).write_bytes(Path(src).read_bytes()))
    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake_run_tool_command)

    result = sign_with_apksigner(
        signer_bin="jarsigner",
        unsigned_apk=unsigned_apk,
        output_apk=output_apk,
        keystore_path=keystore,
        verify_bin="apksigner",
    )

    assert result.success is True
    assert result.artifacts["signature_verified"] is True
    assert any(cmd[0] == "apksigner" and cmd[1] == "verify" for cmd in calls)


def test_sign_apk_regenerates_corrupt_default_debug_keystore(monkeypatch, tmp_path: Path) -> None:
    unsigned_apk = tmp_path / "unsigned.apk"
    output_apk = tmp_path / "signed.apk"
    keystore = tmp_path / "debug.keystore"
    corrupt_backup = tmp_path / "debug.keystore.corrupt"
    unsigned_apk.write_bytes(b"apk")
    keystore.write_bytes(b"corrupt")

    def fake_subprocess_run(cmd, capture_output=False, text=False, timeout=None, check=False):
        cmd = list(cmd)
        if "-list" in cmd:
            current_bytes = keystore.read_bytes() if keystore.exists() else b""
            if current_bytes == b"valid-keystore":
                return SimpleNamespace(returncode=0, stdout="Alias name: androiddebugkey", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="Keystore was tampered with, or password was incorrect")

        if "-genkeypair" in cmd:
            keystore.write_bytes(b"valid-keystore")
            return SimpleNamespace(returncode=0, stdout="generated", stderr="")

        raise AssertionError(f"Unexpected subprocess command: {cmd}")

    def fake_run_tool_command(cmd, **kwargs):
        if len(cmd) > 1 and cmd[1] == "sign":
            output_apk.write_bytes(b"signed")
            return ToolResult(
                success=True,
                exit_code=0,
                stdout="signed",
                stderr="",
                command=" ".join(cmd),
            )
        return ToolResult(
            success=True,
            exit_code=0,
            stdout=(
                "Verified using v1 scheme (JAR signing): true\n"
                "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "Verified using v3 scheme (APK Signature Scheme v3): true\n"
            ),
            stderr="",
            command=" ".join(cmd),
        )

    monkeypatch.setattr(signer_tool.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake_run_tool_command)

    result = sign_with_apksigner(
        signer_bin="apksigner",
        unsigned_apk=unsigned_apk,
        output_apk=output_apk,
    )

    assert result.success is True
    assert keystore.read_bytes() == b"valid-keystore"
    assert corrupt_backup.read_bytes() == b"corrupt"
    assert result.artifacts["signed_apk"] == str(output_apk)


def test_apktool_build_runs_with_advisory_when_prebuild_validation_warns(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    monkeypatch.setattr(
        "apk_agent.tools.validation_pipeline.run_patch_validation_pipeline",
        lambda **kwargs: {
            "syntax": {"invalid_smali_count": 2},
            "prebuild_mode": "syntax_only",
            "patched_files_count": 3,
            "plan_consistency_score": 70,
            "coverage_gaps": [],
            "missing_followups": [],
            "unsafe_overlaps": [],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.apktool.build",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="built",
            stderr="",
            command="apktool b",
        ),
    )
    monkeypatch.setattr("apk_agent.agent.tools_def._pre_build_patch_check", lambda: [])
    monkeypatch.setattr("apk_agent.agent.tools_def._post_build_patch_check", lambda: [])

    result = tools_def.apktool_build.invoke({})

    assert "Pre-build syntax validation failed" not in result
    assert "built" in result
    assert "advisory warnings" in result.lower()
    assert "invalid smali was detected" in result.lower()


def test_apktool_build_ignores_removed_health_check_signal(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    monkeypatch.setattr(
        "apk_agent.tools.validation_pipeline.run_patch_validation_pipeline",
        lambda **kwargs: {
            "syntax": {"invalid_smali_count": 0},
            "health": {"build_safe": False, "health_score": 0},
            "prebuild_mode": "syntax_only",
            "patched_files_count": 1,
        },
    )

    monkeypatch.setattr(
        "apk_agent.agent.tools_def._pre_build_patch_check",
        lambda: [],
    )
    monkeypatch.setattr(
        "apk_agent.agent.tools_def._post_build_patch_check",
        lambda: [],
    )
    monkeypatch.setattr(
        "apk_agent.tools.apktool.build",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="built",
            stderr="",
            command="apktool b",
        ),
    )

    result = tools_def.apktool_build.invoke({})

    assert "Pre-build syntax validation failed" not in result
    assert "mode=syntax_only" in result
    assert "invalid_smali=0" in result


def test_apktool_build_runs_with_plan_consistency_advisory(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    outputs_dir = tmp_path / "outputs"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    apktool_dir.mkdir(parents=True, exist_ok=True)
    outputs_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    monkeypatch.setattr(
        "apk_agent.tools.validation_pipeline.run_patch_validation_pipeline",
        lambda **kwargs: {
            "syntax": {"invalid_smali_count": 0},
            "prebuild_mode": "syntax_only",
            "patched_files_count": 2,
            "plan_consistency_score": 60,
            "coverage_gaps": ["Task plan item still pending: Validate runtime re-entry"],
            "missing_followups": [
                "Gate-oriented patches were recorded without any response/state-boundary or runtime override companion patch."
            ],
            "unsafe_overlaps": [],
        },
    )

    monkeypatch.setattr(
        "apk_agent.tools.apktool.build",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="built",
            stderr="",
            command="apktool b",
        ),
    )
    monkeypatch.setattr("apk_agent.agent.tools_def._pre_build_patch_check", lambda: [])
    monkeypatch.setattr("apk_agent.agent.tools_def._post_build_patch_check", lambda: [])

    result = tools_def.apktool_build.invoke({})

    assert "Pre-build plan validation failed" not in result
    assert "built" in result
    assert "plan_consistency_score=60" in result
    assert "missing followups" in result.lower()
    assert "task-plan coverage gaps remain" in result.lower()


def test_validation_pipeline_ignores_restored_flattened_backup_files(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    smali_dir = apktool_dir / "smali_classes3" / "com" / "example"
    smali_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    manifest = apktool_dir / "AndroidManifest.xml"
    manifest.write_text(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"com.example\" />\n",
        encoding="utf-8",
    )

    smali_file = smali_dir / "Guard.smali"
    original = (
        ".class public Lcom/example/Guard;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isAllowed()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n"
    )
    smali_file.write_text(original, encoding="utf-8")
    (backup_dir / "smali_classes3_com_example_Guard.smali").write_text(original, encoding="utf-8")

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "target_file": "smali_classes3/com/example/Guard.smali",
                "tool": "apply_smali_patch",
            }
        ],
    )

    assert result["patched_files_count"] == 0
    assert result["patched_files"] == []
    assert any("No patched files were detected" in step for step in result["next_actions"])


def test_validation_pipeline_is_syntax_only_even_with_unpatched_manifest_errors(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    smali_dir = apktool_dir / "smali_classes2" / "com" / "example"
    smali_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    manifest = apktool_dir / "AndroidManifest.xml"
    manifest.write_text(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"com.example\"><application><broken></manifest>\n",
        encoding="utf-8",
    )

    smali_file = smali_dir / "Guard.smali"
    original = (
        ".class public Lcom/example/Guard;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isAllowed()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n"
    )
    patched = original.replace("0x0", "0x1", 1)
    smali_file.write_text(patched, encoding="utf-8")
    (backup_dir / "smali_classes2_com_example_Guard.smali").write_text(original, encoding="utf-8")

    result = run_patch_validation_pipeline(
        project_root=tmp_path,
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        patch_journal=[
            {
                "target_file": "smali_classes2/com/example/Guard.smali",
                "tool": "batch_patch_methods",
            }
        ],
    )

    assert result["patched_files_count"] == 1
    assert result["prebuild_mode"] == "syntax_only"
    assert "health" not in result
    assert any("syntax looks clean" in step.lower() for step in result["next_actions"])


def test_restore_smali_backup_supports_legacy_flattened_backup_names(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    diffs_dir = tmp_path / "patches" / "applied" / "diffs"
    target = apktool_dir / "smali_classes3" / "com" / "scottyab" / "rootbeer" / "RootBeer.smali"
    target.parent.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    diffs_dir.mkdir(parents=True, exist_ok=True)

    original = ".class public Lcom/scottyab/rootbeer/RootBeer;\n.super Ljava/lang/Object;\n"
    broken = original + "# broken patch\n"
    target.write_text(broken, encoding="utf-8")
    (backup_dir / "smali_classes3_com_scottyab_rootbeer_RootBeer.smali").write_text(original, encoding="utf-8")

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).restore_backup("smali_classes3/com/scottyab/rootbeer/RootBeer.smali")

    assert result["success"] is True
    assert target.read_text(encoding="utf-8") == original


def test_restore_smali_backup_resolves_canonical_backup_from_bare_smali_path(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    diffs_dir = tmp_path / "patches" / "applied" / "diffs"
    target = apktool_dir / "smali_classes3" / "com" / "revenuecat" / "purchases" / "react" / "RNPurchasesModule.smali"
    target.parent.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    diffs_dir.mkdir(parents=True, exist_ok=True)

    original = ".class public Lcom/revenuecat/purchases/react/RNPurchasesModule;\n.super Ljava/lang/Object;\n"
    broken = original + "# broken patch\n"
    target.write_text(broken, encoding="utf-8")

    canonical_backup = backup_dir / "smali_classes3" / "com" / "revenuecat" / "purchases" / "react" / "RNPurchasesModule.smali"
    canonical_backup.parent.mkdir(parents=True, exist_ok=True)
    canonical_backup.write_text(original, encoding="utf-8")

    result = PatchEngine(
        apktool_dir=apktool_dir,
        backup_dir=backup_dir,
        diffs_dir=diffs_dir,
    ).restore_backup("com/revenuecat/purchases/react/RNPurchasesModule.smali")

    assert result["success"] is True
    assert target.read_text(encoding="utf-8") == original
    assert result["backup_source"].replace("\\", "/").endswith(
        "smali_classes3/com/revenuecat/purchases/react/RNPurchasesModule.smali"
    )
def test_apk_health_check_is_not_exposed_as_agent_tool() -> None:
    assert "apk_health_check" not in {tool.name for tool in tools_def.ALL_TOOLS}


def test_sign_apk_refuses_when_auto_zipalign_fails(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    apktool_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    unsigned = outputs_dir / "patched-unsigned.apk"
    unsigned.write_bytes(b"unsigned")

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    monkeypatch.setattr(
        "apk_agent.tools.zipalign.zipalign",
        lambda **kwargs: ToolResult(
            success=False,
            exit_code=1,
            stdout="",
            stderr="zipalign failed",
            command="zipalign",
        ),
    )

    def fail_sign(*args, **kwargs):
        raise AssertionError("sign_apk should not run when zipalign fails")

    monkeypatch.setattr("apk_agent.tools.signer.sign_apk", fail_sign)

    result = tools_def.sign_apk.invoke({})

    assert "Zipalign failed. Refusing to sign an unaligned APK" in result
    assert "zipalign failed" in result


def test_sign_apk_refuses_when_final_installability_checks_fail(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    apktool_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    unsigned = outputs_dir / "patched-unsigned.apk"
    aligned = outputs_dir / "patched-aligned.apk"
    signed = outputs_dir / "patched-signed.apk"
    unsigned.write_bytes(b"unsigned")

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    def fake_zipalign(**kwargs):
        aligned.write_bytes(b"aligned")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="aligned",
            stderr="",
            command="zipalign",
            artifacts={"aligned_apk": str(aligned)},
        )

    monkeypatch.setattr("apk_agent.tools.zipalign.zipalign", fake_zipalign)
    monkeypatch.setattr(
        "apk_agent.tools.zipalign.verify_alignment",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="verified",
            stderr="",
            command="zipalign -c",
        ),
    )

    def fake_sign(**kwargs):
        aligned.write_bytes(b"aligned")
        signed.write_bytes(b"signed")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="signed",
            stderr="",
            command="apksigner sign",
            artifacts={"signed_apk": str(signed)},
        )

    monkeypatch.setattr("apk_agent.tools.signer.sign_apk", fake_sign)
    monkeypatch.setattr("apk_agent.workspace.validate_apk", lambda *args, **kwargs: ["APK missing classes.dex"])
    monkeypatch.setattr(
        "apk_agent.tools.cert_analyzer.analyze_certificate",
        lambda *args, **kwargs: {"signing_files": ["META-INF/CERT.RSA"], "signature_scheme": "v2"},
    )

    result = tools_def.sign_apk.invoke({})

    assert "Final signed APK failed installability checks" in result
    assert "certificate analysis" in result


def test_sign_apk_reports_verified_signature_schemes(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    apktool_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    unsigned = outputs_dir / "patched-unsigned.apk"
    aligned = outputs_dir / "patched-aligned.apk"
    signed = outputs_dir / "patched-signed.apk"
    unsigned.write_bytes(b"unsigned")

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    def fake_zipalign(**kwargs):
        aligned.write_bytes(b"aligned")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="aligned",
            stderr="",
            command="zipalign",
            artifacts={"aligned_apk": str(aligned)},
        )

    monkeypatch.setattr("apk_agent.tools.zipalign.zipalign", fake_zipalign)
    monkeypatch.setattr(
        "apk_agent.tools.zipalign.verify_alignment",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="verified",
            stderr="",
            command="zipalign -c",
        ),
    )

    def fake_sign(**kwargs):
        aligned.write_bytes(b"aligned")
        signed.write_bytes(b"signed")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="signed",
            stderr="",
            command="apksigner sign",
            artifacts={
                "signed_apk": str(signed),
                "signature_verified": True,
                "signature_schemes": "v1,v2,v3",
                "signature_scheme_details": {"v1": True, "v2": True, "v3": True},
            },
        )

    monkeypatch.setattr("apk_agent.tools.signer.sign_apk", fake_sign)
    monkeypatch.setattr("apk_agent.workspace.validate_apk", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        "apk_agent.tools.cert_analyzer.analyze_certificate",
        lambda *args, **kwargs: {
            "success": True,
            "signing_files": ["META-INF/CERT.RSA", "META-INF/CERT.SF", "META-INF/MANIFEST.MF"],
            "signature_scheme": "v1 (JAR signing)",
        },
    )

    result = tools_def.sign_apk.invoke({})

    assert "Final signed APK failed installability checks" not in result
    assert '"signature_scheme": "v1,v2,v3"' in result
    assert '"signature_scheme_source": "apksigner verify"' in result


def test_sign_apk_accepts_modern_signatures_without_v1_at_wrapper_level(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    apktool_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    unsigned = outputs_dir / "patched-unsigned.apk"
    aligned = outputs_dir / "patched-aligned.apk"
    signed = outputs_dir / "patched-signed.apk"
    unsigned.write_bytes(b"unsigned")

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    def fake_zipalign(**kwargs):
        aligned.write_bytes(b"aligned")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="aligned",
            stderr="",
            command="zipalign",
            artifacts={"aligned_apk": str(aligned)},
        )

    monkeypatch.setattr(
        "apk_agent.tools.zipalign.zipalign",
        fake_zipalign,
    )
    monkeypatch.setattr(
        "apk_agent.tools.zipalign.verify_alignment",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="verified",
            stderr="",
            command="zipalign -c",
        ),
    )

    def fake_sign(**kwargs):
        aligned.write_bytes(b"aligned")
        signed.write_bytes(b"signed")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="signed",
            stderr="",
            command="apksigner sign",
            artifacts={
                "signed_apk": str(signed),
                "signature_verified": True,
                "signature_schemes": "v2,v3",
                "signature_scheme_details": {"v1": False, "v2": True, "v3": True},
                "signature_compatibility_warning": "Modern signature schemes were verified without v1/JAR signing.",
            },
        )

    monkeypatch.setattr("apk_agent.tools.signer.sign_apk", fake_sign)
    monkeypatch.setattr("apk_agent.workspace.validate_apk", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        "apk_agent.tools.cert_analyzer.analyze_certificate",
        lambda *args, **kwargs: {
            "success": True,
            "signing_files": [],
            "signature_scheme": "unknown",
        },
    )

    result = tools_def.sign_apk.invoke({})

    assert "Final signed APK failed installability checks" not in result
    assert '"signature_schemes": "v2,v3"' in result
    assert '"signature_compatibility_warning"' in result


def test_sign_apk_reports_manual_sign_fallback_when_signer_fails(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    apktool_dir = tmp_path / "decompiled" / "apktool"
    backup_dir = tmp_path / "patches" / "applied" / "backup"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    apktool_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    unsigned = outputs_dir / "patched-unsigned.apk"
    aligned = outputs_dir / "patched-aligned.apk"
    unsigned.write_bytes(b"unsigned")

    config = SimpleNamespace(
        get_tool_path=lambda name: name,
        max_apk_size_mb=200,
        keystore=SimpleNamespace(path="", password="android", key_alias="androiddebugkey", key_password="android"),
    )
    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        outputs_dir=outputs_dir,
        apktool_dir=apktool_dir,
        patch_backup_dir=backup_dir,
    )
    tools_def.set_tool_context(config, project)

    def fake_zipalign(**kwargs):
        aligned.write_bytes(b"aligned")
        return ToolResult(
            success=True,
            exit_code=0,
            stdout="aligned",
            stderr="",
            command="zipalign",
            artifacts={"aligned_apk": str(aligned)},
        )

    monkeypatch.setattr("apk_agent.tools.zipalign.zipalign", fake_zipalign)
    monkeypatch.setattr(
        "apk_agent.tools.zipalign.verify_alignment",
        lambda **kwargs: ToolResult(
            success=True,
            exit_code=0,
            stdout="verified",
            stderr="",
            command="zipalign -c",
        ),
    )
    monkeypatch.setattr(
        "apk_agent.tools.signer.sign_apk",
        lambda **kwargs: ToolResult(
            success=False,
            exit_code=1,
            stdout="",
            stderr="signature verification failed",
            command="apksigner sign",
        ),
    )

    result = tools_def.sign_apk.invoke({})

    assert "manual signing fallback" in result.lower()
    assert "patched-aligned.apk" in result


def test_system_prompt_mentions_manual_signing_handoff() -> None:
    assert "manual signing" in SYSTEM_PROMPT.lower()
    assert "one focused retry" in SYSTEM_PROMPT.lower()


def test_find_enforcement_surfaces_prioritizes_app_owned_root_causes() -> None:
    index = smali_ir.SmaliIndex()

    gate_method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/example/premium/PremiumGate;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/example/premium/PremiumState;->premium:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        api_calls=[],
        string_constants=["premium subscription required"],
        category="general",
    )
    revalidation_method = smali_ir.SmaliMethod(
        name="applySubscriptionState",
        signature="applySubscriptionState(Ljava/lang/String;)V",
        full_signature="Lcom/example/premium/PremiumState;->applySubscriptionState(Ljava/lang/String;)V",
        return_type="V",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iput-boolean",
                is_field_access=True,
                target_field="Lcom/example/premium/PremiumState;->premium:Z",
            ),
        ],
        api_calls=[
            "Lcom/android/billingclient/api/BillingClient;->queryPurchasesAsync",
            "Lcom/google/gson/Gson;->fromJson",
        ],
        string_constants=["subscription_status", "premium"],
        category="network",
    )
    sdk_method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/google/android/play/billing/PremiumGate;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/google/android/play/billing/PremiumGate;->premium:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        api_calls=["Lcom/android/billingclient/api/BillingClient;->queryPurchasesAsync"],
        string_constants=["premium subscription required"],
        category="general",
    )

    index.classes["Lcom/example/premium/PremiumGate;"] = smali_ir.SmaliClass(
        name="Lcom/example/premium/PremiumGate;",
        file_path="smali/com/example/premium/PremiumGate.smali",
        methods=[gate_method],
    )
    index.classes["Lcom/example/premium/PremiumState;"] = smali_ir.SmaliClass(
        name="Lcom/example/premium/PremiumState;",
        file_path="smali/com/example/premium/PremiumState.smali",
        methods=[revalidation_method],
    )
    index.classes["Lcom/google/android/play/billing/PremiumGate;"] = smali_ir.SmaliClass(
        name="Lcom/google/android/play/billing/PremiumGate;",
        file_path="smali/com/google/android/play/billing/PremiumGate.smali",
        methods=[sdk_method],
    )
    index.methods[gate_method.full_signature] = gate_method
    index.methods[revalidation_method.full_signature] = revalidation_method
    index.methods[sdk_method.full_signature] = sdk_method

    result = find_enforcement_surfaces(index, "premium subscription", max_results=5)

    assert result["success"] is True
    assert result["role_summary"]["gate_method"] >= 1
    assert result["role_summary"]["revalidation_boundary"] >= 1
    assert result["surfaces"][0]["third_party_path"] is False
    assert result["surfaces"][0]["surface_role"] in {"gate_method", "revalidation_boundary"}

    app_surface = next(item for item in result["surfaces"] if item["class"].startswith("Lcom/example/"))
    sdk_surface = next((item for item in result["surfaces"] if item["class"].startswith("Lcom/google/android/play/")), None)

    if sdk_surface is not None:
        assert app_surface["score"] > sdk_surface["score"]
    else:
        assert all(item["third_party_path"] is False for item in result["surfaces"])


def test_smart_entity_patch_preview_uses_surface_roles_for_planning(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    primary_method = smali_ir.SmaliMethod(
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
    neutral_gate = smali_ir.SmaliMethod(
        name="checkAccess",
        signature="checkAccess()Z",
        full_signature="Lcom/example/premium/PremiumState;->checkAccess()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/example/premium/PremiumState;->premium:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_1"]),
        ],
        category="general",
    )

    index.classes["Lcom/example/premium/PremiumState;"] = smali_ir.SmaliClass(
        name="Lcom/example/premium/PremiumState;",
        file_path="smali/com/example/premium/PremiumState.smali",
        methods=[primary_method, neutral_gate],
    )
    index.methods[primary_method.full_signature] = primary_method
    index.methods[neutral_gate.full_signature] = neutral_gate

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(tools_def, "_ensure_graph", lambda: None)
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: {
            "success": True,
            "summary": {"field_candidates": 1},
            "candidate_state_fields": [
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "field": "premium",
                    "type": "Z",
                    "likely_unlocked_value": True,
                    "suggested_unlocked_value": True,
                    "value_origin": "writer_literal",
                    "safe_for_auto_override": True,
                    "confidence": 0.91,
                    "score": 32.0,
                    "semantic_guess": "entitlement_flag",
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network", "serialization"],
                    "reader_tags": ["ui"],
                }
            ],
        },
    )

    def fake_find_surfaces(*args, **kwargs):
        return {
            "success": True,
            "role_summary": {"gate_method": 1, "revalidation_boundary": 1},
            "surfaces": [
                {
                    "method": primary_method.full_signature,
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "surface_role": "gate_method",
                    "score": 88,
                    "reasons": ["Gate-like return type Z with branch logic"],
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
                    "reasons": ["Looks like a response/revalidation boundary that can overwrite premium state"],
                    "third_party_path": False,
                    "direct_callers": [],
                    "direct_callees": [],
                    "api_categories": ["billing", "serialization"],
                },
            ],
        }

    monkeypatch.setattr("apk_agent.tools.semantic_graph.find_enforcement_surfaces", fake_find_surfaces)
    monkeypatch.setattr(
        tools_def,
        "_ensure_source_of_truth_pack",
        lambda **kwargs: {
            "source_of_truth": {
                "surfaces": [
                    {
                        "surface_ref": primary_method.full_signature,
                        "method": primary_method.full_signature,
                        "class": "Lcom/example/premium/PremiumState;",
                        "state_surface": "DERIVED_STATE",
                        "authority_label": "mirror",
                        "classification_confidence": 0.71,
                        "classification_status": "contestable_hypothesis",
                        "counter_signals": ["incoming upstream state flow can override local mutations"],
                        "patch_advisory": {
                            "soft_prior_score": 18.0,
                            "durability_risk": 0.78,
                            "overwrite_probability": 0.82,
                            "authority_distance": 2,
                            "projection_depth": 2,
                            "interception_quality": 0.32,
                            "upstream_alignment": 0.48,
                            "recommended_interception_ref": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                        },
                    },
                    {
                        "surface_ref": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                        "method": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                        "class": "Lcom/example/premium/PremiumRepository;",
                        "state_surface": "REMOTE_AUTHORITY",
                        "authority_label": "authoritative",
                        "classification_confidence": 0.87,
                        "classification_status": "leading_hypothesis",
                        "counter_signals": [],
                        "patch_advisory": {
                            "soft_prior_score": 46.0,
                            "durability_risk": 0.14,
                            "overwrite_probability": 0.12,
                            "authority_distance": 0,
                            "projection_depth": 3,
                            "interception_quality": 0.84,
                            "upstream_alignment": 0.95,
                            "recommended_interception_ref": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                        },
                    },
                ],
                "authority_propagation_graph": {
                    "interception_points": [
                        {
                            "surface_ref": "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V",
                            "interception_quality": 0.84,
                        }
                    ]
                },
                "state_lifecycle_model": {
                    "risk_windows": [
                        {
                            "surface_ref": primary_method.full_signature,
                            "temporal_profile": "overwritten_after_refresh",
                        }
                    ]
                },
            }
        },
    )

    result = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "preview",
    }))

    assert result["success"] is True
    assert result["semantic_plan"]["primary_patch_targets"][0]["method"] == "isPremiumUnlocked()Z"
    assert result["semantic_plan"]["primary_patch_targets"][0]["surface_role"] == "gate_method"
    assert result["semantic_plan"]["primary_patch_targets"][0]["planning_preference"] == "upstream_followup_preferred"
    assert result["semantic_plan"]["companion_followups"][0]["surface_role"] == "revalidation_boundary"
    assert result["semantic_plan"]["companion_followups"][0]["recommended_tool"] == "patch_api_response_flow"
    assert result["semantic_plan"]["companion_followups"][0]["planning_preference"] == "preferred_upstream_durable"
    assert result["semantic_plan"]["companion_followups"][0]["patch_advisory"]["interception_quality"] == 0.84
    assert result["semantic_plan"]["auto_response_flow"]["eligible"] is True
    assert result["semantic_plan"]["decision_mode"] == "agent_decides"
    assert result["semantic_plan"]["advisory_only"] is True
    assert result["semantic_plan"]["planner_integration_mode"] == "evidence_bucket_then_score_tiebreak"
    assert result["semantic_plan"]["companion_followups_are_advisory_only"] is True
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["available"] is True
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["used_as"] == "scoring_influence_only"
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["planner_integration_mode"] == "evidence_bucket_then_score_tiebreak"
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["score_role"] == "secondary_tiebreak_and_display"
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["advisory_only"] is True
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["decision_owner"] == "agent"
    assert result["semantic_plan"]["source_of_truth_soft_prior"]["top_interception_points"][0]["surface_ref"] == "Lcom/example/premium/PremiumRepository;->applySubscriptionState(Ljava/lang/String;)V"
    assert result["semantic_plan"]["auto_response_flow"]["field_overrides"]["premium"]["value"] is True
    assert {item["method"] for item in result["patches_preview"]} == {"isPremiumUnlocked()Z"}
    assert result["patches_preview"][0]["planning_preference"] == "upstream_followup_preferred"
    assert result["patches_preview"][0]["patch_advisory"]["overwrite_probability"] == 0.82
    assert result["patches_preview"][0]["patch_advisory"]["decision_owner"] == "agent"
    assert result["patches_preview"][0]["patch_admission_score"] > result["patches_preview"][0]["semantic_score"]
    assert "patch_api_response_flow" in result["instruction"]


def test_smart_entity_patch_auto_applies_response_boundary_patch_when_state_can_be_rewritten(monkeypatch, tmp_path: Path) -> None:
    target_file = tmp_path / "PremiumState.smali"
    target_file.write_text(
        ".class public Lcom/example/premium/PremiumState;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isPremiumUnlocked()Z\n"
        "    .locals 1\n"
        "    iget-boolean v0, p0, Lcom/example/premium/PremiumState;->premium:Z\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    index = smali_ir.SmaliIndex()
    primary_method = smali_ir.SmaliMethod(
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
        abs_path=str(target_file),
        methods=[primary_method],
    )
    index.methods[primary_method.full_signature] = primary_method

    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    tools_def.set_tool_context(
        SimpleNamespace(),
        SimpleNamespace(
            workspace_path=str(tmp_path),
            outputs_dir=outputs_dir,
            apktool_dir=tmp_path,
            patch_backup_dir=tmp_path / "backups",
        ),
    )

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(tools_def, "_ensure_graph", lambda: None)
    monkeypatch.setattr(
        tools_def,
        "_project",
        SimpleNamespace(apktool_dir=tmp_path, patch_backup_dir=tmp_path / "backups"),
    )

    def fake_find_surfaces(*args, **kwargs):
        return {
            "success": True,
            "role_summary": {"gate_method": 1, "revalidation_boundary": 1},
            "surfaces": [
                {
                    "method": primary_method.full_signature,
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "surface_role": "gate_method",
                    "score": 91,
                    "reasons": ["Touches recovered high-value state fields"],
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
                    "score": 84,
                    "reasons": ["Bridges network/serialization flow into recovered state"],
                    "third_party_path": False,
                    "direct_callers": [],
                    "direct_callees": [],
                    "api_categories": ["billing", "serialization", "network"],
                },
            ],
        }

    monkeypatch.setattr("apk_agent.tools.semantic_graph.find_enforcement_surfaces", fake_find_surfaces)
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: {
            "success": True,
            "summary": {"field_candidates": 2},
            "candidate_state_fields": [
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "field": "premium",
                    "type": "Z",
                    "likely_unlocked_value": True,
                    "suggested_unlocked_value": True,
                    "value_origin": "writer_literal",
                    "safe_for_auto_override": True,
                    "confidence": 0.95,
                    "score": 40.0,
                    "semantic_guess": "entitlement_flag",
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network", "serialization"],
                    "reader_tags": ["ui"],
                },
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "field": "expiryAt",
                    "type": "J",
                    "likely_unlocked_value": 4102444800000,
                    "suggested_unlocked_value": 4102444800000,
                    "value_origin": "writer_literal",
                    "safe_for_auto_override": True,
                    "confidence": 0.88,
                    "score": 28.0,
                    "semantic_guess": "expiry_or_timestamp",
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network"],
                    "reader_tags": ["ui"],
                },
            ],
        },
    )

    captured: dict = {}

    def fake_patch_api_response_flow(index_arg, apktool_dir, target_class, field_overrides, **kwargs):
        captured["target_class"] = target_class
        captured["field_overrides"] = field_overrides
        captured["strategy"] = kwargs.get("strategy")
        return {
            "success": True,
            "target_class": target_class,
            "patches_applied": 3,
            "files_modified": [str(target_file)],
            "selected_strategy": ["constructor_override", "factory_return_override"],
        }

    monkeypatch.setattr("apk_agent.tools.api_response_patcher.patch_api_response_flow", fake_patch_api_response_flow)

    result = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "auto",
    }))

    assert result["success"] is True
    assert result["semantic_plan"]["auto_response_flow"]["attempted"] is True
    assert result["semantic_plan"]["auto_response_flow"]["applied"] is True
    assert result["response_flow"]["patches_applied"] == 3
    assert captured["target_class"] == "Lcom/example/premium/PremiumState;"
    assert captured["strategy"] == "full_pipeline"
    assert captured["field_overrides"]["premium"]["value"] is True
    assert captured["field_overrides"]["expiryAt"]["value"] == 4102444800000
    assert "Response/model-boundary normalization applied 3 patch(es)." in result["instruction"]
    assert "const/4 v0, 0x1" in target_file.read_text(encoding="utf-8")


def test_smart_entity_patch_preview_rejects_guess_only_response_overrides(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    primary_method = smali_ir.SmaliMethod(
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
        methods=[primary_method],
    )
    index.methods[primary_method.full_signature] = primary_method

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(tools_def, "_ensure_graph", lambda: None)
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: {
            "success": True,
            "summary": {"field_candidates": 1},
            "candidate_state_fields": [
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "field": "role",
                    "type": "Ljava/lang/String;",
                    "likely_unlocked_value": "premium",
                    "suggested_unlocked_value": "premium",
                    "value_origin": "semantic_guess",
                    "safe_for_auto_override": False,
                    "confidence": 0.92,
                    "score": 31.0,
                    "semantic_guess": "subscription_plan",
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network", "serialization"],
                    "reader_tags": ["ui"],
                }
            ],
        },
    )

    monkeypatch.setattr(
        "apk_agent.tools.semantic_graph.find_enforcement_surfaces",
        lambda *args, **kwargs: {
            "success": True,
            "role_summary": {"gate_method": 1, "revalidation_boundary": 1},
            "surfaces": [
                {
                    "method": primary_method.full_signature,
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "surface_role": "gate_method",
                    "score": 88,
                    "reasons": ["Gate-like return type Z with branch logic"],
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
                    "reasons": ["Looks like a response/revalidation boundary that can overwrite premium state"],
                    "third_party_path": False,
                    "direct_callers": [],
                    "direct_callees": [],
                    "api_categories": ["billing", "serialization"],
                },
            ],
        },
    )

    result = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "preview",
    }))

    assert result["success"] is True
    assert result["semantic_plan"]["auto_response_flow"]["eligible"] is False
    assert result["semantic_plan"]["auto_response_flow"]["suppressed_guess_only_fields"] == ["role"]
    assert "heuristic field suggestions" in result["semantic_plan"]["auto_response_flow"]["reason"]
    assert "will not synthesize enum/tier/string values" in result["instruction"]


def test_recover_hidden_state_model_separates_guess_from_auto_override_value(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    class_name = "Lcom/example/premium/UserState;"
    role_field = smali_ir.SmaliField(name="role", type="Ljava/lang/String;")
    writer = smali_ir.SmaliMethod(
        name="setRole",
        signature="setRole(Ljava/lang/String;)V",
        full_signature=f"{class_name}->setRole(Ljava/lang/String;)V",
        return_type="V",
        param_types=["Ljava/lang/String;"],
        instructions=[
            smali_ir.SmaliInstruction(opcode="iput-object", is_field_access=True, target_field=f"{class_name}->role"),
        ],
    )
    reader = smali_ir.SmaliMethod(
        name="isPremium",
        signature="isPremium()Z",
        full_signature=f"{class_name}->isPremium()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(opcode="iget-object", is_field_access=True, target_field=f"{class_name}->role"),
            smali_ir.SmaliInstruction(opcode="invoke-virtual", is_invoke=True, target_class="Ljava/lang/String;", target_method="equals"),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        api_calls=["Ljava/lang/String;->equals"],
    )
    state_class = smali_ir.SmaliClass(
        name=class_name,
        file_path="smali/com/example/premium/UserState.smali",
        fields=[role_field],
        methods=[writer, reader],
    )
    index.classes[class_name] = state_class
    index.methods[writer.full_signature] = writer
    index.methods[reader.full_signature] = reader

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)

    result = tools_def.recover_hidden_state_model.invoke({"focus_hint": "premium"})
    parsed = json.loads(result)
    field = next(item for item in parsed["candidate_state_fields"] if item["field"] == "role")

    assert field["semantic_guess"] in {"plan_or_role", "subscription_plan"}
    assert field["likely_unlocked_value"] is None
    assert field["suggested_unlocked_value"] == "premium"
    assert field["safe_for_auto_override"] is False
    assert field["value_origin"] == "semantic_guess"


def test_recover_hidden_state_model_wrapper_emits_semantic_core_and_compatibility(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    class_name = "Lcom/example/premium/UserState;"
    role_field = smali_ir.SmaliField(name="role", type="Ljava/lang/String;")
    premium_field = smali_ir.SmaliField(name="premium", type="Z")
    writer = smali_ir.SmaliMethod(
        name="applySubscriptionResponse",
        signature="applySubscriptionResponse(Ljava/lang/String;)V",
        full_signature=f"{class_name}->applySubscriptionResponse(Ljava/lang/String;)V",
        return_type="V",
        param_types=["Ljava/lang/String;"],
        api_calls=[
            "Lokhttp3/ResponseBody;->string()Ljava/lang/String;",
            "Lcom/google/gson/Gson;->fromJson(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        ],
        instructions=[
            smali_ir.SmaliInstruction(opcode="iput-object", is_field_access=True, target_field=f"{class_name}->role"),
        ],
    )
    reader = smali_ir.SmaliMethod(
        name="isPremium",
        signature="isPremium()Z",
        full_signature=f"{class_name}->isPremium()Z",
        return_type="Z",
        api_calls=["Ljava/lang/String;->equals(Ljava/lang/Object;)Z"],
        instructions=[
            smali_ir.SmaliInstruction(opcode="iget-object", is_field_access=True, target_field=f"{class_name}->role"),
            smali_ir.SmaliInstruction(opcode="invoke-virtual", is_invoke=True, target_class="Ljava/lang/String;", target_method="equals"),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
    )
    state_class = smali_ir.SmaliClass(
        name=class_name,
        file_path="smali/com/example/premium/UserState.smali",
        fields=[role_field, premium_field],
        methods=[writer, reader],
    )
    index.classes[class_name] = state_class
    index.methods[writer.full_signature] = writer
    index.methods[reader.full_signature] = reader

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)

    parsed = json.loads(tools_def.recover_hidden_state_model.invoke({"focus_hint": "premium"}))

    assert parsed["semantic_schema_version"] == "0.1.0"
    assert parsed["artifact_kind"] == "semantic_core"
    assert parsed["rule_manifest"]
    assert parsed["candidate_state_fields"]
    assert parsed["compatibility_views"]["candidate_state_fields"]
    assert parsed["candidate_state_fields"][0]["field"] == parsed["compatibility_views"]["candidate_state_fields"][0]["field"]


def test_hidden_state_transport_compaction_trims_unselected_semantic_subgraph() -> None:
    from apk_agent.tools.semantic_cache import compact_hidden_state_model_for_transport

    result = {
        "success": True,
        "semantic_schema_version": "0.1.0",
        "artifact_kind": "semantic_core",
        "candidate_models": [{"class": "Lcom/example/UserState;", "score": 10}],
        "candidate_state_fields": [
            {"class": "Lcom/example/UserState;", "field": "role", "type": "Ljava/lang/String;", "score": 20},
            {"class": "Lcom/example/UserState;", "field": "badgeVisible", "type": "Z", "score": 10},
        ],
        "compatibility_views": {
            "candidate_models": [{"class": "Lcom/example/UserState;", "score": 10}],
            "candidate_state_fields": [
                {"class": "Lcom/example/UserState;", "field": "role", "type": "Ljava/lang/String;", "score": 20},
                {"class": "Lcom/example/UserState;", "field": "badgeVisible", "type": "Z", "score": 10},
            ],
        },
        "nodes": [
            {
                "id": "node:role",
                "kind": "field",
                "state_class": "canonical_state",
                "source_ref": "Lcom/example/UserState;->role:Ljava/lang/String;",
                "rule_id": "canonical_state_authoritative_origin",
                "derived_from": ["evidence:role"],
                "evidence_refs": ["evidence:role"],
            },
            {
                "id": "node:badge",
                "kind": "field",
                "state_class": "presentation_state",
                "source_ref": "Lcom/example/UserState;->badgeVisible:Z",
                "rule_id": "presentation_state_ui_projection",
                "derived_from": ["evidence:badge"],
                "evidence_refs": ["evidence:badge"],
            },
            {
                "id": "node:capability",
                "kind": "capability",
                "state_class": "capability_target",
                "source_ref": "Lcom/example/UserState;->role:Ljava/lang/String;|capability:access_capability",
                "rule_id": "capability_link_from_gate_reader",
                "derived_from": ["node:role"],
                "evidence_refs": ["evidence:reader"],
                "capability_kind": "access_capability",
            },
        ],
        "edges": [
            {
                "id": "edge:capability",
                "kind": "capability_link",
                "source": "node:role",
                "target": "node:capability",
                "boundary_kind": None,
                "rule_id": "capability_link_from_gate_reader",
                "derived_from": ["node:role"],
                "evidence_refs": ["evidence:reader"],
            },
            {
                "id": "edge:badge",
                "kind": "contradiction",
                "source": "node:badge",
                "target": "node:badge",
                "boundary_kind": None,
                "rule_id": "projection_contradiction_ui_projection",
                "derived_from": ["node:badge"],
                "evidence_refs": ["evidence:badge"],
                "contradiction_kind": "projection_contradiction",
            },
        ],
        "evidence": [
            {"id": "evidence:role"},
            {"id": "evidence:badge"},
            {"id": "evidence:reader"},
        ],
        "inferences": [
            {
                "id": "inference:role",
                "rule_id": "canonical_state_authoritative_origin",
                "inference_class": "deterministic_inference",
                "derived_from": ["evidence:role"],
                "evidence_refs": ["evidence:role"],
                "output_refs": ["node:role"],
            },
            {
                "id": "inference:badge",
                "rule_id": "presentation_state_ui_projection",
                "inference_class": "deterministic_inference",
                "derived_from": ["evidence:badge"],
                "evidence_refs": ["evidence:badge"],
                "output_refs": ["node:badge", "edge:badge"],
            },
        ],
        "cycle_summary": {"cycle_count": 0, "components": []},
        "summary": {},
    }

    compacted = compact_hidden_state_model_for_transport(result, max_candidates=1)

    assert len(compacted["candidate_state_fields"]) == 1
    assert compacted["candidate_state_fields"][0]["field"] == "role"
    assert len(compacted["compatibility_views"]["candidate_state_fields"]) == 1
    assert {node["id"] for node in compacted["nodes"]} == {"node:role", "node:capability"}
    assert {edge["id"] for edge in compacted["edges"]} == {"edge:capability"}
    assert {item["id"] for item in compacted["evidence"]} == {"evidence:role", "evidence:reader"}


def test_cached_semantic_architecture_accepts_mocks_without_progress_callback(monkeypatch) -> None:
    from apk_agent.agent.execution_context import clear_runtime_slots
    from apk_agent.tools.semantic_cache import get_cached_semantic_architecture

    clear_runtime_slots("semantic_architecture_cache")
    fake_index = SimpleNamespace(classes={"Lcom/example/A;": object()}, methods={}, built_at=1.0)
    calls = {"count": 0}

    monkeypatch.setattr(
        "apk_agent.tools.semantic_architecture.map_semantic_architecture",
        lambda index, focus_hint="", max_per_role=12: calls.__setitem__("count", calls["count"] + 1) or {
            "success": True,
            "architecture_layers": {role: [] for role in (
                "entry_points",
                "network_layer",
                "serialization_layer",
                "state_models",
                "state_stores",
                "ui_gate_controllers",
                "security_guards",
                "dynamic_native_boundaries",
                "billing_flow",
            )},
            "high_value_components": [],
        },
    )

    result = get_cached_semantic_architecture(
        fake_index,
        focus_hint="premium",
        max_per_role=12,
        progress_callback=lambda pct, detail="": None,
    )

    assert result["success"] is True
    assert calls["count"] == 1


def test_find_enforcement_surfaces_handles_obfuscated_online_state_flow_without_premium_keywords() -> None:
    index = smali_ir.SmaliIndex()

    gate_method = smali_ir.SmaliMethod(
        name="a",
        signature="a()Z",
        full_signature="La/a;->a()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="La/a;->a:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        category="general",
    )
    writer_method = smali_ir.SmaliMethod(
        name="onResponse",
        signature="onResponse(La/a;)V",
        full_signature="La/b;->onResponse(La/a;)V",
        return_type="V",
        param_types=["La/a;"],
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iput-boolean",
                is_field_access=True,
                target_field="La/a;->a:Z",
            ),
            smali_ir.SmaliInstruction(
                opcode="iput-wide",
                is_field_access=True,
                target_field="La/a;->b:J",
            ),
        ],
        api_calls=[
            "Lcom/android/billingclient/api/BillingClient;->queryPurchasesAsync",
            "Lcom/google/gson/Gson;->fromJson",
            "Lokhttp3/Call;->enqueue",
        ],
        category="network",
    )
    ui_method = smali_ir.SmaliMethod(
        name="onCreate",
        signature="onCreate()V",
        full_signature="La/c;->onCreate()V",
        return_type="V",
        instructions=[],
        category="general",
    )

    state_class = smali_ir.SmaliClass(
        name="La/a;",
        file_path="smali/a/a.smali",
        fields=[
            smali_ir.SmaliField(name="a", type="Z"),
            smali_ir.SmaliField(name="b", type="J"),
            smali_ir.SmaliField(name="c", type="I"),
            smali_ir.SmaliField(name="d", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="e", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="f", type="Z"),
        ],
        methods=[gate_method],
    )
    network_class = smali_ir.SmaliClass(
        name="La/b;",
        file_path="smali/a/b.smali",
        methods=[writer_method],
    )
    ui_class = smali_ir.SmaliClass(
        name="La/c;",
        super_class="Landroid/app/Activity;",
        file_path="smali/a/c.smali",
        methods=[ui_method],
    )

    index.classes[state_class.name] = state_class
    index.classes[network_class.name] = network_class
    index.classes[ui_class.name] = ui_class
    index.methods[gate_method.full_signature] = gate_method
    index.methods[writer_method.full_signature] = writer_method
    index.methods[ui_method.full_signature] = ui_method

    result = find_enforcement_surfaces(index, "account sync after login", max_results=5)

    assert result["success"] is True
    assert result["discovery_mode"] == "architecture_first"
    assert result["architecture_summary"]["recovered_state_fields"] >= 1
    assert result["role_summary"]["revalidation_boundary"] >= 1
    assert result["role_summary"]["gate_method"] >= 1

    writer_surface = next(item for item in result["surfaces"] if item["method"] == writer_method.full_signature)
    gate_surface = next(item for item in result["surfaces"] if item["method"] == gate_method.full_signature)

    assert "Touches recovered state fields" in writer_surface["architecture_signals"]
    assert writer_surface["surface_role"] == "revalidation_boundary"
    assert writer_surface["focus_matches"] == []
    assert gate_surface["surface_role"] == "gate_method"


def test_find_enforcement_surfaces_keeps_optional_keyword_synonyms_as_tie_breakers() -> None:
    index = smali_ir.SmaliIndex()
    method = smali_ir.SmaliMethod(
        name="isPro",
        signature="isPro()Z",
        full_signature="Lcom/example/account/UserState;->isPro()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/example/account/UserState;->p:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        category="general",
    )
    index.classes["Lcom/example/account/UserState;"] = smali_ir.SmaliClass(
        name="Lcom/example/account/UserState;",
        file_path="smali/com/example/account/UserState.smali",
        fields=[
            smali_ir.SmaliField(name="p", type="Z"),
            smali_ir.SmaliField(name="exp", type="J"),
            smali_ir.SmaliField(name="tier", type="I"),
            smali_ir.SmaliField(name="role", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="plan", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="ready", type="Z"),
        ],
        methods=[method],
    )
    index.methods[method.full_signature] = method

    result = find_enforcement_surfaces(index, "premium", max_results=5)

    assert result["success"] is True
    assert "pro" in result["focus_terms"]


def test_smart_entity_patch_planner_prefers_revalidation_followups_first(monkeypatch, tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    project = SimpleNamespace(workspace_path=str(tmp_path), outputs_dir=outputs_dir)
    tools_def.set_tool_context(SimpleNamespace(), project)

    primary_method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/example/premium/PremiumState;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(opcode="iget-boolean", is_field_access=True, target_field="Lcom/example/premium/PremiumState;->premium:Z"),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
    )
    state_class = smali_ir.SmaliClass(
        name="Lcom/example/premium/PremiumState;",
        file_path="smali/com/example/premium/PremiumState.smali",
        abs_path=str(tmp_path / "PremiumState.smali"),
        methods=[primary_method],
    )
    Path(state_class.abs_path).write_text(
        ".class public Lcom/example/premium/PremiumState;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isPremiumUnlocked()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )
    smali_index = smali_ir.SmaliIndex()
    smali_index.classes[state_class.name] = state_class
    smali_index.methods[primary_method.full_signature] = primary_method

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: smali_index)
    monkeypatch.setattr(tools_def, "_ensure_graph", lambda: None)

    captured: dict[str, str] = {}

    def fake_find_surfaces(_index, feature, **kwargs):
        captured["feature"] = feature
        return {
            "success": True,
            "role_summary": {"gate_method": 1, "revalidation_boundary": 1},
            "surfaces": [
                {
                    "method": primary_method.full_signature,
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "surface_role": "gate_method",
                    "score": 88,
                    "reasons": ["Gate-like return type Z with branch logic"],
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
                    "reasons": ["Looks like a response/revalidation boundary that can overwrite premium state"],
                    "third_party_path": False,
                    "direct_callers": [],
                    "direct_callees": [],
                    "api_categories": ["billing", "serialization"],
                },
            ],
        }

    monkeypatch.setattr("apk_agent.tools.semantic_graph.find_enforcement_surfaces", fake_find_surfaces)

    result = json.loads(tools_def.smart_entity_patch.invoke({
        "class_descriptor": "Lcom/example/premium/PremiumState;",
        "mode": "preview",
        "planner_context": "Server overwrites state after login; inspect response writers first.",
    }))

    assert result["success"] is True
    assert captured["feature"] == "Server overwrites state after login; inspect response writers first."
    assert result["semantic_plan"]["planner_context"] == captured["feature"]
    assert result["semantic_plan"]["primary_patch_targets"][0]["method"] == "isPremiumUnlocked()Z"
    assert result["semantic_plan"]["execution_order"][0]["surface_role"] == "revalidation_boundary"
    assert result["semantic_plan"]["execution_order"][0]["recommended_tool"] == "patch_api_response_flow"
    assert result["semantic_plan"]["preferred_first_action"]["surface_role"] == "revalidation_boundary"
    assert result["semantic_plan"]["requires_companion_followups_before_build"] is True
    assert "ranked 1 linked revalidation/state writers ahead of direct gate patches" in result["instruction"]


def test_generate_bypass_plans_default_path_stays_unchanged_without_premium_option(monkeypatch) -> None:
    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: smali_ir.SmaliIndex())
    monkeypatch.setattr("apk_agent.tools.unified_scanner.scan", lambda _idx: {"findings": []})

    result = json.loads(tools_def.generate_bypass_plans.invoke({"max_bypasses": 5}))

    assert result == {
        "success": True,
        "bypasses": [],
        "message": "No security protections detected to bypass.",
    }
    assert "premium_semantic_summary" not in result
    assert "premium_semantic_workflows" not in result


def test_generate_bypass_plans_optionally_appends_premium_semantic_workflows(monkeypatch) -> None:
    smali_index = smali_ir.SmaliIndex()
    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: smali_index)
    monkeypatch.setattr("apk_agent.tools.unified_scanner.scan", lambda _idx: {"findings": []})
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda _idx, *, focus_hint, max_candidates: {
            "success": True,
            "summary": {"model_count": 1, "field_candidates": 2},
            "candidate_models": [
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "score": 12.0,
                }
            ],
            "candidate_state_fields": [
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "field": "premium",
                    "type": "Z",
                    "semantic_guess": "entitlement_flag",
                    "likely_unlocked_value": True,
                    "confidence": 0.93,
                    "score": 40.0,
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network", "serialization"],
                    "reader_tags": ["ui"],
                },
                {
                    "class": "Lcom/example/premium/PremiumState;",
                    "file": "smali/com/example/premium/PremiumState.smali",
                    "field": "expiryAt",
                    "type": "J",
                    "semantic_guess": "expiry_or_timestamp",
                    "likely_unlocked_value": 4102444800000,
                    "confidence": 0.87,
                    "score": 22.0,
                    "recommended_patch_strategy": "constructor_or_response_override",
                    "writer_tags": ["network"],
                    "reader_tags": ["ui"],
                },
            ],
        },
    )

    captured: dict[str, str] = {}

    def fake_smart_entity_patch(payload: dict) -> str:
        captured["class_descriptor"] = payload["class_descriptor"]
        captured["planner_context"] = payload["planner_context"]
        return json.dumps({
            "success": True,
            "semantic_plan": {
                "preferred_first_action": {
                    "surface_role": "revalidation_boundary",
                    "recommended_tool": "patch_api_response_flow",
                },
                "primary_patch_targets": [
                    {
                        "method": "isPremiumUnlocked()Z",
                        "surface_role": "gate_method",
                    }
                ],
            },
            "patches_preview": [
                {
                    "method": "isPremiumUnlocked()Z",
                    "surface_role": "gate_method",
                    "target_value": 1,
                }
            ],
            "instruction": "Start with patch_api_response_flow before direct gate patches.",
        })

    monkeypatch.setattr(
        tools_def,
        "smart_entity_patch",
        SimpleNamespace(invoke=fake_smart_entity_patch),
    )

    result = json.loads(tools_def.generate_bypass_plans.invoke({
        "max_bypasses": 5,
        "premium_semantic_feature": "server overwrites premium after login",
        "max_premium_classes": 2,
    }))

    assert result["success"] is True
    assert result["bypasses"] == []
    assert result["premium_semantic_summary"]["enabled"] is True
    assert result["premium_semantic_summary"]["feature"] == "server overwrites premium after login"
    assert result["premium_semantic_summary"]["workflow_count"] == 1
    assert result["premium_semantic_summary"]["hidden_state_summary"]["field_candidates"] == 2
    assert captured["class_descriptor"] == "Lcom/example/premium/PremiumState;"
    assert captured["planner_context"] == "server overwrites premium after login"
    workflow = result["premium_semantic_workflows"][0]
    assert workflow["class"] == "Lcom/example/premium/PremiumState;"
    assert workflow["semantic_plan"]["preferred_first_action"]["surface_role"] == "revalidation_boundary"
    assert workflow["semantic_plan"]["preferred_first_action"]["recommended_tool"] == "patch_api_response_flow"
    assert workflow["patches_preview"][0]["method"] == "isPremiumUnlocked()Z"
    assert "optional premium semantic workflows were generated" in result["message"]


def test_discover_entity_classes_handles_string_index_file_tuples_and_substring_matches(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    entity_method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/example/premium/UserState;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(
                opcode="iget-boolean",
                is_field_access=True,
                target_field="Lcom/example/premium/UserState;->premium:Z",
            ),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        string_constants=["premium subscription active"],
        category="general",
    )
    entity_class = smali_ir.SmaliClass(
        name="Lcom/example/premium/UserState;",
        file_path="smali/com/example/premium/UserState.smali",
        fields=[
            smali_ir.SmaliField(name="premium", type="Z"),
            smali_ir.SmaliField(name="expiryAt", type="J"),
        ],
        methods=[entity_method],
    )
    index.classes[entity_class.name] = entity_class
    index.methods[entity_method.full_signature] = entity_method
    index.string_index["premium subscription active"] = [(entity_class.file_path, 12)]

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(
        "apk_agent.tools.semantic_architecture.map_semantic_architecture",
        lambda *args, **kwargs: {
            "success": True,
            "architecture_layers": {},
            "recommended_next_targets": [],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: {
            "success": True,
            "candidate_models": [],
            "candidate_state_fields": [],
            "summary": {"model_count": 0, "field_candidates": 0},
        },
    )

    result = json.loads(tools_def.discover_entity_classes.invoke({
        "keywords_json": '["premium"]',
    }))

    assert result["success"] is True
    assert result["total_entity_classes"] >= 1
    assert result["entity_classes"][0]["class"] == "Lcom/example/premium/UserState;"
    assert result["entity_classes"][0]["string_hits"] >= 1
    assert result["entity_classes"][0]["string_examples"][0]["literal"] == "premium subscription active"


def test_discover_entity_classes_uses_architecture_and_hidden_state_fallbacks(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    entity_method = smali_ir.SmaliMethod(
        name="a",
        signature="a()Z",
        full_signature="La/a;->a()Z",
        return_type="Z",
        instructions=[
            smali_ir.SmaliInstruction(opcode="iget-boolean", is_field_access=True, target_field="La/a;->a:Z"),
            smali_ir.SmaliInstruction(opcode="if-eqz", is_branch=True, operands=["v0", ":cond_0"]),
        ],
        category="general",
    )
    entity_class = smali_ir.SmaliClass(
        name="La/a;",
        file_path="smali/a/a.smali",
        fields=[
            smali_ir.SmaliField(name="a", type="Z"),
            smali_ir.SmaliField(name="b", type="J"),
            smali_ir.SmaliField(name="c", type="I"),
            smali_ir.SmaliField(name="d", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="e", type="Ljava/lang/String;"),
            smali_ir.SmaliField(name="f", type="Z"),
        ],
        methods=[entity_method],
    )
    index.classes[entity_class.name] = entity_class
    index.methods[entity_method.full_signature] = entity_method

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(
        "apk_agent.tools.semantic_architecture.map_semantic_architecture",
        lambda *args, **kwargs: {
            "success": True,
            "architecture_layers": {
                "state_models": [{
                    "class": "La/a;",
                    "file": "smali/a/a.smali",
                    "score": 9,
                    "evidence": ["compact method surface", "serialization/billing context"],
                }],
                "billing_flow": [{
                    "class": "La/a;",
                    "file": "smali/a/a.smali",
                    "score": 6,
                    "evidence": ["billing API usage"],
                }],
            },
            "recommended_next_targets": ["Start from billing_flow classes, then trace into state_models and ui_gate_controllers."],
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: {
            "success": True,
            "candidate_models": [{
                "class": "La/a;",
                "file": "smali/a/a.smali",
                "score": 11.0,
                "evidence": ["high field density"],
            }],
            "candidate_state_fields": [{
                "class": "La/a;",
                "file": "smali/a/a.smali",
                "field": "a",
                "type": "Z",
                "semantic_guess": "entitlement_flag",
                "likely_unlocked_value": True,
                "confidence": 0.88,
                "score": 32.0,
                "reader_tags": ["ui"],
                "writer_tags": ["network", "serialization"],
            }],
            "summary": {"model_count": 1, "field_candidates": 1},
        },
    )

    result = json.loads(tools_def.discover_entity_classes.invoke({
        "keywords_json": '["premium"]',
    }))

    assert result["success"] is True
    assert result["discovery_mode"] == "string_plus_architecture_plus_state_model"
    assert result["total_entity_classes"] >= 1
    top = result["entity_classes"][0]
    assert top["class"] == "La/a;"
    assert top["category"] == "entity"
    assert "state_models" in top["architecture_roles"]
    assert "billing_flow" in top["architecture_roles"]
    assert top["semantic_guesses"] == ["entitlement_flag"]
    assert top["hidden_state_fields"][0]["field"] == "a"


def test_discover_entity_classes_uses_persisted_behavior_pack_fast_path(monkeypatch) -> None:
    index = smali_ir.SmaliIndex()
    entity_method = smali_ir.SmaliMethod(
        name="isPremiumUnlocked",
        signature="isPremiumUnlocked()Z",
        full_signature="Lcom/example/premium/UserState;->isPremiumUnlocked()Z",
        return_type="Z",
        instructions=[],
        category="general",
    )
    entity_class = smali_ir.SmaliClass(
        name="Lcom/example/premium/UserState;",
        file_path="smali/com/example/premium/UserState.smali",
        fields=[smali_ir.SmaliField(name="premium", type="Z")],
        methods=[entity_method],
    )
    index.classes[entity_class.name] = entity_class
    index.methods[entity_method.full_signature] = entity_method

    monkeypatch.setattr(tools_def, "_ensure_smali_index", lambda: index)
    monkeypatch.setattr(tools_def, "_safe_call", lambda fn, name, _cache_hint=None: fn())
    monkeypatch.setattr(tools_def, "_ensure_app_knowledge_pack", lambda **kwargs: None)
    monkeypatch.setattr(
        tools_def,
        "_ensure_behavior_graph_pack",
        lambda **kwargs: {
            "records": [{
                "type": "feature_control",
                "title": "premium gate",
                "score": 30.0,
                "class": "Lcom/example/premium/UserState;",
                "method": "Lcom/example/premium/UserState;->isPremiumUnlocked()Z",
                "field": "Lcom/example/premium/UserState;->premium:Z",
                "file": "smali/com/example/premium/UserState.smali",
                "evidence": ["premium", "entitlement_flag"],
                "source": "behavior_engine",
                "text": "premium entitlement gate UserState isPremiumUnlocked",
            }],
            "behavior": {
                "feature_controls": [{
                    "class": "Lcom/example/premium/UserState;",
                    "method": "Lcom/example/premium/UserState;->isPremiumUnlocked()Z",
                    "score": 22.0,
                }],
                "symbol_hints": [{
                    "class": "Lcom/example/premium/UserState;",
                    "score": 14.0,
                    "suggested_name": "EntitlementState",
                    "roles": ["state_models", "billing_flow"],
                    "semantic_guesses": ["entitlement_flag"],
                }],
            },
            "summary": {},
        },
    )
    monkeypatch.setattr(
        "apk_agent.tools.semantic_architecture.map_semantic_architecture",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("deep architecture fallback should be skipped")),
    )
    monkeypatch.setattr(
        "apk_agent.tools.state_model_recovery.recover_hidden_state_model",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("hidden-state fallback should be skipped")),
    )

    result = json.loads(tools_def.discover_entity_classes.invoke({
        "keywords_json": '["premium"]',
    }))

    assert result["success"] is True
    assert result["discovery_mode"] == "pack_plus_string_plus_structure"
    assert result["entity_classes"][0]["class"] == "Lcom/example/premium/UserState;"
    assert result["entity_classes"][0]["gate_methods"] >= 1
    assert "state_models" in result["entity_classes"][0]["architecture_roles"]


def test_verify_bypass_completeness_prefilters_reports_progress_and_caches(monkeypatch, tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    smali_dir = apktool_dir / "smali" / "com" / "example"
    smali_dir.mkdir(parents=True, exist_ok=True)

    (smali_dir / "Noise.smali").write_text(
        ".class public Lcom/example/Noise;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public a()V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    (smali_dir / "FeatureGate.smali").write_text(
        ".class public Lcom/example/FeatureGate;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public isPremium()Z\n"
        "    .locals 1\n"
        "    invoke-static {}, Ljava/lang/System;->currentTimeMillis()J\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=apktool_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    progress_updates: list[tuple[int, str]] = []
    monkeypatch.setattr(
        tools_def,
        "report_progress",
        lambda pct, detail="": progress_updates.append((int(pct), str(detail))),
    )

    first = json.loads(tools_def.verify_bypass_completeness.invoke({}))

    assert first["success"] is True
    assert first["candidate_source"] == "text_prefilter"
    assert first["total_smali_files"] == 2
    assert first["candidate_files"] == 2
    assert first["scanned_smali_files"] == 1
    assert first["prefilter_skipped_files"] == 1
    assert first["remaining_gates"][0]["file"] == "smali/com/example/FeatureGate.smali"
    assert any("Preparing bypass verification" in detail for _, detail in progress_updates)
    assert any("Verifying bypass completeness" in detail for _, detail in progress_updates)
    assert any("finished" in detail for _, detail in progress_updates)

    original_read_text = Path.read_text

    def fail_smali_reread(self: Path, *args, **kwargs):
        if self.suffix == ".smali":
            raise AssertionError("verify_bypass_completeness should reuse cached result")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_smali_reread)

    second = json.loads(tools_def.verify_bypass_completeness.invoke({}))

    assert second == first


def test_verify_bypass_completeness_fails_when_ui_gates_remain(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decompiled" / "apktool"
    smali_dir = apktool_dir / "smali" / "com" / "example"
    smali_dir.mkdir(parents=True, exist_ok=True)

    (smali_dir / "Paywall.smali").write_text(
        ".class public Lcom/example/Paywall;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public show()V\n"
        "    .locals 1\n"
        "    const-string v0, \"paywall\"\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )

    project = SimpleNamespace(
        workspace_path=str(tmp_path),
        apktool_dir=apktool_dir,
    )
    tools_def.set_tool_context(SimpleNamespace(), project)

    result = json.loads(tools_def.verify_bypass_completeness.invoke({}))

    assert result["success"] is True
    assert result["verdict"] == "FAIL"
    assert result["remaining_ui_gates"]
    assert "UI gate strings still need patching" in result["summary"]

