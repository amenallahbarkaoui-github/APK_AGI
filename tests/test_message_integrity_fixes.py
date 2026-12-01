"""WS3: tool-call message integrity, state caps, and prompt-cache ordering."""

from __future__ import annotations

import copy
import threading
import time
from types import SimpleNamespace

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from apk_agent.agent import graph as graph_mod
from apk_agent.agent import execution_context as execution_context_mod
from apk_agent.agent.execution_context import (
    _ACTIVE_CONTEXT,
    bind_worker_execution_context,
    get_active_execution_context,
    set_active_execution_context,
)
from apk_agent.agent.orchestrator import _sanitize_messages
from apk_agent.agent.state import AgentState
from apk_agent.config import AppConfig


def _config(**overrides) -> AppConfig:
    values = dict(
        api_key="test-key",
        api_base_url="https://example.invalid/v1",
        model_name="unit-test",
        context_window=200_000,
        llm_streaming=False,
        llm_max_retries=0,
        llm_call_deadline_sec=5,
        llm_first_token_timeout_sec=2,
        llm_stream_idle_timeout_sec=2,
        llm_total_deadline_sec=5,
        llm_max_output_tokens=2048,
    )
    values.update(overrides)
    return AppConfig(**values)


class _RecordingLLM:
    def __init__(self, response):
        self.response = response
        self.binds: list[dict] = []
        self.seen: list = []

    def bind(self, **kwargs):
        self.binds.append(kwargs)
        return self

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        self.seen.append(list(messages))
        return self.response


def _install(fake: _RecordingLLM, **overrides) -> None:
    graph_mod._llm_with_tools = fake
    graph_mod._raw_llm = fake
    graph_mod._llm_config = _config(**overrides)
    graph_mod._compactor = None
    graph_mod.clear_model_cancel()
    graph_mod._session_tool_trackers.clear()
    graph_mod._session_nudge_counts.clear()
    graph_mod._DURABLE_STATE_CACHE.clear()
    graph_mod.set_active_thread("ws3-test")


def _call(name: str, call_id: str, args: dict | None = None) -> dict:
    return {"id": call_id, "name": name, "args": args or {}}


def test_loop_detector_keeps_allowed_calls_and_closes_blocked_ones() -> None:
    kept = _call("read_file", "kept", {"path": "a"})
    blocked = _call("smart_search", "blocked", {"q": "color"})
    response = AIMessage(content="", id="ai-1", tool_calls=[blocked, kept])
    original_calls = copy.deepcopy(response.tool_calls)
    fake = _RecordingLLM(response)
    _install(fake)
    tracker = graph_mod._get_tool_tracker()
    tracker[f"smart_search:{graph_mod._hash_tool_args(blocked['args'])}"] = (
        graph_mod._LOOP_BLOCK_THRESHOLD - 1
    )

    result = graph_mod.agent_node({"messages": [HumanMessage(content="go")], "patch_registry": []})

    assert response.tool_calls == original_calls
    assert isinstance(result["messages"][-1], AIMessage)
    assert result["messages"][-1].id == "ai-1"
    assert [call["id"] for call in result["messages"][-1].tool_calls] == ["kept"]
    tool_ids = [msg.tool_call_id for msg in result["messages"] if isinstance(msg, ToolMessage)]
    assert tool_ids == ["blocked"]
    assert "BLOCKED" in next(msg.content for msg in result["messages"] if isinstance(msg, ToolMessage))
    assert graph_mod.should_continue({"messages": result["messages"], "task_plan": []}) == "tools"


def test_loop_detector_all_blocked_leaves_no_orphan_tool_calls() -> None:
    first = _call("smart_search", "one", {"q": "ads"})
    second = _call("list_files", "two", {"path": "smali"})
    response = AIMessage(content="trying again", id="ai-2", tool_calls=[first, second])
    fake = _RecordingLLM(response)
    _install(fake)
    tracker = graph_mod._get_tool_tracker()
    tracker[f"smart_search:{graph_mod._hash_tool_args(first['args'])}"] = graph_mod._LOOP_BLOCK_THRESHOLD - 1
    tracker[f"list_files:{graph_mod._hash_tool_args(second['args'])}"] = graph_mod._LOOP_BLOCK_THRESHOLD - 1

    result = graph_mod.agent_node({"messages": [HumanMessage(content="go")], "patch_registry": []})
    messages = result["messages"]
    same = next(msg for msg in messages if isinstance(msg, AIMessage) and msg.id == "ai-2")
    assert same.tool_calls == []
    resolved = {msg.tool_call_id for msg in messages if isinstance(msg, ToolMessage)}
    assert resolved == {"one", "two"}
    assert graph_mod.should_continue({"messages": messages, "task_plan": []}) != "tools"


def test_sanitize_does_not_mutate_inputs_and_dedupes_tool_ids() -> None:
    first = AIMessage(
        content="",
        id="ai",
        tool_calls=[_call("read_file", "dup", {}), _call("read_file", "dup", {"x": 1})],
    )
    object.__setattr__(first, "content", None)
    second = AIMessage(content="", id="ai-b", tool_calls=[_call("list_files", "dup", {})])
    tool = ToolMessage(content="ok", tool_call_id="dup", name="read_file", id="tool-1")
    duplicate_tool = ToolMessage(content="again", tool_call_id="dup", name="read_file", id="tool-2")
    original_calls = copy.deepcopy(first.tool_calls)
    original_content = first.content

    sanitized = _sanitize_messages([first, tool, second, duplicate_tool])

    assert first.content is original_content
    assert first.tool_calls == original_calls
    assert len(second.tool_calls) == 1
    seen_ids = [
        call["id"]
        for msg in sanitized
        if isinstance(msg, AIMessage)
        for call in (msg.tool_calls or [])
    ]
    assert seen_ids == ["dup"]
    assert sanitized[0].content == ""
    tool_results = [msg for msg in sanitized if isinstance(msg, ToolMessage)]
    assert len(tool_results) == 1
    assert tool_results[0].tool_call_id == "dup"


def test_old_tool_results_keep_their_id_when_truncated() -> None:
    big = "HEAD" + ("x" * 6000) + "TAIL"
    tool = ToolMessage(content=big, tool_call_id="c1", name="read_file", id="tool-keep")
    history: list = [
        AIMessage(content="", id="call", tool_calls=[_call("read_file", "c1", {})]),
        tool,
    ]
    history.extend(HumanMessage(content=f"note {index}") for index in range(12))
    fake = _RecordingLLM(AIMessage(content="done", id="reply"))
    _install(fake)

    result = graph_mod.agent_node({"messages": history, "patch_registry": []})

    assert tool.content == big
    persisted = [
        msg for msg in result["messages"]
        if isinstance(msg, ToolMessage) and msg.id == "tool-keep"
    ]
    assert len(persisted) == 1
    assert persisted[0].content != big
    assert persisted[0].content.startswith("HEAD")
    assert "chars omitted" in persisted[0].content
    assert persisted[0].tool_call_id == "c1"
    sent = next(msg for msg in fake.seen[0] if getattr(msg, "id", None) == "tool-keep")
    assert sent.content == persisted[0].content


def test_durable_state_moves_off_the_prefix_and_is_cached() -> None:
    calls = {"n": 0}
    original = graph_mod._compose_durable_state

    def _counting(state, registry, tool_msg_count):
        calls["n"] += 1
        return original(state, registry, tool_msg_count)

    graph_mod._compose_durable_state = _counting
    try:
        fake = _RecordingLLM(AIMessage(content="ok"))
        _install(fake)
        state = {
            "messages": [HumanMessage(content="please patch")],
            "patch_registry": [],
            "tool_history": [{"tool": "read_file", "success": True, "summary": "saw it"}],
            "execution_plan": {"tasks": [{"id": 1}], "revision": 1, "mode": "adaptive"},
        }
        graph_mod.agent_node(state)
        graph_mod.agent_node(state)
        sent = fake.seen[0]
        durable_at = next(
            index for index, msg in enumerate(sent)
            if isinstance(msg, HumanMessage) and str(msg.content).startswith("[DURABLE STATE")
        )
        assert isinstance(sent[-1], HumanMessage)
        assert durable_at == len(sent) - 2
        assert calls["n"] == 1
        assert fake.seen[1][durable_at].content == sent[durable_at].content

        state["tool_history"] = [{"tool": "list_files", "success": False, "summary": "changed"}]
        graph_mod.agent_node(state)
        assert calls["n"] == 2

        trailing = {
            "messages": [
                HumanMessage(content="please patch"),
                AIMessage(content="looking"),
                ToolMessage(content="{}", tool_call_id="t", name="read_file"),
            ],
            "patch_registry": [],
            "tool_history": state["tool_history"],
            "execution_plan": state["execution_plan"],
        }
        graph_mod.agent_node(trailing)
        assert str(fake.seen[-1][-1].content).startswith("[DURABLE STATE")
    finally:
        graph_mod._compose_durable_state = original


def test_state_records_keep_newest_and_older_critical() -> None:
    findings = [{"id": index, "severity": "LOW"} for index in range(250)]
    findings[3]["severity"] = "CRITICAL"
    findings[4]["severity"] = "HIGH"
    capped = graph_mod._cap_state_records(findings)
    assert len(capped) == 202
    assert capped[0]["id"] == 3
    assert capped[1]["id"] == 4
    assert capped[-1]["id"] == 249
    assert "execution_plan_summary" in AgentState.__annotations__


def test_prompt_cache_key_only_for_openai() -> None:
    fake = _RecordingLLM(AIMessage(content="ok"))
    _install(fake, api_base_url="https://api.openai.com/v1")
    graph_mod.agent_node({
        "messages": [HumanMessage(content="hi")],
        "patch_registry": [],
        "project_id": "project-7",
    })
    assert {"prompt_cache_key": "project-7"} in [item.get("model_kwargs") for item in fake.binds]

    other = _RecordingLLM(AIMessage(content="ok"))
    _install(other, api_base_url="https://example.invalid/v1")
    graph_mod.agent_node({
        "messages": [HumanMessage(content="hi")],
        "patch_registry": [],
        "project_id": "project-7",
    })
    assert all("model_kwargs" not in item for item in other.binds)


def test_human_review_resolves_every_cancelled_tool() -> None:
    original = AIMessage(
        content="",
        id="review-1",
        tool_calls=[
            _call("apply_smali_patch", "bad", {"patch_plan_json": "  "}),
            _call("read_file", "keep", {"path": "AndroidManifest.xml"}),
        ],
    )
    saved = copy.deepcopy(original.tool_calls)
    result = graph_mod.human_review_node({
        "messages": [original],
        "human_feedback": "",
    })
    assert original.tool_calls == saved
    replaced = next(msg for msg in result["messages"] if isinstance(msg, AIMessage) and msg.id == "review-1")
    assert [call["id"] for call in replaced.tool_calls] == ["keep"]
    cancelled = [msg for msg in result["messages"] if isinstance(msg, ToolMessage)]
    assert [msg.tool_call_id for msg in cancelled] == ["bad"]
    assert "patch_plan_json" in cancelled[0].content
    assert graph_mod.human_review_router({"messages": result["messages"]}) == "tools"

    modify = graph_mod._human_review_resolution(
        AIMessage(
            content="",
            id="review-2",
            tool_calls=[
                _call("apply_smali_patch", "patch", {"patch_plan_json": "{}"}),
                _call("write_file", "write", {"path": "out"}),
            ],
        ),
        [],
        [
            _call("apply_smali_patch", "patch", {"patch_plan_json": "{}"}),
            _call("write_file", "write", {"path": "out"}),
        ],
        kind="modify",
        feedback="modify",
        note="change it",
    )
    cleared = next(msg for msg in modify["messages"] if getattr(msg, "id", None) == "review-2")
    assert cleared.tool_calls == []
    assert {msg.tool_call_id for msg in modify["messages"] if isinstance(msg, ToolMessage)} == {"patch", "write"}
    assert graph_mod.human_review_router({"messages": modify["messages"]}) == "agent"


def test_execution_context_is_registered_per_thread_and_on_workers() -> None:
    first = set_active_execution_context(SimpleNamespace(name="a"), SimpleNamespace(name="pa"), thread_id="thread-a")
    assert execution_context_mod._LEGACY_CONTEXT is first
    second = set_active_execution_context(SimpleNamespace(name="b"), SimpleNamespace(name="pb"), thread_id="thread-b")
    assert execution_context_mod._LEGACY_CONTEXT is second
    seen: dict[str, object] = {}

    def _worker():
        seen["bound"] = bind_worker_execution_context("thread-a")
        seen["active"] = get_active_execution_context()

    worker = threading.Thread(target=_worker)
    worker.start()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert seen["bound"] is first
    assert seen["active"] is first
    token = _ACTIVE_CONTEXT.set(None)
    try:
        assert get_active_execution_context() is second
    finally:
        _ACTIVE_CONTEXT.reset(token)


def test_post_decompile_build_times_out_and_marks_graph_not_ready(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(graph_mod, "_GRAPH_BUILD_TIMEOUT_SEC", 0.2)
    monkeypatch.setattr(graph_mod, "_get_all_smali_dirs", lambda: [tmp_path])
    monkeypatch.setattr(
        graph_mod,
        "_project",
        SimpleNamespace(outputs_dir=tmp_path, jadx_dir=None),
    )

    def _slow(*args, **kwargs):
        time.sleep(2)
        raise AssertionError("build should have timed out")

    monkeypatch.setattr("apk_agent.tools.code_graph.build_code_graph", _slow)
    monkeypatch.setattr("apk_agent.tools.code_graph.save_graph", lambda *args, **kwargs: None)
    monkeypatch.setattr("apk_agent.tools.index_cache.build_code_index", _slow)
    monkeypatch.setattr("apk_agent.tools.index_cache.save_index", lambda *args, **kwargs: None)

    started = time.monotonic()
    try:
        graph_mod._auto_build_graph_and_index()
        raised = False
    except TimeoutError:
        raised = True
    assert raised
    assert time.monotonic() - started < 3

    def _fail(*args, **kwargs):
        raise TimeoutError("graph build timed out")

    monkeypatch.setattr(graph_mod, "_auto_build_graph_and_index", _fail)
    from apk_agent.agent.tools_def import set_tool_context

    set_tool_context(SimpleNamespace(), SimpleNamespace())
    result = graph_mod.tools_postprocess({
        "messages": [
            ToolMessage(
                name="apktool_decompile",
                tool_call_id="decompile-1",
                content='{"success": true}',
            ),
        ],
        "patch_registry": [],
        "patch_results": [],
        "findings": [],
        "tool_history": [],
        "task_plan": [],
        "scratchpad": {},
    })
    assert result["graph_ready"] is False


def test_build_graph_uses_nonthinking_summary_llm_and_schema_tokens(monkeypatch) -> None:
    created: list[dict] = []

    def _fake_get_llm(config, temperature=1.0, **kwargs):
        created.append(kwargs)
        return _RecordingLLM(AIMessage(content="summary"))

    monkeypatch.setattr(graph_mod, "get_llm", _fake_get_llm)
    monkeypatch.setattr(graph_mod, "set_tool_context", lambda *args, **kwargs: None)
    monkeypatch.setattr(graph_mod, "_bound_tool_schema_tokens", lambda: 321)

    graph_mod.build_graph(_config(), SimpleNamespace(id="proj-schema"))

    assert created[1]["enable_thinking"] is False
    assert created[1]["capture_reasoning"] is False
    assert created[1]["max_output_tokens"] == 4096
    assert graph_mod._compactor.summary_llm is not None
    assert graph_mod._compactor.tool_schema_tokens == 321
    assert graph_mod._compactor.context_window == 200_000
