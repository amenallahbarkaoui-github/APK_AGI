"""WS2: model-call deadlines, streaming, cancel, and CLI command behavior."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, ToolMessage

from apk_agent.agent import graph as graph_mod
from apk_agent.agent.orchestrator import (
    Orchestrator,
    _HISTORY_LIMIT,
    _collect_parallel_futures,
    _trim_recent,
)
from apk_agent.cli import (
    _checkpoint_lock_exhausted,
    _next_stream_item,
    _should_auto_continue_after_turn,
    _start_graph_stream,
    _tracker_call,
)
from apk_agent.config import AppConfig
from apk_agent.llm import provider
from apk_agent.parallelism import build_langgraph_run_config


class _FakeLLM:
    def __init__(self, invoke=None, stream=None):
        self._invoke = invoke
        self._stream = stream
        self.invocations: list = []
        self.streams: list = []
        self.bound_tokens: list = []

    def bind(self, **kwargs):
        self.bound_tokens.append(kwargs.get("max_tokens"))
        return self

    def invoke(self, messages):
        self.invocations.append(messages)
        if self._invoke is None:
            raise AssertionError("invoke was not expected")
        return self._invoke(messages, len(self.invocations))

    def stream(self, messages):
        self.streams.append(messages)
        if self._stream is None:
            raise AssertionError("stream was not expected")
        yield from self._stream(messages)


def _config(**overrides) -> AppConfig:
    values = dict(
        api_key="test-key",
        api_base_url="https://example.invalid/v1",
        model_name="unit-test",
        context_window=200_000,
        llm_streaming=False,
        llm_max_retries=0,
        llm_call_deadline_sec=1,
        llm_first_token_timeout_sec=2,
        llm_stream_idle_timeout_sec=2,
        llm_total_deadline_sec=5,
        llm_max_output_tokens=2048,
    )
    values.update(overrides)
    return AppConfig(**values)


def _state(text: str = "hello") -> dict:
    return {"messages": [HumanMessage(content=text)], "patch_registry": []}


def _ai_messages(result: dict) -> list[AIMessage]:
    return [msg for msg in result["messages"] if isinstance(msg, AIMessage)]


@pytest.fixture
def graph_env():
    saved = (
        graph_mod._llm_with_tools,
        graph_mod._raw_llm,
        graph_mod._llm_config,
        graph_mod._compactor,
        graph_mod._model_chunk_hook,
        graph_mod._model_phase_hook,
        provider._STREAMING_DISABLED,
    )
    trackers = {key: dict(value) for key, value in graph_mod._session_tool_trackers.items()}
    nudges = dict(graph_mod._session_nudge_counts)
    graph_mod._compactor = None
    graph_mod.clear_model_cancel()
    graph_mod.set_model_stream_hooks(None, None)
    graph_mod._session_tool_trackers.clear()
    graph_mod._session_nudge_counts.clear()
    provider._STREAMING_DISABLED = False
    yield graph_mod
    (
        graph_mod._llm_with_tools,
        graph_mod._raw_llm,
        graph_mod._llm_config,
        graph_mod._compactor,
        graph_mod._model_chunk_hook,
        graph_mod._model_phase_hook,
        provider._STREAMING_DISABLED,
    ) = saved
    graph_mod._session_tool_trackers.clear()
    graph_mod._session_tool_trackers.update(trackers)
    graph_mod._session_nudge_counts.clear()
    graph_mod._session_nudge_counts.update(nudges)
    graph_mod.clear_model_cancel()


def _install(graph_env, fake: _FakeLLM, **config_overrides) -> None:
    graph_env._llm_with_tools = fake
    graph_env._raw_llm = fake
    graph_env._llm_config = _config(**config_overrides)
    graph_env.clear_model_cancel()


def test_agent_node_deadline_returns_error_message(graph_env) -> None:
    def _slow(messages, count):
        time.sleep(8)
        return AIMessage(content="late")

    fake = _FakeLLM(invoke=_slow)
    _install(graph_env, fake, llm_call_deadline_sec=1, llm_max_retries=0)
    started = time.monotonic()
    result = graph_env.agent_node(_state())
    elapsed = time.monotonic() - started
    message = _ai_messages(result)[-1]
    assert elapsed < 3
    assert message.content.startswith("Model call failed:")
    assert message.content.endswith("or /retry.")
    assert not message.tool_calls


def test_agent_node_respects_retry_count(graph_env) -> None:
    calls = {"n": 0}

    def _boom(messages, count):
        calls["n"] += 1
        raise ConnectionError("Server disconnected")

    fake = _FakeLLM(invoke=_boom)
    phases: list[tuple[str, bool]] = []

    def _on_phase(label, restart=False):
        phases.append((str(label), bool(restart)))

    _install(graph_env, fake, llm_max_retries=1, llm_call_deadline_sec=5)
    graph_env.set_model_stream_hooks(on_phase=_on_phase)
    started = time.monotonic()
    result = graph_env.agent_node(_state())
    elapsed = time.monotonic() - started
    assert calls["n"] == 2
    assert elapsed >= 4
    assert elapsed < 12
    assert ("retrying model (1/1)", True) in phases
    assert _ai_messages(result)[-1].content.startswith("Model call failed:")


def test_agent_node_retries_when_the_provider_closes_the_connection(graph_env, monkeypatch) -> None:
    calls = {"n": 0}
    aborts: list = []

    def _boom(messages, count):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ReadError(
                "[WinError 10054] An existing connection was forcibly closed by the remote host"
            )
        return AIMessage(content="resumed after reconnect")

    monkeypatch.setattr(graph_mod, "_RETRY_BACKOFF_SEC", (0, 0, 0))
    monkeypatch.setattr(graph_mod, "abort_llm", lambda llm: aborts.append(llm))
    fake = _FakeLLM(invoke=_boom)
    _install(graph_env, fake, llm_max_retries=1, llm_call_deadline_sec=5)
    result = graph_env.agent_node(_state())
    assert calls["n"] == 2
    assert aborts == [fake]
    assert _ai_messages(result)[-1].content == "resumed after reconnect"


def test_non_retryable_error_is_not_retried(graph_env) -> None:
    calls = {"n": 0}

    def _boom(messages, count):
        calls["n"] += 1
        raise ValueError("bad request")

    fake = _FakeLLM(invoke=_boom)
    _install(graph_env, fake, llm_max_retries=3)
    started = time.monotonic()
    with pytest.raises(ValueError, match="bad request"):
        graph_env.agent_node(_state())
    assert calls["n"] == 1
    assert time.monotonic() - started < 2


def test_cancel_event_aborts_before_the_model_call(graph_env) -> None:
    def _slow(messages, count):
        time.sleep(8)
        return AIMessage(content="nope")

    fake = _FakeLLM(invoke=_slow)
    _install(graph_env, fake, llm_max_retries=3, llm_call_deadline_sec=30)
    graph_env.request_model_cancel()
    started = time.monotonic()
    result = graph_env.agent_node(_state())
    assert time.monotonic() - started < 2
    assert "cancelled" in _ai_messages(result)[-1].content.lower()
    assert fake.invocations == []


def test_cancel_during_backoff_does_not_wait(graph_env) -> None:
    calls = {"n": 0}

    def _boom(messages, count):
        calls["n"] += 1
        raise ConnectionError("Server disconnected")

    def _on_phase(label, restart=False):
        if str(label).startswith("retrying"):
            graph_env.request_model_cancel()

    fake = _FakeLLM(invoke=_boom)
    _install(graph_env, fake, llm_max_retries=3, llm_call_deadline_sec=5)
    graph_env.set_model_stream_hooks(on_phase=_on_phase)
    started = time.monotonic()
    result = graph_env.agent_node(_state())
    assert time.monotonic() - started < 2
    assert calls["n"] == 1
    assert "cancelled" in _ai_messages(result)[-1].content.lower()


def test_streamed_model_drives_on_chunk_and_returns_tool_calls(graph_env) -> None:
    chunks = [
        AIMessageChunk(
            content="",
            tool_call_chunks=[{"name": "read_file", "args": "", "id": "call_1", "index": 0}],
        ),
        AIMessageChunk(
            content="",
            tool_call_chunks=[{"name": None, "args": "{\"path\": \"A.smali\"}", "id": None, "index": 0}],
        ),
        AIMessageChunk(content="", response_metadata={"finish_reason": "tool_calls"}),
    ]
    seen: list[tuple[int, str]] = []
    fake = _FakeLLM(stream=lambda messages: iter(chunks))
    _install(graph_env, fake, llm_streaming=True, llm_max_retries=0)
    graph_env.set_model_stream_hooks(on_chunk=lambda tokens, delta: seen.append((tokens, delta)))
    result = graph_env.agent_node(_state())
    message = _ai_messages(result)[-1]
    assert seen
    assert message.tool_calls[0]["name"] == "read_file"
    assert message.tool_calls[0]["args"] == {"path": "A.smali"}
    assert message.tool_calls[0]["id"] == "call_1"
    assert not message.invalid_tool_calls
    assert fake.streams


def test_length_text_gets_one_continuation(graph_env) -> None:
    replies = [
        AIMessage(content="Hello ", response_metadata={"finish_reason": "length"}),
        AIMessage(content="world", response_metadata={"finish_reason": "stop"}),
    ]

    def _reply(messages, count):
        return replies[count - 1]

    fake = _FakeLLM(invoke=_reply)
    _install(graph_env, fake, llm_max_output_tokens=2048)
    result = graph_env.agent_node(_state())
    message = _ai_messages(result)[-1]
    assert message.content == "Hello world"
    assert len(fake.invocations) == 2
    assert fake.bound_tokens[0] == 2048
    assert fake.bound_tokens[1] == 4096
    assert any(
        isinstance(item, AIMessage) and "Hello" in str(item.content)
        for item in fake.invocations[1]
    )


def test_length_with_complete_tool_call_is_accepted(graph_env) -> None:
    call = {"name": "read_file", "args": {"path": "Ok.smali"}, "id": "call_ok", "type": "tool_call"}

    def _reply(messages, count):
        return AIMessage(
            content="done",
            tool_calls=[call],
            response_metadata={"finish_reason": "length"},
        )

    fake = _FakeLLM(invoke=_reply)
    _install(graph_env, fake)
    result = graph_env.agent_node(_state())
    message = _ai_messages(result)[-1]
    assert len(fake.invocations) == 1
    assert message.tool_calls[0]["args"] == {"path": "Ok.smali"}
    assert not message.invalid_tool_calls


def test_truncated_tool_call_is_retried_and_never_emitted(graph_env) -> None:
    bad = AIMessage(
        content="",
        tool_calls=[],
        invalid_tool_calls=[{
            "name": "read_file",
            "args": "{\"path\":",
            "id": "call_bad",
            "error": "Malformed JSON",
            "type": "invalid_tool_call",
        }],
        response_metadata={"finish_reason": "length"},
    )
    good = AIMessage(
        content="",
        tool_calls=[{
            "name": "read_file",
            "args": {"path": "Ok.smali"},
            "id": "call_ok",
            "type": "tool_call",
        }],
        response_metadata={"finish_reason": "stop"},
    )
    replies = [bad, good]

    def _reply(messages, count):
        return replies[count - 1]

    fake = _FakeLLM(invoke=_reply)
    _install(graph_env, fake, llm_max_output_tokens=2048)
    result = graph_env.agent_node(_state())
    message = _ai_messages(result)[-1]
    assert len(fake.invocations) == 2
    assert fake.bound_tokens[1] == fake.bound_tokens[0] * 2
    assert message.tool_calls[0]["args"] == {"path": "Ok.smali"}
    assert not message.invalid_tool_calls
    assert all(
        not getattr(item, "invalid_tool_calls", None)
        for item in fake.invocations[1]
        if isinstance(item, AIMessage)
    )


def test_truncated_tool_call_stays_broken_only_as_text(graph_env) -> None:
    bad = AIMessage(
        content="partial",
        invalid_tool_calls=[{
            "name": "read_file",
            "args": "{\"path\":",
            "id": "call_bad",
            "error": "Malformed JSON",
            "type": "invalid_tool_call",
        }],
        response_metadata={"finish_reason": "length"},
    )

    def _reply(messages, count):
        return bad

    fake = _FakeLLM(invoke=_reply)
    _install(graph_env, fake)
    result = graph_env.agent_node(_state())
    message = _ai_messages(result)[-1]
    assert len(fake.invocations) == 2
    assert not message.tool_calls
    assert not message.invalid_tool_calls
    assert "partial" in message.content


def test_recursion_limit_comes_from_the_environment(monkeypatch) -> None:
    monkeypatch.delenv("AGENT_RECURSION_LIMIT", raising=False)
    assert build_langgraph_run_config("thread")["recursion_limit"] == 300
    monkeypatch.setenv("AGENT_RECURSION_LIMIT", "40")
    assert build_langgraph_run_config("thread")["recursion_limit"] == 40
    monkeypatch.setenv("AGENT_RECURSION_LIMIT", "nope")
    assert build_langgraph_run_config("thread")["recursion_limit"] == 300
    monkeypatch.setenv("AGENT_RECURSION_LIMIT", "0")
    assert build_langgraph_run_config("thread")["recursion_limit"] == 300


def test_auto_continue_skips_unmatched_tool_calls() -> None:
    message = AIMessage(
        content="next",
        tool_calls=[{"name": "read_file", "args": {}, "id": "1", "type": "tool_call"}],
    )
    assert _should_auto_continue_after_turn(message, []) is False
    covered = [
        message,
        ToolMessage(content="ok", tool_call_id="1", name="read_file"),
    ]
    assert _should_auto_continue_after_turn(message, [], covered) is True


def test_parallel_wave_timeout_marks_unfinished_tasks() -> None:
    executor = ThreadPoolExecutor(max_workers=2)
    try:
        fast = executor.submit(lambda: {"agent": "recon", "task": "fast", "result": "ok", "success": True})
        slow = executor.submit(time.sleep, 3)
        futures = {
            fast: {"agent": "recon", "task": "fast"},
            slow: {"agent": "scanner", "task": "slow"},
        }
        results, timed_out = _collect_parallel_futures(futures, 0.6)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    by_agent = {item.get("agent"): item for item in results}
    assert timed_out is True
    assert by_agent["recon"]["success"] is True
    assert by_agent["scanner"]["success"] is False
    assert "timed out" in by_agent["scanner"]["result"]


def test_history_helpers_keep_the_last_20_items() -> None:
    items = list(range(25))
    _trim_recent(items)
    assert items == list(range(5, 25))
    assert len(items) == _HISTORY_LIMIT


def test_chat_and_plan_cap_stored_history(monkeypatch) -> None:
    import apk_agent.agent.orchestrator as orchestrator_mod

    project = SimpleNamespace(id="ws2-history", apk_name="app.apk", workspace_path=".")
    Orchestrator._conversation_history_by_project.pop(project.id, None)
    Orchestrator._previous_results_by_project.pop(project.id, None)
    monkeypatch.setattr(orchestrator_mod, "get_llm", lambda *args, **kwargs: SimpleNamespace())
    monkeypatch.setattr(
        orchestrator_mod,
        "invoke_with_deadline",
        lambda *args, **kwargs: AIMessage(content="answer"),
    )
    orch = Orchestrator(_config(), project)
    history = orch._conversation_history()
    history.extend({"role": "user", "content": str(i)} for i in range(19))
    orch.chat("question")
    assert len(orch._conversation_history()) == _HISTORY_LIMIT

    monkeypatch.setattr(
        Orchestrator,
        "_create_plan",
        lambda self, task: {
            "parallel": [],
            "sequential": [{"agent": "recon", "task": f"t{i}"} for i in range(25)],
        },
    )
    monkeypatch.setattr(
        orchestrator_mod,
        "run_sub_agent",
        lambda *args, **kwargs: {
            "agent": "recon",
            "role": "recon",
            "task": "t",
            "result": "ok",
            "success": True,
        },
    )
    orch.plan_and_execute("scan")
    stored = Orchestrator._previous_results_by_project[project.id]
    assert len(stored) == _HISTORY_LIMIT
    assert len(orch._conversation_history()) == _HISTORY_LIMIT
    Orchestrator._conversation_history_by_project.pop(project.id, None)
    Orchestrator._previous_results_by_project.pop(project.id, None)


def test_graph_stream_is_polled_from_the_caller_thread() -> None:
    class _Graph:
        def stream(self, incoming, config=None, stream_mode=None):
            yield {"agent": {"messages": ["one"]}}
            yield {"tools": {"messages": ["two"]}}

    events_queue, thread = _start_graph_stream(_Graph(), {"recursion_limit": 300}, {"x": 1}, False)
    collected = []
    while True:
        kind, payload = _next_stream_item(
            events_queue,
            thread,
            {"sigint_at": 0.0, "cancelled": False},
        )
        if kind == "end":
            break
        assert kind == "event"
        collected.append(payload)
    assert collected == [
        {"agent": {"messages": ["one"]}},
        {"tools": {"messages": ["two"]}},
    ]
    thread.join(timeout=2)
    assert not thread.is_alive()


def test_checkpoint_lock_retry_is_capped() -> None:
    started = 10.0
    assert _checkpoint_lock_exhausted(19, started, 20.0) is False
    assert _checkpoint_lock_exhausted(20, started, 20.0) is True
    assert _checkpoint_lock_exhausted(1, started, started + 30.0) is True


def test_tracker_methods_fall_back_when_missing(monkeypatch) -> None:
    class _Tracker:
        def __init__(self):
            self.label = ""
            self.restart = None

        def set_agent_phase(self, label):
            self.label = label

    tracker = _Tracker()
    monkeypatch.setattr("apk_agent.cli.token_tracker", tracker)
    assert _tracker_call("set_stream_progress", 12, "preview") is None
    assert _tracker_call("set_orphans", ["scan"]) is None
    _tracker_call("set_agent_phase", "waiting for first token", restart=True)
    assert tracker.label == "waiting for first token"
