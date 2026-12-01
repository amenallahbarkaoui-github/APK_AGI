"""WS4: compaction boundaries, context meter, and live status rendering."""

from __future__ import annotations

import threading
import time

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from apk_agent.compactor import (
    Compactor,
    _sanitize_compacted,
    count_message_tokens,
)
from apk_agent.progress import (
    ProgressManager,
    ToolCancelled,
    cancel_task,
    check_cancelled,
    list_orphans,
    set_current_task,
)
from apk_agent.ui import (
    _LIVE_REFRESH_HZ,
    _context_color,
    _live_progress_listener,
    context_usage_percent,
    live_bar,
    print_ai_message,
    print_thinking,
    token_tracker,
)


class _SummaryLLM:
    def __init__(self, content: str = "structured summary of the analysis"):
        self.content = content
        self.calls = 0

    def invoke(self, messages):
        self.calls += 1
        return AIMessage(content=self.content)


class _SlowLLM:
    def __init__(self):
        self.llm_call_deadline_sec = 0.4
        self.calls = 0

    def invoke(self, messages):
        self.calls += 1
        time.sleep(5)
        return AIMessage(content="too late")


class _ExplodingLLM:
    def invoke(self, messages):
        raise RuntimeError("primary model must not run")


def _tool_call(name: str, call_id: str) -> dict:
    return {"name": name, "id": call_id, "args": {"path": "A.smali"}}


def _assert_tool_pairs(messages) -> None:
    seen: set[str] = set()
    for msg in messages:
        if isinstance(msg, AIMessage):
            seen.update(tc.get("id") for tc in msg.tool_calls if tc.get("id"))
        if isinstance(msg, ToolMessage):
            assert msg.tool_call_id in seen


def test_token_count_and_emergency_run_before_message_gate() -> None:
    compactor = Compactor(token_threshold=100, keep_recent=2)
    huge = [HumanMessage(content="x" * 4000)]
    assert len(huge) < 30
    assert compactor.should_compact(huge) is True
    assert compactor.last_token_count > 0

    quiet = Compactor(token_threshold=10**9, keep_recent=2)
    assert quiet.should_compact([HumanMessage(content="hello")]) is False
    assert quiet.last_token_count > 0


def test_cooldown_is_skipped_while_over_threshold() -> None:
    messages = [HumanMessage(content=f"apk finding {i} in smali class") for i in range(30)]
    counted = count_message_tokens(messages)
    compactor = Compactor(token_threshold=counted, keep_recent=2)
    compactor._last_compact_msg_count = len(messages)
    assert compactor.should_compact(messages) is True
    assert compactor.last_token_count < int(compactor.token_threshold * 1.5)

    under = Compactor(token_threshold=counted + 500, keep_recent=2)
    under._last_compact_msg_count = len(messages)
    assert under.should_compact(messages) is False


def test_tool_schema_tokens_count_toward_compaction() -> None:
    messages = [HumanMessage(content=f"apk finding {i} in smali class") for i in range(30)]
    counted = count_message_tokens(messages)
    compactor = Compactor(token_threshold=counted + 50, keep_recent=2)
    assert compactor.should_compact(messages) is False
    compactor.set_tool_schema_tokens(80)
    assert compactor.should_compact(messages) is True


def test_compaction_reduces_below_threshold_and_records_new_length() -> None:
    compactor = Compactor(token_threshold=400, keep_recent=2)
    messages: list = [SystemMessage(content="sys")]
    messages.append(HumanMessage(content="H" * 4000))
    messages.append(AIMessage(content="A" * 4000))
    messages.append(AIMessage(content="call", tool_calls=[_tool_call("read_file", "tail")]))
    messages.append(ToolMessage(content="T" * 8000, tool_call_id="tail", name="read_file"))

    result = compactor.compact(messages, _ExplodingLLM())

    assert count_message_tokens(result) + compactor.tool_schema_tokens < compactor.token_threshold
    assert compactor._last_compact_msg_count == len(result)
    assert compactor._last_compact_msg_count < len(messages)
    _assert_tool_pairs(result)


def test_keep_recent_tail_starts_on_a_tool_pair_boundary() -> None:
    ai = AIMessage(content="reading", tool_calls=[_tool_call("read_file", "c1")])
    tool = ToolMessage(content="method body stays", tool_call_id="c1", name="read_file")
    messages = [
        SystemMessage(content="sys"),
        HumanMessage(content="inspect the target"),
        AIMessage(content="starting"),
        ai,
        tool,
    ]
    summary = _SummaryLLM("kept the finding at A.smali")
    compactor = Compactor(token_threshold=100_000, keep_recent=1, summary_llm=summary)

    result = compactor.compact(messages, _ExplodingLLM())

    assert summary.calls >= 1
    assert any(isinstance(msg, ToolMessage) and msg.tool_call_id == "c1" for msg in result)
    assert any(
        isinstance(msg, AIMessage) and any(tc.get("id") == "c1" for tc in msg.tool_calls)
        for msg in result
    )
    summary_at = next(
        index
        for index, msg in enumerate(result)
        if isinstance(msg, HumanMessage) and "Auto-Compact Summary" in str(msg.content)
    )
    assert not isinstance(result[summary_at + 1], ToolMessage)
    _assert_tool_pairs(result)
    assert compactor._last_compact_msg_count == len(result)


def test_sanitize_strips_tool_calls_whose_results_are_gone() -> None:
    ai = AIMessage(
        content="batch",
        tool_calls=[_tool_call("read_file", "keep"), _tool_call("search", "drop")],
    )
    tool = ToolMessage(content="ok", tool_call_id="keep", name="read_file")
    cleaned = _sanitize_compacted([ai, tool])
    assert [tc["id"] for tc in cleaned[0].tool_calls] == ["keep"]
    assert cleaned[1].tool_call_id == "keep"


def test_summary_llm_is_optional_and_uses_deadline() -> None:
    ai = AIMessage(content="reading", tool_calls=[_tool_call("read_file", "c1")])
    tool = ToolMessage(content="body", tool_call_id="c1", name="read_file")
    messages = [
        HumanMessage(content="inspect"),
        AIMessage(content="notes"),
        ai,
        tool,
    ]
    preferred = _SummaryLLM("from the summary model")
    compactor = Compactor(token_threshold=100_000, keep_recent=1)
    result = compactor.compact(messages, _ExplodingLLM(), summary_llm=preferred)
    assert preferred.calls >= 1
    assert any("from the summary model" in str(msg.content) for msg in result)

    bound = Compactor(token_threshold=100_000, keep_recent=1, summary_llm=preferred)
    preferred.calls = 0
    bound.compact(messages, _ExplodingLLM())
    assert preferred.calls >= 1

    slow = _SlowLLM()
    started = time.monotonic()
    trimmed = Compactor(token_threshold=100_000, keep_recent=1).compact(messages, slow)
    elapsed = time.monotonic() - started
    assert elapsed < 3
    assert slow.calls >= 1
    assert any("Context Trimmed" in str(msg.content) for msg in trimmed)


def test_short_history_does_not_move_compact_cursor() -> None:
    compactor = Compactor(token_threshold=100_000, keep_recent=20)
    messages = [HumanMessage(content="a"), AIMessage(content="b")]
    assert compactor.compact(messages, _ExplodingLLM()) is messages
    assert compactor._last_compact_msg_count == 0


def test_context_percent_uses_window_not_threshold() -> None:
    compactor = Compactor(token_threshold=100_000, context_window=200_000)
    compactor.last_token_count = 100_000
    assert context_usage_percent(compactor, provider_input=0) == 50
    assert context_usage_percent(compactor, provider_input=40_000) == 20

    compactor.last_token_count = 80_000
    compactor.set_tool_schema_tokens(20_000)
    assert context_usage_percent(compactor, provider_input=0) == 50
    assert _context_color(50) == "green"
    assert _context_color(70) == "yellow"
    assert _context_color(90) == "red"

    import apk_agent.agent.graph as graph

    previous = graph._compactor
    token_tracker.start_turn()
    token_tracker.last_input_tokens = 0
    try:
        graph._compactor = compactor
        rendered = live_bar._render().plain
    finally:
        graph._compactor = previous
        token_tracker.start_turn()
    assert "ctx 50%" in rendered
    assert "ctx 100%" not in rendered


def test_stream_phase_orphans_and_refresh_are_thread_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _LIVE_REFRESH_HZ == 2
    token_tracker.start_turn()
    token_tracker.set_agent_phase("waiting for first token")
    started = token_tracker.copy_render_state()["agent_phase_start"]
    time.sleep(0.05)
    token_tracker.set_agent_phase("waiting for first token", restart=False)
    assert token_tracker.copy_render_state()["agent_phase_start"] == started
    token_tracker.set_agent_phase("waiting for first token", restart=True)
    assert token_tracker.copy_render_state()["agent_phase_start"] > started

    preview = "START" + ("y" * 100) + "END\nmore"
    token_tracker.set_stream_progress(1240, preview)
    plain = live_bar._render().plain
    tail = (" ".join(preview.split()))[-60:]
    assert "model generating 1240 tok" in plain
    assert f"model generating 1240 tok 0s  {tail}" in plain
    assert "START" not in plain

    token_tracker.set_orphans(["", "scan_smali", "index_build"])
    rendered = live_bar._render()
    assert "background: scan_smali still finishing" in rendered.plain
    assert "background: index_build still finishing" in rendered.plain
    start = rendered.plain.index("background:")
    end = rendered.plain.index("still finishing") + len("still finishing")
    styles = [
        str(span.style)
        for span in rendered.spans
        if span.start < end and span.end > start
    ]
    assert any("yellow" in style.lower() for style in styles)

    def fail_refresh() -> None:
        raise AssertionError("listener refreshed the live bar")

    monkeypatch.setattr("apk_agent.ui.live_bar.update", fail_refresh)

    class _Task:
        name = "scan_smali"
        progress_pct = 12.0
        metadata = {"detail": "files"}

    _live_progress_listener("update", _Task())

    errors: list[BaseException] = []

    def hammer(index: int) -> None:
        try:
            for step in range(40):
                token_tracker.set_stream_progress(step, f"preview {index}-{step} " + ("q" * 70))
                token_tracker.set_agent_phase("model generating", restart=(step % 7 == 0))
                token_tracker.set_orphans([f"tool-{index}"])
                live_bar._render()
        except BaseException as exc:
            errors.append(exc)

    workers = [threading.Thread(target=hammer, args=(index,)) for index in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    token_tracker.start_turn()
    assert errors == []


def test_markdown_render_caps_long_ai_and_thinking(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[str] = []

    def fake_markdown(text: str) -> str:
        captured.append(text)
        return text

    monkeypatch.setattr("apk_agent.ui.Markdown", fake_markdown)
    monkeypatch.setattr("apk_agent.ui.console.print", lambda *args, **kwargs: None)
    print_ai_message("a" * 25_000)
    print_thinking("b" * 25_000)
    assert len(captured) == 2
    assert all(len(text) < 20_100 for text in captured)
    assert "a" * 25_000 not in captured[0]
    assert "b" * 25_000 not in captured[1]


def test_progress_listener_dedupes_and_cancel_api_remains() -> None:
    manager = ProgressManager()
    seen: list[str] = []

    def callback(event: str, task) -> None:
        seen.append(event)

    manager.add_listener(callback)
    manager.add_listener(callback)
    manager.start_task("ws4-listener", "scan")
    assert seen == ["start"]

    set_current_task("ws4-cancel-check")
    cancel_task("ws4-cancel-check")
    with pytest.raises(ToolCancelled):
        check_cancelled()
    set_current_task(None)
    assert isinstance(list_orphans(), list)
