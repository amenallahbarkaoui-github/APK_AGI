"""WS9: Telegram heartbeat, cancel, 429 backoff, and /new handling."""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import httpx
import pytest
from langchain_core.messages import AIMessage

from apk_agent.config import AppConfig
from apk_agent.llm.provider import LLMDeadlineExceeded
from apk_agent.session import ActiveSession
from apk_agent.telegram_bot import (
    TelegramApi,
    TelegramBotService,
    TelegramChatState,
    _interpret_mode_choice,
    _normalize_command,
)


class _ScriptedTransport(httpx.BaseTransport):
    def __init__(self, responses: list[httpx.Response]):
        self._responses = list(responses)
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        return self._responses.pop(0)


class _FastEvent(threading.Event):
    def wait(self, timeout=None):
        return self.is_set()


def _config(tmp_path) -> AppConfig:
    return AppConfig(
        api_key="test-key",
        api_base_url="https://example.invalid/v1",
        model_name="test-model",
        workspace_root=str(tmp_path),
        telegram_bot_token="123:ABC",
        telegram_allowed_chat_ids=(1,),
        context_window=8000,
    )


@pytest.fixture
def service(tmp_path):
    bot = TelegramBotService(_config(tmp_path))
    yield bot
    bot.api.close()
    bot._stop_heartbeat()


def _api(responses: list[httpx.Response]) -> tuple[TelegramApi, _ScriptedTransport]:
    transport = _ScriptedTransport(responses)
    api = TelegramApi("123:ABC")
    api._client.close()
    api._client = httpx.Client(transport=transport)
    return api, transport


def _ok(message_id: int = 9) -> httpx.Response:
    return httpx.Response(200, json={"ok": True, "result": {"message_id": message_id}})


def _rate_limited(retry_after: float) -> httpx.Response:
    return httpx.Response(
        429,
        json={
            "ok": False,
            "error_code": 429,
            "description": "Too Many Requests",
            "parameters": {"retry_after": retry_after},
        },
    )


def test_normalize_command_strips_bot_suffix() -> None:
    assert _normalize_command("/stop@MyBot") == ("/stop", "")
    assert _normalize_command("/auto@apk_agent_bot on") == ("/auto", "on")
    assert _normalize_command("/context@Bot 128000") == ("/context", "128000")
    assert _normalize_command("/HELP@bot") == ("/help", "")
    assert _interpret_mode_choice("/human@bot on") == "human"
    assert _interpret_mode_choice("auto") == "auto"


def test_help_command_accepts_bot_suffix(service: TelegramBotService) -> None:
    sent: list[str] = []
    service._send_message = lambda chat_id, text, **kwargs: sent.append(text)
    service._handle_command(1, "/help@apk_agent_bot")
    assert sent
    assert "Command Deck" in sent[0]
    assert "/stop" in sent[0]


def test_stop_command_sets_cancel_and_aborts_llm(service: TelegramBotService) -> None:
    sent: list[str] = []
    aborted: list[str] = []
    service._send_message = lambda chat_id, text, **kwargs: sent.append(text)
    service._abort_active_llm = lambda: aborted.append("aborted")
    service._cancel_active_tools = lambda: aborted.append("tools")
    service._handle_command(1, "/stop@MyBot")
    assert sent == ["Nothing is running."]
    assert not service._cancel_event.is_set()

    service._worker_running = True
    service.active_chat_id = 1
    service._handle_command(1, "/stop@MyBot")
    assert service._cancel_event.is_set()
    assert aborted == ["aborted", "tools"]
    assert any("Stopping" in text for text in sent)


def test_request_honors_429_retry_after(monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("apk_agent.telegram_bot.time.sleep", lambda seconds: sleeps.append(seconds))
    api, transport = _api([_rate_limited(7), _ok()])
    try:
        result = api.send_message(1, "hello")
    finally:
        api.close()
    assert result == {"message_id": 9}
    assert transport.calls == 2
    assert sleeps == [7.0]


def test_request_caps_retry_after_at_60_seconds(monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("apk_agent.telegram_bot.time.sleep", lambda seconds: sleeps.append(seconds))
    api, transport = _api([_rate_limited(120), _ok(4)])
    try:
        result = api.send_message(2, "hello")
    finally:
        api.close()
    assert result == {"message_id": 4}
    assert transport.calls == 2
    assert sleeps == [60.0]


def test_request_stops_after_three_429_retries(monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("apk_agent.telegram_bot.time.sleep", lambda seconds: sleeps.append(seconds))
    api, transport = _api([_rate_limited(2), _rate_limited(2), _rate_limited(2), _rate_limited(2)])
    try:
        with pytest.raises(RuntimeError, match="429"):
            api.send_message(1, "hello")
    finally:
        api.close()
    assert transport.calls == 4
    assert sleeps == [2.0, 2.0, 2.0]


def test_outbound_sends_keep_one_second_gap_per_chat(monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("apk_agent.telegram_bot.time.sleep", lambda seconds: sleeps.append(seconds))
    api, transport = _api([_ok(1), _ok(2), _ok(3)])
    try:
        api.send_message(5, "one")
        api.send_message(5, "two")
        api.send_message(9, "other chat")
    finally:
        api.close()
    assert transport.calls == 3
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(1.0, abs=0.05)


def test_context_command_updates_service_config(service: TelegramBotService) -> None:
    service._send_message = lambda *args, **kwargs: {"message_id": 1}
    service._handle_command(1, "/context@apkbot 64000")
    assert service.config.context_window == 64000


def test_awaiting_mode_choice_blocks_the_task(service: TelegramBotService) -> None:
    state = service._load_chat_state(1)
    state.current_project_id = "project-1"
    state.awaiting_mode_choice = True
    service.state_store.save_chat(1, state)
    sent: list[str] = []
    service._send_message = lambda chat_id, text, **kwargs: sent.append(text)
    service._handle_text(1, "full security audit")
    assert service._worker_running is False
    assert any("Choose a mode" in text for text in sent)

    service._handle_text(1, "/auto@bot on")
    saved = service.state_store.get_chat(1)
    assert saved.auto_mode is True
    assert saved.awaiting_mode_choice is False
    assert saved.current_project_id == "project-1"


def test_new_clears_session_and_does_not_autolink(service: TelegramBotService, monkeypatch) -> None:
    cleared: list[str] = []
    monkeypatch.setattr(
        "apk_agent.telegram_bot.clear_active_session",
        lambda root: cleared.append(str(root)),
    )
    monkeypatch.setattr(
        "apk_agent.telegram_bot.load_active_session",
        lambda root: ActiveSession(project_id="cli-project", apk_name="app.apk", started_by="cli"),
    )
    service.pm.open_project = lambda project_id: SimpleNamespace(id=project_id, apk_name="app.apk")
    sent: list[str] = []
    service._send_message = lambda chat_id, text, **kwargs: sent.append(text) or {"message_id": 1}

    state = service._load_chat_state(1)
    state.current_project_id = "old-project"
    service.state_store.save_chat(1, state)
    service._worker_running = True
    service.active_chat_id = 1
    service._handle_command(1, "/new@apk_agent_bot")

    assert cleared
    assert service._cancel_event.is_set()
    saved = service.state_store.get_chat(1)
    assert saved.current_project_id == ""
    assert saved.block_autolink is True
    assert saved.busy is False

    service._handle_text(1, "audit the apk")
    assert any("No active project" in text for text in sent)
    assert not any("Auto-linked" in text for text in sent)
    assert service.state_store.get_chat(1).current_project_id == ""


def test_progress_snapshot_reads_tracker_and_orphans(service: TelegramBotService, monkeypatch) -> None:
    service._stream_tokens = 11
    tracker = SimpleNamespace(_agent_phase="model generating", turn_completion_tokens=4, _stream_tokens=40)
    monkeypatch.setattr("apk_agent.ui.token_tracker", tracker)
    calls = {"n": 0}

    def listed():
        calls["n"] += 1
        return ["jadx (restart is the only way to free it)"]

    monkeypatch.setattr("apk_agent.progress.list_orphans", listed)
    phase, tokens, orphans = service._progress_snapshot()
    assert phase == "model generating"
    assert tokens == 40
    assert orphans == ["jadx (restart is the only way to free it)"]
    assert calls["n"] == 1

    captured: dict[str, str] = {}

    def set_status(chat_id, state, headline, detail="", **kwargs):
        captured["headline"] = headline
        captured["detail"] = detail

    state = TelegramChatState(busy=True, task_start_time=time.time(), current_phase="starting")
    state._generation = service._turn_generation
    service._live_states[1] = state
    service._set_status = set_status
    service._edit_heartbeat(1)
    assert "model generating" in captured["headline"]
    assert "Streamed tokens: 40" in captured["detail"]
    assert "jadx" in captured["detail"]
    assert "Elapsed:" in captured["detail"]


def test_graph_cache_rebuilds_only_on_project_or_config_change(service: TelegramBotService, monkeypatch) -> None:
    calls: list[int] = []
    closed: list[object] = []

    class _Checkpoint:
        def close(self) -> None:
            closed.append(self)

    def fake_build(config, project, checkpointer=None):
        calls.append(config.context_window)
        return SimpleNamespace(project_id=project.id), checkpointer

    monkeypatch.setattr("apk_agent.agent.graph.build_graph", fake_build)
    monkeypatch.setattr("apk_agent.telegram_bot.get_sqlite_checkpointer", lambda path: _Checkpoint())
    monkeypatch.setattr("apk_agent.agent.tools_def.set_tool_context", lambda *args, **kwargs: None)
    project = SimpleNamespace(id="p1", workspace_path=str(service.config.workspace_path))
    first, _ = service._get_cached_graph(project)
    second, _ = service._get_cached_graph(project)
    assert first is second
    assert calls == [8000]
    service.config.context_window = 16000
    third, _ = service._get_cached_graph(project)
    assert third is not first
    assert calls == [8000, 16000]
    assert closed


def test_stream_winerror_retry_is_capped(service: TelegramBotService) -> None:
    class _Graph:
        def __init__(self):
            self.calls = 0

        def stream(self, *args, **kwargs):
            self.calls += 1
            exc = OSError("checkpoint locked")
            exc.winerror = 32
            raise exc

    graph = _Graph()
    service._turn_generation = 7
    cancel = _FastEvent()
    with pytest.raises(OSError):
        list(
            service._iter_graph_events(
                graph,
                {},
                {},
                is_resume=False,
                cancel_event=cancel,
                generation=7,
            )
        )
    assert graph.calls == 20


def test_stream_does_not_retry_deadline_errors(service: TelegramBotService) -> None:
    class _Graph:
        def __init__(self):
            self.calls = 0

        def stream(self, *args, **kwargs):
            self.calls += 1
            raise LLMDeadlineExceeded("first token")

    graph = _Graph()
    service._turn_generation = 3
    with pytest.raises(LLMDeadlineExceeded):
        list(
            service._iter_graph_events(
                graph,
                {},
                {},
                is_resume=False,
                cancel_event=_FastEvent(),
                generation=3,
            )
        )
    assert graph.calls == 1


def test_stream_retries_transient_errors_with_a_cap(service: TelegramBotService) -> None:
    class _Graph:
        def __init__(self):
            self.calls = 0

        def stream(self, *args, **kwargs):
            self.calls += 1
            raise RuntimeError("Server disconnected")

    graph = _Graph()
    service._turn_generation = 4
    with pytest.raises(RuntimeError, match="disconnected"):
        list(
            service._iter_graph_events(
                graph,
                {},
                {},
                is_resume=False,
                cancel_event=_FastEvent(),
                generation=4,
            )
        )
    assert graph.calls == 4


def test_process_stream_event_continues_when_send_fails(service: TelegramBotService) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("telegram down")

    service._send_message = boom
    service._set_status = lambda *args, **kwargs: None
    service._send_chat_action = lambda *args, **kwargs: None
    result = service._process_stream_event(
        1,
        TelegramChatState(),
        {"agent": {"messages": [AIMessage(content="hello from the model")]}},
    )
    assert result is None


def test_document_import_does_not_block_the_poll_handler(service: TelegramBotService) -> None:
    release = threading.Event()
    download_entered = threading.Event()
    handler_returned = threading.Event()
    service._bind_turn_controls = lambda: service._cancel_event
    service._set_status = lambda *args, **kwargs: None
    service._send_message = lambda *args, **kwargs: {"message_id": 1}
    service._send_chat_action = lambda *args, **kwargs: None

    def get_file(file_id: str) -> dict[str, str]:
        download_entered.set()
        assert release.wait(3)
        return {"file_path": "documents/a.apk"}

    service.api.get_file = get_file
    service.api.download_file = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("stopped"))

    def invoke() -> None:
        service._handle_document(
            1,
            {"document": {"file_id": "file-1", "file_name": "sample.apk", "file_size": 128}},
        )
        handler_returned.set()

    thread = threading.Thread(target=invoke)
    thread.start()
    assert download_entered.wait(3)
    assert handler_returned.wait(1)
    release.set()
    thread.join(2)
    if service._worker_thread is not None:
        service._worker_thread.join(3)


def test_only_one_turn_starts_when_messages_race(service: TelegramBotService) -> None:
    state = service._load_chat_state(1)
    state.current_project_id = "project-1"
    service.state_store.save_chat(1, state)
    service._bind_turn_controls = lambda: service._cancel_event
    service._set_status = lambda *args, **kwargs: None
    service._send_message = lambda *args, **kwargs: {"message_id": 1}
    started: list[str] = []

    def fake_run(chat_id: int, text: str, resume: bool, generation: int) -> None:
        started.append(text)
        time.sleep(0.2)

    service._run_turn = fake_run
    barrier = threading.Barrier(2)

    def go(text: str) -> None:
        barrier.wait(2)
        service._handle_text(1, text)

    threads = [threading.Thread(target=go, args=(text,)) for text in ("one", "two")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(3)
    if service._worker_thread is not None:
        service._worker_thread.join(3)
    assert started == ["one"] or started == ["two"]
    assert len(started) == 1
