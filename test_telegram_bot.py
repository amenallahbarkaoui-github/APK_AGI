import threading
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage

from apk_agent.telegram_bot import TelegramBotService, TelegramChatState, _acquire_process_lock


class DummyApi:
    def __init__(self):
        self.sent = []
        self.edits = []
        self.actions = []

    def send_message(self, chat_id, text, reply_markup=None, disable_notification=False):
        self.sent.append((chat_id, text, reply_markup, disable_notification))
        return {"message_id": 100 + len(self.sent)}

    def edit_message_text(self, chat_id, message_id, text):
        self.edits.append((chat_id, message_id, text))
        return True

    def send_chat_action(self, chat_id, action):
        self.actions.append((chat_id, action))
        return True


class DummyStore:
    def __init__(self, initial_state=None):
        self.state = initial_state or TelegramChatState()
        self.saved = []

    def get_chat(self, chat_id, _default_thinking=True):
        return self.state

    def save_chat(self, chat_id, state):
        self.state = state
        self.saved.append((chat_id, state))


def make_service(initial_state=None) -> TelegramBotService:
    service = object.__new__(TelegramBotService)
    service.api = DummyApi()
    service.state_store = DummyStore(initial_state)
    service.config = SimpleNamespace(workspace_path="dummy-workspace")
    service.worker_lock = threading.Lock()
    service.active_chat_id = None
    service._outbound_lock = threading.Lock()
    service._status_lock = threading.Lock()
    service._recent_messages = {}
    service._process_lock = None
    service._cancel_event = threading.Event()
    service._worker_running = False
    service._worker_thread = None
    service._turn_generation = 0
    service._live_states = {}
    service._graph_cache = {}
    service._stream_tokens = 0
    service._stream_preview = ""
    service._heartbeat_stop = None
    service._heartbeat_thread = None
    return service


def test_send_message_dedup_suppresses_quick_duplicates() -> None:
    service = make_service()

    service._send_message(1, "Auto mode is now ON.")
    service._send_message(1, "Auto mode is now ON.")

    assert [entry[1] for entry in service.api.sent] == ["Auto mode is now ON."]


def test_set_status_reuses_existing_status_message() -> None:
    service = make_service()
    state = TelegramChatState()

    service._set_status(1, state, "Downloading APK", "Step one", record_event="Downloading APK")
    first_message_id = state.status_message_id
    service._set_status(1, state, "Importing APK", "Step two", record_event="Importing APK")

    assert len(service.api.sent) == 1
    assert len(service.api.edits) == 1
    assert service.api.edits[0][1] == first_message_id
    assert state.status_message_id == first_message_id
    assert state.status_recent_events == ["Downloading APK", "Importing APK"]


def test_process_lock_rejects_second_live_bridge(tmp_path) -> None:
    first_lock = _acquire_process_lock(tmp_path)
    try:
        with pytest.raises(RuntimeError, match="already running"):
            _acquire_process_lock(tmp_path)
    finally:
        first_lock.release()


def test_process_stream_event_updates_status_with_tool_name() -> None:
    service = make_service()
    state = TelegramChatState(current_project_id="project-1", busy=True)
    event = {
        "agent": {
            "messages": [
                AIMessage(
                    content="",
                    tool_calls=[{"name": "read_file", "args": {"path": "AndroidManifest.xml"}, "id": "call-1"}],
                )
            ]
        }
    }

    result = service._process_stream_event(1, state, event)

    assert result is None
    assert len(service.api.sent) == 2
    assert "🔧 read_file(path=AndroidManifest.xml)" in service.api.sent[0][1]
    assert "Running: read_file" in service.api.sent[1][1]
    assert "⚙️ read_file" in state.status_recent_events
    assert service.api.actions == [(1, "typing")]


def test_build_status_text_includes_next_step_and_modes() -> None:
    service = make_service()
    state = TelegramChatState(
        current_project_id="project-1",
        human_mode=True,
        pending_interrupt=True,
        last_artifact_path="outputs/signed-app.apk",
    )

    text = service._build_status_text(state, "Waiting for your reply", "Need approval for patch batch")

    assert "🧠 Human" in text
    assert "❓ Awaiting reply" in text
    assert "📦 Artifact: signed-app.apk" in text
    assert "📝 Detail:" in text
    assert "➡️ Next: reply with your next instruction" in text


def test_start_command_surfaces_quick_controls() -> None:
    service = make_service()

    service._handle_command(1, "/start")

    assert service.api.sent
    text = service.api.sent[0][1]
    reply_markup = service.api.sent[0][2]
    assert "What to do now:" in text
    assert "/auto on" in text
    assert "/human on" in text
    assert reply_markup is not None


def test_load_chat_state_clears_stale_busy_flag(monkeypatch) -> None:
    state = TelegramChatState(
        current_project_id="project-1",
        busy=True,
        pending_interrupt=True,
        task_start_time=123.0,
        current_phase="starting",
        last_tool_name="read_file",
    )
    service = make_service(state)
    updates = []

    monkeypatch.setattr(
        "apk_agent.telegram_bot.load_active_session",
        lambda _workspace: SimpleNamespace(
            started_by="telegram",
            status="idle",
            project_id="project-1",
        ),
    )
    monkeypatch.setattr(
        "apk_agent.telegram_bot.update_active_session",
        lambda _workspace, **fields: updates.append(fields),
    )

    recovered = service._load_chat_state(1)

    assert recovered.busy is False
    assert recovered.pending_interrupt is False
    assert recovered.task_start_time == 0.0
    assert recovered.current_phase == "recovered"
    assert recovered.last_tool_name == ""
    assert recovered.status_recent_events[-1] == "Recovered stale Telegram task state"
    assert updates == [{"status": "idle", "phase": "recovered stale task", "last_tool": ""}]


def test_load_chat_state_preserves_live_busy_flag(monkeypatch) -> None:
    state = TelegramChatState(current_project_id="project-1", busy=True)
    service = make_service(state)
    service.active_chat_id = 1
    service.worker_lock.acquire()

    monkeypatch.setattr("apk_agent.telegram_bot.load_active_session", lambda _workspace: None)

    try:
        recovered = service._load_chat_state(1)
    finally:
        service.worker_lock.release()

    assert recovered.busy is True
    assert service.state_store.saved == []