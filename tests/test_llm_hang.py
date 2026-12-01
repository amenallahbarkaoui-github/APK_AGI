"""Integration coverage for model-call deadlines against a local OpenAI stub."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from langchain_core.messages import HumanMessage

from apk_agent.config import AppConfig
from apk_agent.llm import provider


def _sse(payload: dict | None) -> bytes:
    if payload is None:
        line = "data: [DONE]\n\n"
    else:
        line = "data: " + json.dumps(payload) + "\n\n"
    return line.encode("utf-8")


def _chunk(delta: dict, *, finish_reason: str | None = None) -> dict:
    return {
        "id": "chatcmpl-stub",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "stub-model",
        "choices": [
            {
                "index": 0,
                "delta": delta,
                "finish_reason": finish_reason,
            }
        ],
    }


def _completion(text: str) -> dict:
    return {
        "id": "chatcmpl-stub",
        "object": "chat.completion",
        "created": 0,
        "model": "stub-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


class _StubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            self.server.seen.append(raw)
            mode = self.server.mode
            if mode == "hang":
                self._stall()
                return
            if mode == "idle":
                self._start_sse()
                self._write_chunk(_sse(_chunk({"role": "assistant", "content": "Hi"})))
                self._stall()
                return
            if mode == "steady":
                self._start_sse()
                for _ in range(20):
                    if self.server.stop.is_set():
                        return
                    time.sleep(1)
                    self._write_chunk(_sse(_chunk({"content": "a"})))
                self._write_chunk(_sse(_chunk({}, finish_reason="stop")))
                self._write_chunk(_sse(None))
                self._end_chunks()
                return
            if mode == "reasoning":
                self._start_sse()
                self._write_chunk(_sse(_chunk({"reasoning_content": "think "})))
                self._write_chunk(_sse(_chunk({"reasoning_content": "hard"})))
                self._write_chunk(_sse(_chunk({"content": "The "})))
                self._write_chunk(_sse(_chunk({"content": "answer"})))
                self._write_chunk(_sse(_chunk({}, finish_reason="stop")))
                self._write_chunk(_sse(None))
                self._end_chunks()
                return
            if mode == "reject-stream":
                body = json.loads(raw.decode("utf-8") or "{}")
                if body.get("stream"):
                    self._send_json(
                        400,
                        {
                            "error": {
                                "message": "stream=true is unsupported",
                                "type": "invalid_request_error",
                            }
                        },
                    )
                    return
                self._send_json(200, _completion("fallback-ok"))
                return
            self._send_json(500, {"error": {"message": "unknown mode"}})
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
            return

    def _stall(self) -> None:
        while not self.server.stop.is_set():
            time.sleep(0.05)

    def _start_sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

    def _write_chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n")
        self.wfile.flush()

    def _end_chunks(self) -> None:
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()


class _Server(ThreadingHTTPServer):
    allow_reuse_address = True
    mode = "hang"
    stop: threading.Event
    seen: list[bytes]


def _serve(mode: str) -> _Server:
    server = _Server(("127.0.0.1", 0), _StubHandler)
    server.mode = mode
    server.stop = threading.Event()
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, name=f"llm-stub-{mode}", daemon=True)
    thread.start()
    return server


def _close_server(server: _Server) -> None:
    server.stop.set()
    server.shutdown()
    server.server_close()


def _close_registered_clients() -> None:
    with provider._CLIENTS_LOCK:
        clients = list(provider._CLIENTS.values())
        provider._CLIENTS.clear()
        provider._CALL_DEADLINES.clear()
    for client in clients:
        try:
            client.close()
        except Exception:
            pass


def _drain_reasoning() -> None:
    while provider.pop_last_reasoning() is not None:
        pass


@pytest.fixture(autouse=True)
def _reset_provider_state():
    provider._STREAMING_DISABLED = False
    _close_registered_clients()
    _drain_reasoning()
    yield
    provider._STREAMING_DISABLED = False
    _close_registered_clients()
    _drain_reasoning()


def _config(base_url: str) -> AppConfig:
    return AppConfig(
        api_key="test-key",
        api_base_url=base_url,
        model_name="stub-model",
        context_window=128_000,
        llm_connect_timeout_sec=5,
        llm_read_timeout_sec=30,
        llm_write_timeout_sec=10,
        llm_streaming=True,
        llm_call_deadline_sec=20,
        llm_max_output_tokens=1024,
        llm_enable_thinking="false",
        llm_inject_reasoning_content=False,
    )


def _stream(server: _Server, **deadlines):
    llm = provider.get_llm(_config(f"http://127.0.0.1:{server.server_address[1]}/v1"), temperature=0)
    return provider.stream_with_deadlines(
        llm,
        [HumanMessage(content="hi")],
        llm=llm,
        first_token_sec=deadlines.get("first_token_sec", 5),
        idle_sec=deadlines.get("idle_sec", 5),
        total_sec=deadlines.get("total_sec", 40),
    )


def test_silent_server_raises_first_token_deadline() -> None:
    server = _serve("hang")
    limit = 2.0
    started = time.monotonic()
    try:
        with pytest.raises(provider.LLMDeadlineExceeded) as caught:
            _stream(server, first_token_sec=limit, idle_sec=30, total_sec=30)
        elapsed = time.monotonic() - started
    finally:
        _close_server(server)

    assert caught.value.limit == "first_token"
    assert elapsed < limit + 3


def test_stalled_sse_raises_idle_deadline() -> None:
    server = _serve("idle")
    idle = 2.0
    started = time.monotonic()
    try:
        with pytest.raises(provider.LLMDeadlineExceeded) as caught:
            _stream(server, first_token_sec=8, idle_sec=idle, total_sec=30)
        elapsed = time.monotonic() - started
    finally:
        _close_server(server)

    assert caught.value.limit == "idle"
    assert elapsed < idle + 3


def test_slow_steady_sse_completes() -> None:
    server = _serve("steady")
    started = time.monotonic()
    try:
        message = _stream(server, first_token_sec=5, idle_sec=5, total_sec=40)
        elapsed = time.monotonic() - started
    finally:
        _close_server(server)

    assert message.content == "a" * 20
    assert elapsed >= 18
    assert elapsed < 28


def test_sse_reasoning_deltas_are_captured_and_text_stays_intact() -> None:
    server = _serve("reasoning")
    try:
        message = _stream(server, first_token_sec=5, idle_sec=5, total_sec=20)
    finally:
        _close_server(server)

    assert message.content == "The answer"
    assert provider.pop_last_reasoning() == "think hard"


def test_stream_rejected_falls_back_to_non_streaming_once() -> None:
    server = _serve("reject-stream")
    try:
        message = _stream(server, first_token_sec=5, idle_sec=5, total_sec=20)
        bodies = [json.loads(raw.decode("utf-8")) for raw in server.seen]
    finally:
        _close_server(server)

    assert message.content == "fallback-ok"
    assert [bool(body.get("stream")) for body in bodies] == [True, False]
    assert provider._streaming_is_disabled() is True
