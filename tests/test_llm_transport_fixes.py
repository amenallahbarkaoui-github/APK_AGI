"""WS1: LLM transport timeouts, streaming deadlines, and output budget."""

from __future__ import annotations

import json
import logging
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
from langchain_core.messages import AIMessage, AIMessageChunk

from apk_agent.config import AppConfig
from apk_agent.llm import provider


class _ListStream(httpx.SyncByteStream):
    def __init__(self, parts: list[bytes]):
        self._parts = list(parts)

    def __iter__(self):
        yield from self._parts


class _RecordingTransport(httpx.BaseTransport):
    def __init__(self, response: httpx.Response):
        self.response = response
        self.body: bytes = b""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.body = request.content
        return self.response


def _drain_reasoning() -> None:
    while provider.pop_last_reasoning() is not None:
        pass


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


@pytest.fixture(autouse=True)
def _reset_transport_state():
    provider._STREAMING_DISABLED = False
    _close_registered_clients()
    _drain_reasoning()
    yield
    provider._STREAMING_DISABLED = False
    _close_registered_clients()
    _drain_reasoning()


def _config(**overrides) -> AppConfig:
    values = dict(
        api_key="test-key",
        api_base_url="https://example.com/v1",
        model_name="anthropic/claude-sonnet-4-6",
        context_window=128_000,
    )
    values.update(overrides)
    return AppConfig(**values)


def test_get_llm_applies_httpx_timeout_and_disables_client_retries() -> None:
    config = _config(
        llm_connect_timeout_sec=11,
        llm_read_timeout_sec=181,
        llm_write_timeout_sec=61,
        llm_call_deadline_sec=222,
    )
    llm = provider.get_llm(config, temperature=0.2, capture_reasoning=False)

    timeout = llm.root_client.timeout
    assert isinstance(timeout, httpx.Timeout)
    assert timeout is not None
    assert timeout.connect == 11
    assert timeout.read == 181
    assert timeout.write == 61
    assert timeout.pool == 10
    assert llm.max_retries == 0
    assert llm.root_client.max_retries == 0
    assert llm.use_responses_api is False
    assert llm.streaming is True
    assert llm.stream_usage is True
    assert isinstance(llm.http_client.timeout, httpx.Timeout)
    assert llm.http_client.timeout.read == 181
    assert llm.root_client._client is llm.http_client
    assert llm.http_client._capture_reasoning is False

    old = llm.http_client
    provider.abort_llm(llm)
    assert old.is_closed
    assert llm.http_client is not old
    assert llm.root_client._client is llm.http_client
    assert not llm.http_client.is_closed
    assert llm.http_client._capture_reasoning is False


def test_output_budget_respects_config_cap_zero_and_caller_cap(monkeypatch) -> None:
    captured: dict = {}

    class DummyChatOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(provider, "ChatOpenAI", DummyChatOpenAI)

    capped = _config(context_window=12_000, llm_max_output_tokens=32768)
    provider.get_llm(capped, temperature=0.4, capture_reasoning=False)
    assert captured["max_tokens"] == 6_000
    assert captured["timeout"].read == 180
    assert captured["max_retries"] == 0
    assert captured["streaming"] is True

    family = _config(context_window=200_000, llm_max_output_tokens=0, model_name="claude-opus")
    provider.get_llm(family, capture_reasoning=False)
    assert captured["max_tokens"] == 65_536

    caller = _config(context_window=128_000, llm_max_output_tokens=32768)
    provider.get_llm(caller, capture_reasoning=False, max_output_tokens=4096)
    assert captured["max_tokens"] == 4096

    thinking_off = _config(model_name="glm-5.1", llm_enable_thinking="false")
    provider.get_llm(thinking_off, capture_reasoning=False)
    assert captured["http_client"]._enable_thinking is False
    assert captured["http_client"]._inject_reasoning_content is True

    no_inject = _config(model_name="glm-5.1", llm_inject_reasoning_content=False)
    provider.get_llm(no_inject, capture_reasoning=False)
    assert captured["http_client"]._enable_thinking is True
    assert captured["http_client"]._inject_reasoning_content is False


def test_budget_for_prompt_caps_to_context_room_with_floor() -> None:
    wide = _config(context_window=128_000, llm_max_output_tokens=32768)
    assert provider.budget_for_prompt(wide, 1000) == 32768

    tight = _config(context_window=10_000, llm_max_output_tokens=32768)
    assert provider.budget_for_prompt(tight, 8000) == 1024

    unset = _config(context_window=0, llm_max_output_tokens=32768)
    assert provider.budget_for_prompt(unset, 100) == 32768


def test_retry_classification_uses_status_codes_not_digit_substrings() -> None:
    assert provider.is_retryable_api_error("needs 65000 tokens to finish") is False
    assert provider.is_retryable_api_error("Server disconnected") is True
    assert provider.is_retryable_api_error("RemoteProtocolError: peer closed") is True
    assert provider.is_retryable_api_error("ReadTimeout: timed out") is True
    assert provider.is_retryable_api_error("connection error") is True
    closed = httpx.ReadError(
        "[WinError 10054] An existing connection was forcibly closed by the remote host"
    )
    assert provider.is_connection_lost_error(closed) is True
    assert provider.is_retryable_api_error(closed) is True
    wrapped = RuntimeError("stream failed")
    wrapped.__cause__ = closed
    assert provider.is_retryable_api_error(wrapped) is True
    assert provider.is_retryable_api_error("resource is not found") is False
    assert provider.is_retryable_api_error("tool_call_id is not found") is True
    assert provider.is_retryable_api_error(provider.LLMDeadlineExceeded("idle", 90)) is True

    class _StatusError(Exception):
        def __init__(self, status_code: int):
            super().__init__("no numeric text")
            self.status_code = status_code

    assert provider.is_retryable_api_error(_StatusError(503)) is True
    assert provider.is_retryable_api_error(_StatusError(404)) is False

    quota = "Error code: 429 - {'error': {'message': 'Usage limit reached for 5'}}"
    assert provider.is_quota_exhausted_error(quota) is True
    assert provider.is_retryable_api_error(quota) is False


def test_blank_and_invalid_env_ints_use_defaults(monkeypatch, tmp_path, caplog) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")
    for name in (
        "MAX_APK_SIZE_MB",
        "CONTEXT_WINDOW",
        "TELEGRAM_POLL_TIMEOUT_SEC",
        "LLM_READ_TIMEOUT_SEC",
        "LLM_MAX_OUTPUT_TOKENS",
        "LLM_STREAMING",
        "LLM_ENABLE_THINKING",
        "LLM_INJECT_REASONING_CONTENT",
    ):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setenv("CONTEXT_WINDOW", "   ")
    monkeypatch.setenv("LLM_READ_TIMEOUT_SEC", "")
    monkeypatch.setenv("MAX_APK_SIZE_MB", "nope")
    monkeypatch.setenv("LLM_MAX_OUTPUT_TOKENS", "4096")
    monkeypatch.setenv("LLM_STREAMING", "false")
    monkeypatch.setenv("LLM_ENABLE_THINKING", "maybe")
    monkeypatch.setenv("LLM_INJECT_REASONING_CONTENT", "0")

    with caplog.at_level(logging.WARNING, logger="apk_agent.config"):
        config = AppConfig.load(str(env_file))

    assert config.context_window == 0
    assert config.llm_read_timeout_sec == 180
    assert config.max_apk_size_mb == 200
    assert config.llm_max_output_tokens == 4096
    assert config.llm_streaming is False
    assert config.llm_enable_thinking == "auto"
    assert config.llm_inject_reasoning_content is False
    assert config.llm_connect_timeout_sec == 10
    assert config.llm_total_deadline_sec == 1800
    warnings = " ".join(caplog.messages)
    assert "CONTEXT_WINDOW" in warnings
    assert "LLM_READ_TIMEOUT_SEC" in warnings
    assert "MAX_APK_SIZE_MB" in warnings
    assert "LLM_ENABLE_THINKING" in warnings


def test_invoke_with_deadline_raises_without_waiting_for_the_call() -> None:
    class _Sleeper:
        def invoke(self, messages):
            time.sleep(5)
            return "late"

    started = time.monotonic()
    with pytest.raises(provider.LLMDeadlineExceeded) as caught:
        provider.invoke_with_deadline(
            _Sleeper(),
            ["hi"],
            llm=SimpleNamespace(),
            deadline_sec=0.4,
        )
    elapsed = time.monotonic() - started
    assert caught.value.limit == "deadline"
    assert elapsed < 1.2

    cancel = threading.Event()
    cancel.set()
    started = time.monotonic()
    with pytest.raises(provider.LLMCancelled):
        provider.invoke_with_deadline(
            _Sleeper(),
            ["hi"],
            llm=SimpleNamespace(),
            deadline_sec=30,
            cancel_event=cancel,
        )
    assert time.monotonic() - started < 0.5


def test_stream_with_deadlines_aggregates_text_and_tool_calls() -> None:
    chunks = [
        AIMessageChunk(content="Hello"),
        AIMessageChunk(content=" world"),
        AIMessageChunk(
            content="",
            tool_call_chunks=[{"name": "do_thing", "args": "", "id": "call_1", "index": 0}],
        ),
        AIMessageChunk(
            content="",
            tool_call_chunks=[{"name": None, "args": "{\"x\": 1}", "id": None, "index": 0}],
        ),
        AIMessageChunk(
            content="",
            response_metadata={"finish_reason": "tool_calls"},
            usage_metadata={"input_tokens": 10, "output_tokens": 4, "total_tokens": 14},
        ),
    ]

    class _Stub:
        def stream(self, messages):
            yield from chunks

    seen: list[tuple[int, str]] = []

    message = provider.stream_with_deadlines(
        _Stub(),
        [],
        llm=SimpleNamespace(),
        first_token_sec=2,
        idle_sec=2,
        total_sec=5,
        on_chunk=lambda tokens, delta: seen.append((tokens, delta)),
    )

    assert isinstance(message, AIMessage)
    assert not isinstance(message, AIMessageChunk)
    assert message.content == "Hello world"
    assert message.tool_calls[0]["name"] == "do_thing"
    assert message.tool_calls[0]["args"] == {"x": 1}
    assert message.tool_calls[0]["id"] == "call_1"
    assert message.response_metadata["finish_reason"] == "tool_calls"
    assert message.usage_metadata["output_tokens"] == 4
    assert [delta for _tokens, delta in seen] == ["Hello", " world", "", "", ""]
    assert seen[-1][0] == 4


def test_stream_idle_timeout_fires_when_a_stream_stalls() -> None:
    class _Stall:
        def stream(self, messages):
            yield AIMessageChunk(content="hi")
            time.sleep(5)

    started = time.monotonic()
    with pytest.raises(provider.LLMDeadlineExceeded) as caught:
        provider.stream_with_deadlines(
            _Stall(),
            [],
            llm=SimpleNamespace(),
            first_token_sec=5,
            idle_sec=0.4,
            total_sec=10,
        )
    assert caught.value.limit == "idle"
    assert time.monotonic() - started < 1.5


def test_slow_steady_stream_is_not_cut_by_the_first_token_timeout() -> None:
    class _Steady:
        def stream(self, messages):
            yield AIMessageChunk(content="a")
            for _ in range(3):
                time.sleep(0.35)
                yield AIMessageChunk(content="b")

    started = time.monotonic()
    message = provider.stream_with_deadlines(
        _Steady(),
        [],
        llm=SimpleNamespace(),
        first_token_sec=0.2,
        idle_sec=0.9,
        total_sec=5,
    )
    elapsed = time.monotonic() - started
    assert message.content == "abbb"
    assert elapsed > 0.2
    assert elapsed < 4


def test_stream_rejection_falls_back_once_and_then_skips_streaming() -> None:
    class _Reject:
        def __init__(self):
            self.stream_calls = 0
            self.invoke_calls = 0

        def stream(self, messages):
            self.stream_calls += 1
            raise RuntimeError("Error code: 400 - streaming is not supported")

        def invoke(self, messages):
            self.invoke_calls += 1
            return AIMessage(content="fallback")

    reject = _Reject()
    message = provider.stream_with_deadlines(
        reject,
        [],
        llm=SimpleNamespace(),
        first_token_sec=2,
        idle_sec=2,
        total_sec=2,
    )
    assert message.content == "fallback"
    assert reject.stream_calls == 1
    assert reject.invoke_calls == 1
    assert provider._STREAMING_DISABLED is True

    class _Second:
        def stream(self, messages):
            raise AssertionError("streaming should be skipped")

        def invoke(self, messages):
            return AIMessage(content="second")

    message = provider.stream_with_deadlines(
        _Second(),
        [],
        llm=SimpleNamespace(),
        first_token_sec=2,
        idle_sec=2,
        total_sec=2,
    )
    assert message.content == "second"

    provider._STREAMING_DISABLED = False

    class _Other:
        def stream(self, messages):
            raise RuntimeError("connection reset by peer")

    with pytest.raises(RuntimeError, match="connection reset"):
        provider.stream_with_deadlines(
            _Other(),
            [],
            llm=SimpleNamespace(),
            first_token_sec=2,
            idle_sec=2,
            total_sec=2,
        )
    assert provider._STREAMING_DISABLED is False


def test_stream_worker_shares_the_caller_reasoning_buffer() -> None:
    class _Mark:
        def stream(self, messages):
            provider._get_reasoning_buffer().append("from-worker")
            yield AIMessageChunk(content="z")

    provider.stream_with_deadlines(
        _Mark(),
        [],
        llm=SimpleNamespace(),
        first_token_sec=2,
        idle_sec=2,
        total_sec=2,
    )
    assert provider.pop_last_reasoning() == "from-worker"


def test_sse_reasoning_deltas_are_captured_without_consuming_the_body() -> None:
    part_one = b'data: {"choices":[{"delta":{"reasoning_content":"think "}}]}\n'
    part_two = b'\ndata: {"choices":[{"delta":{"reasoning_content":"hard"}}]}\n\n'
    part_three = b"data: not-json\n\ndata: [DONE]\n\n"
    payload = part_one + part_two + part_three
    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=_ListStream([part_one[:12], part_one[12:], part_two, part_three]),
    )
    client = provider._PatchedHttpClient(
        transport=_RecordingTransport(response),
        timeout=httpx.Timeout(5.0),
    )
    client._capture_reasoning = True
    try:
        request = httpx.Request(
            "POST",
            "https://example.com/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hi"}]},
        )
        sent = client.send(request, stream=True)
        assert sent.is_stream_consumed is False
        assert not hasattr(sent, "_content")
        assert provider.pop_last_reasoning() is None
        body = b"".join(sent.iter_bytes())
    finally:
        client.close()

    assert body == payload
    assert provider.pop_last_reasoning() == "think hard"


def test_json_reasoning_capture_and_injection_flags() -> None:
    def _send(client: provider._PatchedHttpClient, payload: dict) -> tuple[bytes, httpx.Response]:
        transport = _RecordingTransport(
            httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": "ok", "reasoning_content": "  secret  "}}
                    ]
                },
            )
        )
        client._transport = transport
        request = httpx.Request(
            "POST",
            "https://example.com/v1/chat/completions",
            json=payload,
        )
        response = client.send(request)
        return transport.body, response

    client = provider._PatchedHttpClient(timeout=httpx.Timeout(5.0))
    client._capture_reasoning = True
    client._inject_reasoning_content = True
    client._enable_thinking = False
    try:
        body, response = _send(
            client,
            {"messages": [{"role": "assistant", "content": "hi"}]},
        )
        assert response.json()["choices"][0]["message"]["content"] == "ok"
        assert provider.pop_last_reasoning() == "secret"
        sent = json.loads(body)
        assert sent["messages"][0]["reasoning_content"] == "."
        assert "thinking" not in sent

        client._inject_reasoning_content = False
        client._enable_thinking = True
        body, _response = _send(
            client,
            {"messages": [{"role": "assistant", "content": "hi"}]},
        )
        sent = json.loads(body)
        assert "reasoning_content" not in sent["messages"][0]
        assert sent["thinking"] == {"type": "enabled"}
    finally:
        client.close()
