"""LLM provider — configurable OpenAI-compatible API."""

from __future__ import annotations

import contextlib
import contextvars
import json as _json
import logging
import queue
import re
import threading
import time
import weakref
from collections import deque
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Callable, Literal

if TYPE_CHECKING:
    from apk_agent.config import AppConfig

import httpx
from langchain_core.messages import AIMessage, AIMessageChunk
from langchain_openai import ChatOpenAI

from apk_agent.config import normalize_api_base_url

logger = logging.getLogger("apk_agent.llm")

# ---------------------------------------------------------------------------
# Reasoning / thinking content capture
# ---------------------------------------------------------------------------
# Many providers (Nine Router, DeepSeek, GLM) return model reasoning in
# non-standard fields (``reasoning_text``, ``reasoning_content``,
# ``thinking``).  The OpenAI SDK drops these since they're not in the
# Pydantic model.  We capture them at the HTTP layer and expose via
# ``pop_last_reasoning()`` so the CLI can render them in a blue box.
# ---------------------------------------------------------------------------
_reasoning_buffer_var: ContextVar[deque[str] | None] = ContextVar(
    "apk_agent_reasoning_buffer",
    default=None,
)
_reasoning_capture_enabled: ContextVar[bool] = ContextVar(
    "apk_agent_reasoning_capture_enabled",
    default=True,
)

_QUOTA_EXHAUSTED_MARKERS = (
    "usage limit reached",
    "insufficient_quota",
    "quota exhausted",
    "quota exceeded",
    "api key limit",
    "credit balance",
    "out of credits",
    "not enough credits",
    "billing hard limit",
    "spending limit",
    "plan limit reached",
)

_RETRYABLE_STATUS_RE = re.compile(r"\b(429|500|502|503|504)\b")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

_RETRYABLE_API_MARKERS = (
    "rate_limit",
    "rate limit",
    "bad gateway",
    "fetch failed",
    "service unavailable",
    "overloaded",
    "internal server error",
    "tool name is required",
    "must be in json format",
    "invalidparameter",
    "invalid_parameter_error",
    "tool_call_id",
    "connection error",
    "server disconnected",
    "timed out",
    "timeout",
    "remoteprotocolerror",
    "readtimeout",
)

_CONNECTION_LOST_MARKERS = (
    "forcibly closed",
    "connection reset",
    "connection aborted",
    "broken pipe",
    "winerror 10054",
    "winerror 10053",
    "winerror 10060",
    "readerror",
    "peer closed",
    "incomplete chunked read",
    "server disconnected",
    "connection error",
)

_CONNECTION_LOST_TYPE_NAMES = frozenset({
    "ReadError",
    "WriteError",
    "ConnectError",
    "NetworkError",
    "RemoteProtocolError",
    "ConnectTimeout",
    "ReadTimeout",
    "WriteTimeout",
    "PoolTimeout",
    "CloseError",
    "ProtocolError",
})

_CONNECTION_LOST_WINERRORS = frozenset({10053, 10054, 10060})

_OUTPUT_TOKEN_FLOOR = 1024
_PROMPT_TOKEN_RESERVE = 2048
_POLL_SLICE_SEC = 0.5

_CLIENTS: dict[int, httpx.Client] = {}
_CALL_DEADLINES: dict[int, float] = {}
_CLIENTS_LOCK = threading.Lock()
_STREAMING_DISABLED = False
_STREAMING_LOCK = threading.Lock()


class LLMDeadlineExceeded(Exception):
    """A model call exceeded its deadline."""

    def __init__(self, limit: str, timeout_sec: float | None = None):
        self.limit = limit
        self.timeout_sec = timeout_sec
        if timeout_sec is None:
            message = f"LLM deadline exceeded: {limit}"
        else:
            message = f"LLM deadline exceeded: {limit} ({timeout_sec:g}s)"
        super().__init__(message)


class LLMCancelled(Exception):
    """A model call was cancelled by the caller."""

    def __init__(self, message: str = "LLM call cancelled"):
        super().__init__(message)


def _get_reasoning_buffer() -> deque[str]:
    """Return the current logical reasoning buffer for this execution flow."""
    buffer = _reasoning_buffer_var.get()
    if buffer is None:
        buffer = deque(maxlen=20)
        _reasoning_buffer_var.set(buffer)
    return buffer


# ---------------------------------------------------------------------------
# Fixes for aimlapi.com proxy compatibility
# ---------------------------------------------------------------------------
# Fix 1: Some providers reject null ``content`` on assistant tool-call
#         messages.  Patch _convert_message_to_dict to default to "".
# Fix 2: For thinking/reasoning models (Claude, Kimi K2, …) the proxy
#         requires ``reasoning_content`` on every assistant message.
#         A custom httpx Client subclass injects it at send()-time so the
#         field survives all upstream serialisation.
# ---------------------------------------------------------------------------
import langchain_openai.chat_models.base as _oai_base

# -- Fix 1 --------------------------------------------------------------------
_original_convert = _oai_base._convert_message_to_dict


def _patched_convert_message_to_dict(
    message,
    api: Literal["chat/completions", "responses"] = "chat/completions",
):
    result = _original_convert(message, api=api)
    if result.get("content") is None:
        result["content"] = ""
    return result


_oai_base._convert_message_to_dict = _patched_convert_message_to_dict


# -- Fix 2 --------------------------------------------------------------------
def pop_last_reasoning() -> str | None:
    """Pop the most recent reasoning/thinking text captured from the API.

    Returns *None* if there is nothing to show.  Called by the CLI after
    each AIMessage to render the blue thinking panel.
    """
    buffer = _get_reasoning_buffer()
    return buffer.popleft() if buffer else None


def is_quota_exhausted_error(error: object) -> bool:
    """Return True for non-retryable provider quota or usage-limit errors."""
    err_str = str(error).lower()
    if any(marker in err_str for marker in _QUOTA_EXHAUSTED_MARKERS):
        return True

    quota_hints = ("quota", "credits", "credit", "balance", "billing")
    if any(hint in err_str for hint in quota_hints) and any(code in err_str for code in ("403", "429", "forbidden", "limit")):
        return True

    return False


def _error_status_code(error: object) -> int | None:
    status = getattr(error, "status_code", None)
    if isinstance(status, int):
        return status
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", None)
    if isinstance(status, int):
        return status
    return None


def _iter_error_chain(error: object):
    seen: set[int] = set()
    current = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = getattr(current, "__cause__", None) or getattr(current, "__context__", None)


def is_connection_lost_error(error: object) -> bool:
    """Return True when the provider closed or reset the socket."""
    for current in _iter_error_chain(error):
        if isinstance(current, (ConnectionError, TimeoutError, BrokenPipeError)):
            return True
        winerror = getattr(current, "winerror", None)
        if winerror in _CONNECTION_LOST_WINERRORS:
            return True
        module = type(current).__module__ or ""
        if module.startswith(("httpx", "httpcore")) and type(current).__name__ in _CONNECTION_LOST_TYPE_NAMES:
            return True
        text = str(current).lower()
        if any(marker in text for marker in _CONNECTION_LOST_MARKERS):
            return True
    return False


def is_retryable_api_error(error: object) -> bool:
    """Return True only for transient API errors worth retrying."""
    if isinstance(error, LLMDeadlineExceeded):
        return True
    if is_connection_lost_error(error):
        return True
    err_str = str(error).lower()
    if is_quota_exhausted_error(err_str):
        return False
    status = _error_status_code(error)
    if status in _RETRYABLE_STATUS_CODES:
        return True
    if _RETRYABLE_STATUS_RE.search(err_str):
        return True
    return any(marker in err_str for marker in _RETRYABLE_API_MARKERS)


@contextlib.contextmanager
def suppress_reasoning_capture():
    """Temporarily disable reasoning capture for internal/background LLM calls."""
    token = _reasoning_capture_enabled.set(False)
    try:
        yield
    finally:
        _reasoning_capture_enabled.reset(token)


def _reasoning_fragment(payload: Any) -> str:
    """Return raw reasoning text from one chat payload, without trimming."""
    if not isinstance(payload, dict):
        return ""
    choices = payload.get("choices") or []
    if isinstance(choices, dict):
        choices = [choices]
    parts: list[str] = []
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message") or choice.get("delta") or {}
        if not isinstance(msg, dict):
            continue
        reasoning = (
            msg.get("reasoning_text")
            or msg.get("reasoning_content")
            or msg.get("thinking")
        )
        if isinstance(reasoning, dict):
            reasoning = (
                reasoning.get("content")
                or reasoning.get("text")
                or reasoning.get("reasoning")
            )
        if isinstance(reasoning, str) and reasoning.strip():
            parts.append(reasoning)
    return "".join(parts)


class _ReasoningEventStream(httpx.SyncByteStream):
    """Pass SSE bytes through unchanged while collecting reasoning deltas."""

    def __init__(self, inner: Any, *, capture: bool):
        self._inner = inner
        self._capture = capture
        self._pending = bytearray()
        self._parts: list[str] = []
        self._finished = False
        self._inner_closed = False

    def __iter__(self):
        try:
            for chunk in self._inner:
                if self._capture and chunk:
                    self._feed(chunk)
                yield chunk
        finally:
            self._finish()

    def close(self) -> None:
        try:
            self._finish()
        finally:
            if not self._inner_closed:
                self._inner_closed = True
                closer = getattr(self._inner, "close", None)
                if callable(closer):
                    closer()

    def _feed(self, chunk: bytes) -> None:
        self._pending.extend(chunk)
        while True:
            nl = self._pending.find(b"\n")
            if nl < 0:
                return
            raw = bytes(self._pending[:nl])
            del self._pending[: nl + 1]
            self._parse_line(raw.decode("utf-8", "replace").rstrip("\r").strip())

    def _parse_line(self, line: str) -> None:
        if not line or line.startswith(":"):
            return
        if not line.startswith("data:"):
            return
        data = line[5:].lstrip()
        if not data or data == "[DONE]":
            return
        try:
            payload = _json.loads(data)
        except Exception as exc:
            logger.debug("failed to parse SSE reasoning data: %s", exc)
            return
        fragment = _reasoning_fragment(payload)
        if fragment:
            self._parts.append(fragment)

    def _finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        if self._capture and self._pending:
            self._parse_line(self._pending.decode("utf-8", "replace").strip())
            self._pending.clear()
        if not self._capture:
            return
        text = "".join(self._parts).strip()
        self._parts.clear()
        if text:
            _get_reasoning_buffer().append(text)


class _PatchedHttpClient(httpx.Client):
    """Patches outgoing requests for Z.AI / AIML API compatibility:
    1. Injects ``reasoning_content`` on assistant messages (required by proxy)
    2. Injects ``thinking`` parameter for deep thinking models
    3. Captures ``reasoning_text`` / ``reasoning_content`` from responses
    """

    _enable_thinking: bool = False
    _capture_reasoning: bool = True
    _inject_reasoning_content: bool = True

    def send(self, request, **kwargs):
        inject_reasoning = bool(getattr(self, "_inject_reasoning_content", True))
        enable_thinking = bool(self._enable_thinking)
        if (
            (inject_reasoning or enable_thinking)
            and request.method == "POST"
            and "/chat/completions" in str(request.url)
            and request.content
        ):
            try:
                body = _json.loads(request.content)
                if isinstance(body, dict) and "messages" in body:
                    modified = False
                    if inject_reasoning:
                        for msg in body["messages"]:
                            if (
                                isinstance(msg, dict)
                                and msg.get("role") == "assistant"
                                and not msg.get("reasoning_content")
                            ):
                                msg["reasoning_content"] = "."
                                modified = True
                    if enable_thinking and "thinking" not in body:
                        body["thinking"] = {"type": "enabled"}
                        modified = True
                    if modified:
                        new_bytes = _json.dumps(
                            body, ensure_ascii=False
                        ).encode("utf-8")
                        request._content = new_bytes
                        request.stream = httpx.ByteStream(new_bytes)
                        request.headers["content-length"] = str(
                            len(new_bytes)
                        )
            except Exception as exc:
                logger.debug("failed to patch chat request: %s", exc)

        capture = bool(self._capture_reasoning and _reasoning_capture_enabled.get())
        response = super().send(request, **kwargs)
        self._capture_response_reasoning(
            response,
            capture=capture,
            streamed=bool(kwargs.get("stream")),
        )
        return response

    def _capture_response_reasoning(self, response, *, capture: bool, streamed: bool) -> None:
        content_type = (response.headers.get("content-type") or "").lower()
        is_sse = "text/event-stream" in content_type
        is_json = "json" in content_type
        if is_sse or (streamed and not is_json):
            response.stream = _ReasoningEventStream(response.stream, capture=capture)
            return
        if not capture:
            return
        try:
            response.read()
            data = _json.loads(response.content)
        except Exception as exc:
            logger.debug("failed to parse reasoning from JSON response: %s", exc)
            return
        reasoning = _reasoning_fragment(data).strip()
        if reasoning:
            _get_reasoning_buffer().append(reasoning)


# ---------------------------------------------------------------------------
# Default context window when user doesn't set one
# ---------------------------------------------------------------------------
_FALLBACK_CONTEXT_WINDOW = 128_000


def _model_supports_thinking(model_name: str) -> bool:
    """Return True when the provider/model pair is known to accept `thinking`."""
    model_lower = (model_name or "").lower()
    return any(tag in model_lower for tag in ("glm-5", "glm-4.7", "glm-4.6", "glm-4.5"))


def _recommended_max_output_tokens(
    model_name: str,
    context_window: int,
    output_cap: int | None = None,
) -> int:
    """Pick a safe output budget using model-family hints and the active context window."""
    model_lower = (model_name or "").lower()

    if any(tag in model_lower for tag in (
        "claude", "anthropic", "glm-5", "glm-4", "gemini-2.5",
        "deepseek-r1", "deepseek-reasoner",
    )):
        base_limit = 65_536
    else:
        base_limit = 32_768

    effective_context = context_window if context_window and context_window > 0 else _FALLBACK_CONTEXT_WINDOW
    context_cap = max(4_096, min(65_536, effective_context // 2))
    result = min(base_limit, context_cap)
    if output_cap:
        result = min(result, int(output_cap))
    return result


def _resolve_thinking(config: "AppConfig", model_supports: bool, enable_thinking: bool | None) -> bool:
    if enable_thinking is not None:
        return bool(enable_thinking and model_supports)
    mode = str(getattr(config, "llm_enable_thinking", "auto") or "auto").lower()
    if mode == "false":
        return False
    if mode == "true":
        return True
    return model_supports


def budget_for_prompt(llm_config: "AppConfig", prompt_tokens: int) -> int:
    """Per-call max_tokens capped by the configured budget and remaining context."""
    model_name = getattr(llm_config, "model_name", "") or ""
    context_window = int(getattr(llm_config, "context_window", 0) or 0)
    configured = getattr(llm_config, "llm_max_output_tokens", 32768)
    try:
        configured_cap = int(configured)
    except (TypeError, ValueError):
        configured_cap = 32768
    cap = _recommended_max_output_tokens(
        model_name,
        context_window,
        None if configured_cap == 0 else configured_cap,
    )
    window = context_window if context_window > 0 else _FALLBACK_CONTEXT_WINDOW
    room = window - int(prompt_tokens) - _PROMPT_TOKEN_RESERVE
    return max(_OUTPUT_TOKEN_FLOOR, min(cap, room))


def _http_timeout(config: "AppConfig") -> httpx.Timeout:
    return httpx.Timeout(
        connect=float(getattr(config, "llm_connect_timeout_sec", 10)),
        read=float(getattr(config, "llm_read_timeout_sec", 180)),
        write=float(getattr(config, "llm_write_timeout_sec", 60)),
        pool=10.0,
    )


def _copy_timeout(timeout: Any) -> httpx.Timeout:
    if isinstance(timeout, httpx.Timeout):
        return httpx.Timeout(
            connect=timeout.connect,
            read=timeout.read,
            write=timeout.write,
            pool=10.0 if timeout.pool is None else timeout.pool,
        )
    return httpx.Timeout(connect=10.0, read=180.0, write=60.0, pool=10.0)


def _make_http_client(
    timeout: httpx.Timeout,
    *,
    enable_thinking: bool,
    capture_reasoning: bool,
    inject_reasoning: bool,
) -> _PatchedHttpClient:
    client = _PatchedHttpClient(timeout=timeout)
    client._enable_thinking = enable_thinking
    client._capture_reasoning = capture_reasoning
    client._inject_reasoning_content = inject_reasoning
    return client


def _clone_http_client(client: httpx.Client | None) -> _PatchedHttpClient:
    return _make_http_client(
        _copy_timeout(getattr(client, "timeout", None)),
        enable_thinking=bool(getattr(client, "_enable_thinking", False)),
        capture_reasoning=bool(getattr(client, "_capture_reasoning", True)),
        inject_reasoning=bool(getattr(client, "_inject_reasoning_content", True)),
    )


def _drop_client(llm_id: int) -> None:
    with _CLIENTS_LOCK:
        _CLIENTS.pop(llm_id, None)
        _CALL_DEADLINES.pop(llm_id, None)


def _register_client(llm: Any, client: httpx.Client, call_deadline_sec: float) -> None:
    llm_id = id(llm)
    with _CLIENTS_LOCK:
        _CLIENTS[llm_id] = client
        _CALL_DEADLINES[llm_id] = float(call_deadline_sec)
    try:
        weakref.finalize(llm, _drop_client, llm_id)
    except TypeError:
        pass


def _install_http_client(llm: Any, client: _PatchedHttpClient) -> None:
    try:
        llm.http_client = client
    except Exception:
        logger.debug("could not set llm.http_client", exc_info=True)
    root = getattr(llm, "root_client", None)
    if root is not None:
        try:
            root._client = client
        except Exception:
            logger.debug("could not set root_client http client", exc_info=True)
    chat = getattr(llm, "client", None)
    if isinstance(getattr(chat, "_client", None), httpx.Client):
        try:
            chat._client = client
        except Exception:
            logger.debug("could not set llm.client http client", exc_info=True)


def _lookup_http_client(llm: Any) -> httpx.Client | None:
    with _CLIENTS_LOCK:
        registered = _CLIENTS.get(id(llm))
    if isinstance(registered, httpx.Client):
        return registered
    candidate = getattr(llm, "http_client", None)
    if isinstance(candidate, httpx.Client):
        return candidate
    root = getattr(llm, "root_client", None)
    candidate = getattr(root, "_client", None)
    if isinstance(candidate, httpx.Client):
        return candidate
    return None


def abort_llm(llm: Any) -> None:
    """Close the in-flight HTTP client and install a fresh one on the same llm."""
    old = _lookup_http_client(llm)
    fresh = _clone_http_client(old)
    if isinstance(old, httpx.Client) and old is not fresh:
        try:
            old.close()
        except Exception:
            logger.debug("failed to close llm http client", exc_info=True)
    _install_http_client(llm, fresh)
    with _CLIENTS_LOCK:
        _CLIENTS[id(llm)] = fresh


def _call_deadline_for(llm: Any) -> float:
    with _CLIENTS_LOCK:
        value = _CALL_DEADLINES.get(id(llm))
    if value is None:
        return float(getattr(llm, "llm_call_deadline_sec", 600) or 600)
    return float(value)


def _streaming_is_disabled() -> bool:
    with _STREAMING_LOCK:
        return _STREAMING_DISABLED


def _disable_streaming() -> None:
    global _STREAMING_DISABLED
    with _STREAMING_LOCK:
        _STREAMING_DISABLED = True


def _start_worker(target: Callable[[], None]) -> threading.Thread:
    _get_reasoning_buffer()
    ctx = contextvars.copy_context()
    thread = threading.Thread(target=ctx.run, args=(target,), daemon=True)
    thread.start()
    return thread


def _cancelled(cancel_event: threading.Event | None) -> bool:
    return cancel_event is not None and cancel_event.is_set()


def invoke_with_deadline(
    runnable: Any,
    messages: Any,
    *,
    llm: Any,
    deadline_sec: float,
    cancel_event: threading.Event | None = None,
) -> Any:
    """Run ``runnable.invoke`` until *deadline_sec*, without blocking Ctrl+C."""
    if _cancelled(cancel_event):
        abort_llm(llm)
        raise LLMCancelled()

    done = threading.Event()
    box: dict[str, Any] = {}

    def worker() -> None:
        try:
            box["result"] = runnable.invoke(messages)
        except BaseException as exc:
            box["error"] = exc
        finally:
            done.set()

    _start_worker(worker)
    deadline_at = time.monotonic() + float(deadline_sec)
    try:
        while not done.is_set():
            if _cancelled(cancel_event):
                abort_llm(llm)
                raise LLMCancelled()
            remaining = deadline_at - time.monotonic()
            if remaining <= 0:
                if done.is_set():
                    break
                abort_llm(llm)
                if done.wait(0):
                    break
                raise LLMDeadlineExceeded("deadline", float(deadline_sec))
            done.wait(min(_POLL_SLICE_SEC, remaining))
    except KeyboardInterrupt:
        abort_llm(llm)
        raise

    if "error" in box:
        raise box["error"]
    return box.get("result")


def _chunk_text(chunk: Any) -> str:
    content = getattr(chunk, "content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                text = block.get("text") or ""
                if isinstance(text, str):
                    parts.append(text)
        return "".join(parts)
    return ""


def _tokens_so_far(acc: Any, text_chars: int, chunks: int) -> int:
    usage = getattr(acc, "usage_metadata", None)
    if isinstance(usage, dict):
        output = usage.get("output_tokens")
        if isinstance(output, int) and output >= 0:
            return output
    if text_chars > 0:
        return max(1, (text_chars + 3) // 4)
    return chunks


def _as_ai_message(acc: Any) -> AIMessage:
    if isinstance(acc, AIMessage) and not isinstance(acc, AIMessageChunk):
        return acc
    if acc is None:
        return AIMessage(content="")
    if not isinstance(acc, AIMessageChunk):
        content = getattr(acc, "content", acc)
        return AIMessage(content=content if isinstance(content, str) else str(content))
    metadata = dict(getattr(acc, "response_metadata", None) or {})
    kwargs = dict(getattr(acc, "additional_kwargs", None) or {})
    return AIMessage(
        content=acc.content,
        tool_calls=list(getattr(acc, "tool_calls", None) or []),
        invalid_tool_calls=list(getattr(acc, "invalid_tool_calls", None) or []),
        response_metadata=metadata,
        usage_metadata=getattr(acc, "usage_metadata", None),
        additional_kwargs=kwargs,
        id=getattr(acc, "id", None),
    )


def _disable_streaming_on(runnable: Any) -> Any:
    bindings: list[dict[str, Any]] = []
    current = runnable
    while type(current).__name__ == "RunnableBinding" and hasattr(current, "bound"):
        bindings.append(dict(getattr(current, "kwargs", None) or {}))
        current = current.bound
    if hasattr(current, "model_copy") and hasattr(current, "streaming"):
        try:
            current = current.model_copy(update={"streaming": False})
        except Exception:
            logger.debug("could not disable streaming on runnable", exc_info=True)
            return runnable
    for kwargs in reversed(bindings):
        current = current.bind(**kwargs)
    return current


def _is_stream_unsupported(exc: BaseException) -> bool:
    text = str(exc).lower()
    if "stream" not in text:
        return False
    status = _error_status_code(exc)
    unsupported = (
        "unsupported" in text
        or "not support" in text
        or "does not support" in text
        or "unrecognized" in text
        or "unknown parameter" in text
    )
    return status == 400 or unsupported or re.search(r"\b400\b", text) is not None


def _consume_stream(
    runnable: Any,
    messages: Any,
    *,
    llm: Any,
    first_token_sec: float,
    idle_sec: float,
    total_sec: float,
    cancel_event: threading.Event | None,
    on_chunk: Callable[[int, str], None] | None,
) -> AIMessage:
    chunks: queue.Queue[tuple[str, Any]] = queue.Queue()
    ready = threading.Event()

    def worker() -> None:
        try:
            for chunk in runnable.stream(messages):
                chunks.put(("chunk", chunk))
                ready.set()
            chunks.put(("end", None))
        except BaseException as exc:
            chunks.put(("error", exc))
        finally:
            ready.set()

    _start_worker(worker)
    started = time.monotonic()
    last_chunk_at: float | None = None
    acc: Any = None
    text_chars = 0
    seen = 0

    def _limit_state(now: float) -> tuple[str, float]:
        elapsed = now - started
        if elapsed >= float(total_sec):
            return "total", float(total_sec)
        if last_chunk_at is None:
            if elapsed >= float(first_token_sec):
                return "first_token", float(first_token_sec)
            return "", min(float(first_token_sec) - elapsed, float(total_sec) - elapsed)
        idle_for = now - last_chunk_at
        if idle_for >= float(idle_sec):
            return "idle", float(idle_sec)
        return "", min(float(idle_sec) - idle_for, float(total_sec) - elapsed)

    try:
        while True:
            if _cancelled(cancel_event):
                abort_llm(llm)
                raise LLMCancelled()
            now = time.monotonic()
            kind, remaining = _limit_state(now)
            if kind:
                try:
                    item = chunks.get_nowait()
                except queue.Empty:
                    abort_llm(llm)
                    raise LLMDeadlineExceeded(kind, remaining)
            else:
                wait = min(_POLL_SLICE_SEC, max(remaining, 0.0))
                ready.wait(wait)
                ready.clear()
                try:
                    item = chunks.get_nowait()
                except queue.Empty:
                    if not chunks.empty():
                        ready.set()
                    continue

            tag, payload = item
            if tag == "end":
                break
            if tag == "error":
                raise payload

            text_delta = _chunk_text(payload)
            acc = payload if acc is None else acc + payload
            text_chars += len(text_delta)
            seen += 1
            last_chunk_at = time.monotonic()
            if on_chunk is not None:
                on_chunk(_tokens_so_far(acc, text_chars, seen), text_delta)

            while True:
                try:
                    extra = chunks.get_nowait()
                except queue.Empty:
                    break
                extra_tag, extra_payload = extra
                if extra_tag == "end":
                    return _as_ai_message(acc)
                if extra_tag == "error":
                    raise extra_payload
                extra_delta = _chunk_text(extra_payload)
                acc = extra_payload if acc is None else acc + extra_payload
                text_chars += len(extra_delta)
                seen += 1
                last_chunk_at = time.monotonic()
                if on_chunk is not None:
                    on_chunk(_tokens_so_far(acc, text_chars, seen), extra_delta)
    except KeyboardInterrupt:
        abort_llm(llm)
        raise

    return _as_ai_message(acc)


def stream_with_deadlines(
    runnable: Any,
    messages: Any,
    *,
    llm: Any,
    first_token_sec: float,
    idle_sec: float,
    total_sec: float,
    cancel_event: threading.Event | None = None,
    on_chunk: Callable[[int, str], None] | None = None,
) -> AIMessage:
    """Stream *runnable* and aggregate chunks until a deadline or completion."""
    if _streaming_is_disabled():
        result = invoke_with_deadline(
            _disable_streaming_on(runnable),
            messages,
            llm=llm,
            deadline_sec=_call_deadline_for(llm),
            cancel_event=cancel_event,
        )
        return _as_ai_message(result)

    try:
        return _consume_stream(
            runnable,
            messages,
            llm=llm,
            first_token_sec=first_token_sec,
            idle_sec=idle_sec,
            total_sec=total_sec,
            cancel_event=cancel_event,
            on_chunk=on_chunk,
        )
    except LLMDeadlineExceeded:
        raise
    except LLMCancelled:
        raise
    except Exception as exc:
        if not _is_stream_unsupported(exc):
            raise
        logger.debug("provider rejected streaming; falling back once: %s", exc)
        _disable_streaming()
        result = invoke_with_deadline(
            _disable_streaming_on(runnable),
            messages,
            llm=llm,
            deadline_sec=_call_deadline_for(llm),
            cancel_event=cancel_event,
        )
        return _as_ai_message(result)


def get_llm(
    config: "AppConfig",
    temperature: float = 1.0,
    *,
    capture_reasoning: bool = True,
    enable_thinking: bool | None = None,
    max_output_tokens: int | None = None,
) -> ChatOpenAI:
    """Return a ChatOpenAI model pointed at the configured API.

    Works with any OpenAI-compatible API (AIML API, OpenRouter,
    local Ollama, etc.) — just set API_BASE_URL in .env.
    """
    if not config.api_key:
        raise ValueError(
            "API_KEY not set in .env. "
            "Set your AIML API key or other provider key."
        )
    if not config.api_base_url:
        raise ValueError(
            "API_BASE_URL not set in .env. "
            "Set the provider base URL explicitly."
        )
    if not config.model_name:
        raise ValueError(
            "MODEL_NAME not set in .env. "
            "Set the model explicitly."
        )

    api_base_url, _ = normalize_api_base_url(config.api_base_url)
    if not api_base_url:
        raise ValueError(
            "API_BASE_URL not set in .env. "
            "Set the provider base URL explicitly."
        )

    model_supports_thinking = _model_supports_thinking(config.model_name)
    thinking_enabled = _resolve_thinking(config, model_supports_thinking, enable_thinking)
    timeout = _http_timeout(config)
    http_client = _make_http_client(
        timeout,
        enable_thinking=thinking_enabled,
        capture_reasoning=capture_reasoning,
        inject_reasoning=bool(getattr(config, "llm_inject_reasoning_content", True)),
    )

    configured_cap = getattr(config, "llm_max_output_tokens", 32768)
    try:
        configured_cap = int(configured_cap)
    except (TypeError, ValueError):
        configured_cap = 32768
    max_tokens = _recommended_max_output_tokens(
        config.model_name,
        config.context_window,
        None if configured_cap == 0 else configured_cap,
    )
    if max_output_tokens:
        max_tokens = min(max_tokens, int(max_output_tokens))

    llm_kwargs: dict[str, Any] = {
        "model": config.model_name,
        "api_key": config.api_key,
        "base_url": api_base_url,
        "temperature": 1.0 if model_supports_thinking else temperature,
        "max_tokens": max_tokens,
        "http_client": http_client,
        "timeout": timeout,
        "max_retries": 0,
        "use_responses_api": False,
        "streaming": bool(getattr(config, "llm_streaming", True)),
        "stream_usage": True,
    }
    llm = ChatOpenAI(**llm_kwargs)
    _register_client(
        llm,
        http_client,
        float(getattr(config, "llm_call_deadline_sec", 600)),
    )
    return llm
