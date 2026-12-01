"""Rich console UI helpers for the chat CLI — v4 with real-time live status bar."""

from __future__ import annotations

import threading
import time
from typing import Any, Optional

from rich.columns import Columns
from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.markup import escape as _escape_markup
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

# Custom theme
APK_THEME = Theme({
    "ai": "bold cyan",
    "user": "bold green",
    "tool": "dim yellow",
    "error": "bold red",
    "warning": "bold yellow",
    "success": "bold green",
    "info": "bold blue",
    "hitl": "bold magenta",
    "progress": "bold white",
    "dim": "dim white",
})

console = Console(theme=APK_THEME)

_MARKDOWN_RENDER_LIMIT = 20_000
_LIVE_REFRESH_HZ = 2


def _cap_markdown(content: str) -> str:
    text = content or ""
    if len(text) <= _MARKDOWN_RENDER_LIMIT:
        return text
    return text[:_MARKDOWN_RENDER_LIMIT] + "\n\n… (truncated)"


def _make_info_panel(title: str, lines: list[str], *, border_style: str = "cyan") -> Panel:
    body = "\n".join(str(line) for line in lines if str(line).strip()) or "[dim]No data[/]"
    return Panel(body, title=title, border_style=border_style, padding=(0, 1), expand=True)


# ---------------------------------------------------------------------------
# Welcome / Startup
# ---------------------------------------------------------------------------

def print_welcome(project_id: str | None = None, apk_name: str | None = None) -> None:
    """Print the welcome banner with project info."""
    hero_lines = [
        "[bold bright_white]Reverse engineer, patch, validate, and ship from one cockpit.[/]",
        "[dim]SmaliIndex IR • graph reasoning • deep patching • runtime validation • Telegram delivery[/]",
    ]
    if project_id and apk_name:
        hero_lines.insert(0, f"[bold bright_cyan]📦 {apk_name}[/]  [dim]• project {project_id[:12]}…[/]")

    quick_start = _make_info_panel(
        "🚀 Quick Start",
        [
            "Send a concrete task in plain English.",
            "Examples: full security audit, bypass premium, remove ads, validate patches.",
            "Use /dashboard anytime for a high-level project cockpit.",
        ],
        border_style="bright_cyan",
    )
    mode_panel = _make_info_panel(
        "🎛 Modes",
        [
            "normal chat — guided execution with full context",
            "/orchestrator — parallel sub-agents for split work",
            "/auto — one-shot, low-friction execution",
            "/human — subtask-by-subtask control with clarification pauses",
        ],
        border_style="magenta",
    )
    command_panel = _make_info_panel(
        "⌨ Command Deck",
        [
            "/dashboard  /findings  /patches  /tools",
            "/status  /session  /tokens  /plan  /progress",
            "/report  /logs  /context  /help",
        ],
        border_style="green",
    )

    console.print()
    console.print(Panel("\n".join(hero_lines), title="[bold bright_cyan]APK Agent[/]", border_style="bright_cyan", padding=(1, 2)))
    console.print(Columns([quick_start, mode_panel, command_panel], equal=True, expand=True))
    console.print()


# ---------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------

def print_ai_message(content: str) -> None:
    """Render an AI response as a styled panel with Markdown."""
    content = _cap_markdown(content)
    try:
        md = Markdown(content)
        console.print(Panel(md, title="[bold bright_cyan]🤖 AI Agent[/]", border_style="bright_cyan", padding=(0, 1)))
    except Exception:
        console.print(Panel(content, title="[bold bright_cyan]🤖 AI Agent[/]", border_style="bright_cyan", padding=(0, 1)))


def print_thinking(content: str) -> None:
    """Render model reasoning/thinking in a blue panel."""
    content = _cap_markdown(content)
    try:
        md = Markdown(content)
        console.print(Panel(md, title="[bold bright_blue]💭 Thinking[/]", border_style="bright_blue", padding=(0, 1)))
    except Exception:
        console.print(Panel(content, title="[bold bright_blue]💭 Thinking[/]", border_style="bright_blue", padding=(0, 1)))


def print_tool_output(tool_name: str, content: str, success: bool = True) -> None:
    """Render a tool execution result with smart truncation and severity coloring."""
    icon = "✅" if success else "❌"

    # Auto-detect severity/importance from content
    content_lower = content[:500].lower()
    if not success:
        style = "red"
    elif '"verdict": "fail"' in content_lower or '"remaining_gates"' in content_lower:
        style = "yellow"
        icon = "⚠️ "
    elif '"verdict": "pass"' in content_lower:
        style = "bright_green"
        icon = "✅"
    elif any(k in content_lower for k in ('"critical"', '"severity": "high"')):
        style = "bright_red"
    elif tool_name in ("verify_bypass_completeness", "batch_patch_methods"):
        style = "bright_cyan"
    else:
        style = "green"

    title = f"{icon} {tool_name}"

    # Escape Rich markup in tool output (smali text has [/;] etc.)
    content = _escape_markup(content)

    # Smart truncation — preserve start and end for context
    if len(content) > 3000:
        lines = content.splitlines()
        if len(lines) > 40:
            head = "\n".join(lines[:18])
            tail = "\n".join(lines[-12:])
            omitted = len(lines) - 30
            content = f"{head}\n\n[dim]  ··· {omitted} lines omitted ···[/dim]\n\n{tail}"
        else:
            content = content[:2800] + "\n[dim]  ··· truncated ···[/dim]"

    console.print(
        Panel(content, title=title, border_style=style, padding=(0, 1), expand=False)
    )


def print_tool_start(tool_name: str, args_summary: str = "") -> None:
    """Show that a tool is starting execution — compact inline format."""
    args_text = f" [dim]({args_summary})[/]" if args_summary else ""
    console.print(f"  [dim]🔧[/] [bold dim]{tool_name}[/]{args_text}[dim]...[/]")


# ---------------------------------------------------------------------------
# Real-time Live Status Bar — always-visible at bottom during agent turns
# ---------------------------------------------------------------------------


class TokenTracker:
    """Thread-safe tracker for LLM token usage across the session."""

    def __init__(self):
        self._lock = threading.Lock()
        self.total_prompt_tokens: int = 0
        self.total_completion_tokens: int = 0
        self.total_cached_tokens: int = 0
        self.total_calls: int = 0
        self.turn_prompt_tokens: int = 0
        self.turn_completion_tokens: int = 0
        self.turn_cached_tokens: int = 0
        self.turn_calls: int = 0
        self.turn_start: float = 0.0
        self._active_tool: str = ""
        self._active_tool_names: list[str] = []
        self._active_tool_start: float = 0.0
        self._running_tools: int = 0
        self._tool_progress_pct: float = 0.0
        self._tool_progress_detail: str = ""
        self._tool_progress_by_name: dict[str, dict[str, Any]] = {}
        self._tool_started_at_by_name: dict[str, float] = {}
        self._tools_completed_this_turn: int = 0
        self._last_tool_completed: str = ""
        self._completed_tool_names: list[str] = []
        self._agent_phase: str = ""
        self._agent_phase_start: float = 0.0
        self.last_input_tokens: int = 0
        self._stream_active: bool = False
        self._stream_tokens: int = 0
        self._stream_preview: str = ""
        self._stream_started: float = 0.0
        self._orphans: list[str] = []

    def start_turn(self) -> None:
        with self._lock:
            self.turn_prompt_tokens = 0
            self.turn_completion_tokens = 0
            self.turn_cached_tokens = 0
            self.turn_calls = 0
            self.turn_start = time.time()
            self._active_tool = ""
            self._active_tool_names = []
            self._active_tool_start = 0.0
            self._running_tools = 0
            self._tool_progress_pct = 0.0
            self._tool_progress_detail = ""
            self._tool_progress_by_name = {}
            self._tool_started_at_by_name = {}
            self._tools_completed_this_turn = 0
            self._last_tool_completed = ""
            self._completed_tool_names = []
            self._clear_phase_locked()
            self._orphans = []

    def _clear_phase_locked(self) -> None:
        self._agent_phase = ""
        self._agent_phase_start = 0.0
        self._stream_active = False
        self._stream_tokens = 0
        self._stream_preview = ""
        self._stream_started = 0.0

    def _recompute_active_tool_start_locked(self) -> None:
        if not self._active_tool_names:
            self._active_tool_start = 0.0
            return

        started_at_values = [
            float(self._tool_started_at_by_name.get(name, 0.0) or 0.0)
            for name in self._active_tool_names
        ]
        started_at_values = [value for value in started_at_values if value > 0.0]
        if started_at_values:
            self._active_tool_start = min(started_at_values)
        elif not self._active_tool_start:
            self._active_tool_start = time.time()

    def record_call(self, prompt_tokens: int = 0, completion_tokens: int = 0, cached_tokens: int = 0) -> None:
        with self._lock:
            self.total_prompt_tokens += prompt_tokens
            self.total_completion_tokens += completion_tokens
            self.total_cached_tokens += cached_tokens
            self.total_calls += 1
            self.turn_prompt_tokens += prompt_tokens
            self.turn_completion_tokens += completion_tokens
            self.turn_cached_tokens += cached_tokens
            self.turn_calls += 1
            if prompt_tokens:
                self.last_input_tokens = int(prompt_tokens)

    def set_active_tool(self, name: str) -> None:
        with self._lock:
            normalized = str(name or "").strip()
            if not normalized:
                return
            if normalized not in self._active_tool_names:
                self._active_tool_names.append(normalized)
            self._tool_started_at_by_name.setdefault(normalized, time.time())
            self._tool_progress_by_name.setdefault(normalized, {"pct": 0.0, "detail": ""})
            label = normalized if len(self._active_tool_names) == 1 else f"{len(self._active_tool_names)} tools running"
            self._active_tool = label
            self._recompute_active_tool_start_locked()
            if self._running_tools <= 0:
                self._running_tools = len(self._active_tool_names) or 1
            self._tool_progress_pct = 0.0
            self._tool_progress_detail = ""
            self._clear_phase_locked()

    def sync_running_tools(self, names: list[Any]) -> None:
        with self._lock:
            active_names: list[str] = []
            progress_by_name: dict[str, dict[str, Any]] = {}
            started_at_by_name: dict[str, float] = {}
            for item in names:
                if hasattr(item, "name"):
                    name = str(getattr(item, "name", "") or "").strip()
                    pct = float(getattr(item, "progress_pct", 0.0) or 0.0)
                    metadata = getattr(item, "metadata", {}) or {}
                    detail = str(metadata.get("detail", "") or "")
                    started_at = float(getattr(item, "started_at", 0.0) or 0.0)
                else:
                    name = str(item).strip()
                    existing = self._tool_progress_by_name.get(name, {})
                    pct = float(existing.get("pct", 0.0) or 0.0)
                    detail = str(existing.get("detail", "") or "")
                    started_at = float(self._tool_started_at_by_name.get(name, 0.0) or 0.0)

                if not name:
                    continue

                active_names.append(name)
                progress_by_name[name] = {"pct": pct, "detail": detail}
                started_at_by_name[name] = started_at

            self._active_tool_names = active_names
            self._tool_progress_by_name = progress_by_name
            self._tool_started_at_by_name = started_at_by_name
            self._running_tools = len(active_names)
            if not active_names:
                self._active_tool = ""
                self._active_tool_start = 0.0
                self._tool_progress_pct = 0.0
                self._tool_progress_detail = ""
                self._tool_progress_by_name = {}
                self._tool_started_at_by_name = {}
                return

            label = active_names[0] if len(active_names) == 1 else f"{len(active_names)} tools running"
            if self._active_tool != label and len(active_names) > 1:
                self._tool_progress_pct = 0.0
                self._tool_progress_detail = ""
            self._active_tool = label
            self._recompute_active_tool_start_locked()
            self._clear_phase_locked()

    def update_tool_progress(self, pct: float, detail: str = "", tool_name: str = "") -> None:
        with self._lock:
            self._tool_progress_pct = pct
            if detail:
                self._tool_progress_detail = detail
            normalized_name = str(tool_name or "").strip()
            if normalized_name:
                tool_state = self._tool_progress_by_name.setdefault(
                    normalized_name,
                    {"pct": 0.0, "detail": ""},
                )
                tool_state["pct"] = pct
                if detail:
                    tool_state["detail"] = detail

    def clear_active_tool(self, completed_name: str = "") -> None:
        with self._lock:
            completed_label = completed_name.strip()
            if completed_label:
                self._last_tool_completed = completed_label
                self._tools_completed_this_turn += 1
                self._active_tool_names = [name for name in self._active_tool_names if name != completed_label]
                if completed_label not in self._completed_tool_names:
                    self._completed_tool_names.append(completed_label)
                    self._completed_tool_names = self._completed_tool_names[-6:]
                self._tool_progress_by_name.pop(completed_label, None)
                self._tool_started_at_by_name.pop(completed_label, None)
            elif self._active_tool and not self._active_tool.endswith("tools running"):
                self._last_tool_completed = self._active_tool
                self._tools_completed_this_turn += 1
                self._tool_started_at_by_name.pop(self._active_tool, None)
            if self._running_tools > 0:
                self._running_tools -= 1
            if self._active_tool_names:
                self._active_tool = self._active_tool_names[0] if len(self._active_tool_names) == 1 else f"{len(self._active_tool_names)} tools running"
                self._recompute_active_tool_start_locked()
            else:
                self._active_tool = ""
                self._active_tool_start = 0.0
            self._tool_progress_pct = 0.0
            self._tool_progress_detail = ""

    def set_agent_phase(self, label: str, restart: bool = False) -> None:
        normalized = str(label or "").strip()
        with self._lock:
            if not normalized:
                self._clear_phase_locked()
                return
            if restart or self._agent_phase != normalized:
                self._agent_phase_start = time.time()
                self._stream_active = False
                self._stream_tokens = 0
                self._stream_preview = ""
                self._stream_started = 0.0
            self._agent_phase = normalized

    def set_stream_progress(self, tokens: int, preview: str) -> None:
        with self._lock:
            try:
                count = int(tokens or 0)
            except (TypeError, ValueError):
                count = 0
            self._stream_tokens = max(0, count)
            self._stream_preview = str(preview or "")
            if self._stream_started <= 0:
                self._stream_started = time.time()
            self._stream_active = True

    def set_orphans(self, names: list[str]) -> None:
        cleaned: list[str] = []
        for name in names or []:
            text = str(name or "").strip()
            if text:
                cleaned.append(text)
        with self._lock:
            self._orphans = cleaned

    def last_provider_input_tokens(self) -> int:
        with self._lock:
            return int(self.last_input_tokens or 0)

    def copy_render_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_tool_names": list(self._active_tool_names),
                "active_tool_start": self._active_tool_start,
                "tool_progress_pct": self._tool_progress_pct,
                "tool_progress_detail": self._tool_progress_detail,
                "tool_progress_by_name": {
                    key: dict(value) for key, value in self._tool_progress_by_name.items()
                },
                "completed_tool_names": list(self._completed_tool_names),
                "tools_completed_this_turn": self._tools_completed_this_turn,
                "turn_start": self.turn_start,
                "turn_calls": self.turn_calls,
                "turn_prompt_tokens": self.turn_prompt_tokens,
                "turn_completion_tokens": self.turn_completion_tokens,
                "turn_cached_tokens": self.turn_cached_tokens,
                "total_prompt_tokens": self.total_prompt_tokens,
                "total_completion_tokens": self.total_completion_tokens,
                "total_calls": self.total_calls,
                "agent_phase": self._agent_phase,
                "agent_phase_start": self._agent_phase_start,
                "stream_active": self._stream_active,
                "stream_tokens": self._stream_tokens,
                "stream_preview": self._stream_preview,
                "stream_started": self._stream_started,
                "orphans": list(self._orphans),
                "last_input_tokens": int(self.last_input_tokens or 0),
            }

    def clear_agent_phase(self) -> None:
        with self._lock:
            self._clear_phase_locked()

    @property
    def active_tool(self) -> str:
        return self._active_tool

    @property
    def active_tool_elapsed(self) -> float:
        if not self._active_tool:
            return 0
        return time.time() - self._active_tool_start

    @property
    def agent_phase_elapsed(self) -> float:
        if not self._agent_phase or not self._agent_phase_start:
            return 0
        return time.time() - self._agent_phase_start

    @property
    def turn_elapsed(self) -> float:
        if not self.turn_start:
            return 0
        return time.time() - self.turn_start

    @property
    def total_tokens(self) -> int:
        return self.total_prompt_tokens + self.total_completion_tokens


# Global token tracker
token_tracker = TokenTracker()


def _context_color(pct: float) -> str:
    if pct < 60:
        return "green"
    if pct < 85:
        return "yellow"
    return "red"


def _context_meter(compactor, provider_input: int | None = None) -> tuple[float, str] | None:
    """Return prompt usage as a percent of the context window."""
    if compactor is None:
        return None
    window = int(getattr(compactor, "context_window", 0) or 0)
    if window <= 0:
        return None
    if provider_input is None:
        provider_input = token_tracker.last_provider_input_tokens()
    provider = int(provider_input or 0)
    if provider > 0:
        prompt = provider
    else:
        message_tokens = int(getattr(compactor, "last_token_count", 0) or 0)
        schema_tokens = int(getattr(compactor, "tool_schema_tokens", 0) or 0)
        prompt = message_tokens + schema_tokens
    if prompt <= 0:
        return None
    pct = (prompt / window) * 100
    return pct, _context_color(pct)


def context_usage_percent(compactor, *, provider_input: int | None = None) -> float | None:
    meter = _context_meter(compactor, provider_input)
    if meter is None:
        return None
    return meter[0]


def _context_bar(pct: float, color: str, width: int) -> str:
    filled = min(width, max(0, int(pct / 100 * width)))
    return f"[{color}]{'━' * filled}[/{color}][dim]{'━' * (width - filled)}[/dim]"


def _stream_preview_tail(preview: str) -> str:
    text = " ".join(str(preview or "").split())
    if len(text) <= 60:
        return text
    return text[-60:]


class LiveStatusBar:
    """A real-time status bar rendered at the bottom of the terminal.

    Uses Rich Live display to continuously update a compact bar showing:
    - Active tool name + spinner + elapsed time
    - Tool progress bar (when tools report progress)
    - Turn elapsed time + LLM call count
    - Session token usage
    - Context window usage %

    The bar appears automatically when a tool starts and stays visible
    throughout the agent turn, refreshing twice a second.
    """

    def __init__(self):
        self._live: Live | None = None
        self._active = False
        self._lock = threading.Lock()
        self._spinner_frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
        self._frame_idx = 0

    def start(self) -> None:
        """Start the live status bar display."""
        with self._lock:
            if self._active:
                return
            self._active = True
            self._live = Live(
                self,
                console=console,
                refresh_per_second=_LIVE_REFRESH_HZ,
                transient=True,  # bar disappears when stopped — clean output
            )
            self._live.start()

    def stop(self) -> None:
        """Stop the live status bar."""
        with self._lock:
            if not self._active:
                return
            self._active = False
            if self._live:
                try:
                    self._live.stop()
                except Exception:
                    pass
                self._live = None

    def update(self) -> None:
        """Force a refresh of the status bar content."""
        with self._lock:
            if self._active and self._live:
                try:
                    self._live.refresh()
                except Exception:
                    pass

    def __rich_console__(self, console, options):
        """Rich protocol — called by Live's background thread on every refresh tick."""
        yield self._render()

    def _render(self) -> Text:
        """Build the status bar content as a Rich Text object."""
        snap = token_tracker.copy_render_state()
        now = time.time()
        self._frame_idx = (self._frame_idx + 1) % len(self._spinner_frames)
        spinner = self._spinner_frames[self._frame_idx]

        parts: list[str] = []
        extra_lines: list[str] = []
        active_names = snap["active_tool_names"]

        # ── Active tool with spinner + progress ──
        if active_names:
            elapsed = now - snap["active_tool_start"] if snap["active_tool_start"] else 0
            if len(active_names) == 1:
                tool_label = active_names[0]
            else:
                names = active_names[:4]
                suffix = "" if len(active_names) <= 4 else f", +{len(active_names) - 4} more"
                tool_label = f"{len(active_names)} tools: {', '.join(names)}{suffix}"
            tool_str = f"{spinner} [bold cyan]{tool_label}[/bold cyan]"
            if snap["tool_progress_pct"] > 0 and len(active_names) <= 1:
                pct = snap["tool_progress_pct"]
                bar_width = 15
                filled = int(pct / 100 * bar_width)
                bar = "━" * filled + "[dim]━[/dim]" * (bar_width - filled)
                tool_str += f" [{bar}] {pct:.0f}%"
            tool_str += f" {elapsed:.1f}s"
            if snap["tool_progress_detail"] and len(active_names) <= 1:
                detail = snap["tool_progress_detail"]
                if len(detail) > 40:
                    detail = detail[:37] + "..."
                tool_str += f" [dim]│ {detail}[/dim]"
            parts.append(tool_str)

            if len(active_names) > 1:
                for name in active_names[:3]:
                    state = snap["tool_progress_by_name"].get(name, {})
                    pct = float(state.get("pct", 0.0) or 0.0)
                    detail = str(state.get("detail", "") or "")
                    detail_line = f"[dim]  ↳[/dim] [cyan]{name}[/cyan]"
                    if pct > 0:
                        bar_width = 10
                        filled = int(pct / 100 * bar_width)
                        bar = "━" * filled + "[dim]━[/dim]" * (bar_width - filled)
                        detail_line += f" [{bar}] {pct:.0f}%"
                    if detail:
                        if len(detail) > 60:
                            detail = detail[:57] + "..."
                        detail_line += f" [dim]│ {detail}[/dim]"
                    extra_lines.append(detail_line)

                if len(active_names) > 3:
                    extra_lines.append(
                        f"[dim]  ↳ +{len(active_names) - 3} more active tools[/dim]"
                    )
        elif snap["stream_active"]:
            origin = snap["stream_started"] or snap["agent_phase_start"]
            elapsed = int(max(0, now - origin)) if origin else 0
            tail = _stream_preview_tail(snap["stream_preview"])
            body = f"model generating {snap['stream_tokens']} tok {elapsed}s"
            if tail:
                body = f"{body}  {_escape_markup(tail)}"
            parts.append(f"{spinner} [bold blue]{body}[/bold blue]")
        elif snap["agent_phase"]:
            origin = snap["agent_phase_start"]
            elapsed = now - origin if origin else 0
            parts.append(
                f"{spinner} [bold blue]{_escape_markup(snap['agent_phase'])}[/bold blue] {elapsed:.1f}s"
            )

        if snap["completed_tool_names"]:
            done_names = snap["completed_tool_names"][-4:]
            done_count = snap["tools_completed_this_turn"]
            suffix = "" if done_count <= 4 else f", +{done_count - 4} more"
            parts.append(f"[green]✓[/green] done: {', '.join(done_names)}{suffix}")
        elif snap["tools_completed_this_turn"] > 0:
            parts.append(f"[green]✓[/green] {snap['tools_completed_this_turn']} tools done")

        # ── Turn timing ──
        if snap["turn_start"]:
            turn_t = now - snap["turn_start"]
            parts.append(f"[dim]⏱ turn[/dim] {turn_t:.0f}s")

        # ── LLM calls this turn ──
        if snap["turn_calls"]:
            parts.append(f"[dim]📡[/dim] {snap['turn_calls']}")

        # ── Token usage ──
        total_tokens = snap["total_prompt_tokens"] + snap["total_completion_tokens"]
        if total_tokens:
            in_k = snap["turn_prompt_tokens"] / 1000
            out_k = snap["turn_completion_tokens"] / 1000
            token_str = f"[dim]🪙[/dim] ↑{in_k:.1f}k ↓{out_k:.1f}k"
            if snap["total_calls"] > 1:
                total_k = total_tokens / 1000
                token_str += f" [dim]Σ{total_k:.0f}k[/dim]"
            if snap["turn_cached_tokens"] > 0:
                cache_pct = (snap["turn_cached_tokens"] / max(snap["turn_prompt_tokens"], 1)) * 100
                token_str += f" [green]⚡{cache_pct:.0f}%cache[/green]"
            parts.append(token_str)

        # ── Context window % ──
        try:
            from apk_agent.agent.graph import _compactor
            meter = _context_meter(_compactor, snap["last_input_tokens"])
            if meter:
                ctx_pct, color = meter
                parts.append(f"[{color}]ctx {ctx_pct:.0f}%[/{color}]")
        except Exception:
            pass

        for name in snap["orphans"]:
            extra_lines.append(
                f"[dim yellow]background: {_escape_markup(name)} still finishing[/dim yellow]"
            )

        if not parts and not extra_lines:
            return Text("")

        separator = " │ "
        line = separator.join(parts)
        if extra_lines:
            chunks = [line] if line else []
            chunks.extend(extra_lines)
            line = "\n".join(chunks)
        return Text.from_markup(f"[dim]───[/dim] {line} [dim]───[/dim]")

    @property
    def is_active(self) -> bool:
        return self._active


# Global live status bar
live_bar = LiveStatusBar()


def _live_progress_listener(event: str, task) -> None:
    """Listener on ProgressManager — feeds tool progress into the live bar.

    State is picked up by the status bar's refresh thread. This listener does
    not call Live.refresh().
    """
    from apk_agent.progress import progress_manager

    active_tasks = progress_manager.get_active_tasks()

    if event == "start":
        token_tracker.sync_running_tools(active_tasks or [task.name])
    elif event == "update":
        token_tracker.sync_running_tools(active_tasks or [task])
        pct = task.progress_pct
        detail = task.metadata.get("detail", "")
        token_tracker.update_tool_progress(pct, detail, task.name)
    elif event == "complete":
        token_tracker.clear_active_tool(task.name)
        token_tracker.sync_running_tools(active_tasks)
        if not active_tasks:
            token_tracker.set_agent_phase("finalizing tool batch")


def enable_live_progress() -> None:
    """Register the live progress listener on the global progress_manager.

    Call once at CLI startup.
    """
    from apk_agent.progress import progress_manager
    progress_manager.add_listener(_live_progress_listener)


def print_hitl_prompt(prompt_text: str) -> None:
    """Render a human-in-the-loop prompt with distinct styling."""
    if prompt_text.startswith("❓"):
        title = "❓ Agent Needs Your Input"
        style = "bright_magenta"
    else:
        title = "🔒 Human Review Required"
        style = "yellow"
    console.print(Panel(
        prompt_text,
        title=f"[bold]{title}[/]",
        border_style=style,
        padding=(1, 2),
    ))


def print_user_message(content: str) -> None:
    """Render a user message."""
    console.print(f"\n[bold green]▶ You:[/] {_escape_markup(content)}")


def print_error(message: str) -> None:
    """Print an error message."""
    console.print(f"[bold red]❌ Error:[/] {_escape_markup(message)}")


def print_warning(message: str) -> None:
    """Print a warning."""
    console.print(f"[bold yellow]⚠️  Warning:[/] {_escape_markup(message)}")


def print_success(message: str) -> None:
    """Print a success message."""
    console.print(f"[bold green]✅ {_escape_markup(message)}[/]")


def print_info(message: str) -> None:
    """Print an info message."""
    console.print(f"[bold blue]ℹ️  {_escape_markup(message)}[/]")


# ---------------------------------------------------------------------------
# Status & Progress
# ---------------------------------------------------------------------------

def print_status(
    project_id: str,
    apk_name: str,
    status: str,
    current_step: str = "",
) -> None:
    """Print project status."""
    normalized_status = str(status or "unknown").strip().lower()
    border_style = "green" if normalized_status in {"active", "running", "ready"} else "yellow" if normalized_status in {"idle", "paused"} else "red" if normalized_status in {"error", "failed"} else "blue"
    status_icon = "🟢" if border_style == "green" else "🟡" if border_style == "yellow" else "🔴" if border_style == "red" else "🔵"

    table = Table(show_header=False, border_style="dim", box=None, padding=(0, 1), expand=True)
    table.add_column(style="bold cyan", width=12)
    table.add_column()
    table.add_row("Project", f"[bold]{project_id}[/]")
    table.add_row("APK", f"[bold]{apk_name}[/]")
    table.add_row("Status", f"{status_icon} [bold]{status}[/]")
    if current_step:
        table.add_row("Current", f"[bold]{current_step}[/]")

    footer = "[dim]Use /dashboard for the full cockpit, /findings for risk review, and /patches for mutation history.[/]"
    console.print(Panel(Group(table, Text.from_markup(footer)), title="📊 Session Status", border_style=border_style, padding=(0, 1)))


def print_task_plan(plan: list[dict]) -> None:
    """Display the agent's current task plan in a compact table."""
    if not plan:
        return

    status_icons = {
        "pending": "[dim]⏳[/]",
        "in_progress": "[yellow]🔄[/]",
        "done": "[green]✅[/]",
        "failed": "[red]❌[/]",
        "skipped": "[dim]⏭️[/]",
    }

    table = Table(
        title="📋 Task Plan",
        show_header=True,
        header_style="bold cyan",
        border_style="dim",
        padding=(0, 1),
    )
    table.add_column("#", style="bold", width=3)
    table.add_column("Task", min_width=30)
    table.add_column("Status", width=14)

    done = 0
    total = len(plan)
    for t in plan:
        tid = str(t.get("id", "?"))
        desc = t.get("desc", t.get("description", t.get("title", t.get("task", "—"))))
        status = t.get("status", "pending")
        icon = status_icons.get(status, f"[dim]{status}[/]")
        if status == "done":
            done += 1
            style = "dim green"
        elif status == "in_progress":
            style = "bold yellow"
        elif status == "failed":
            style = "red"
        else:
            style = ""
        table.add_row(tid, f"[{style}]{desc}[/]" if style else desc, icon)

    console.print(table)
    console.print(f"  [dim]Progress: {done}/{total} completed[/]")


def print_progress_summary(summary: dict) -> None:
    """Print a progress summary from the ProgressManager."""
    elapsed = summary.get("elapsed", 0)
    total = summary.get("total", 0)
    completed = summary.get("completed", 0)
    failed = summary.get("failed", 0)
    running = summary.get("running", 0)

    # Build progress table
    table = Table(title="📊 Task Progress", show_header=True, header_style="bold cyan")
    table.add_column("Task", style="white", min_width=25)
    table.add_column("Status", style="white", width=12)
    table.add_column("Time", style="dim", width=8)
    table.add_column("Progress", style="white", width=10)

    status_icons = {
        "pending": "⏳",
        "running": "🔄",
        "success": "✅",
        "failed": "❌",
        "skipped": "⏭️",
        "retrying": "🔁",
    }

    for task in summary.get("tasks", []):
        icon = status_icons.get(task["status"], "?")
        status_style = {
            "success": "green",
            "failed": "red",
            "running": "yellow",
            "retrying": "yellow",
        }.get(task["status"], "dim")

        pct = f"{task['progress_pct']:.0f}%"
        time_str = f"{task['elapsed']:.1f}s" if task["elapsed"] > 0 else "-"
        retry_note = f" (retry {task['retries']})" if task["retries"] > 0 else ""

        table.add_row(
            task["name"],
            f"[{status_style}]{icon} {task['status']}{retry_note}[/]",
            time_str,
            pct,
        )

    console.print(table)
    console.print(
        f"  Overall: {completed}/{total} done | {failed} failed | {running} running | "
        f"Elapsed: {elapsed:.1f}s"
    )


def print_orchestrator_plan(plan: dict) -> None:
    """Display the orchestrator's execution plan."""
    console.print(Panel(
        _format_plan(plan),
        title="🎯 Orchestrator Execution Plan",
        border_style="cyan",
        padding=(1, 2),
    ))


def _format_plan(plan: dict) -> str:
    """Format an orchestrator plan for display."""
    lines = []

    parallel = plan.get("parallel", [])
    sequential = plan.get("sequential", [])

    if parallel:
        lines.append("[bold]Phase 1 — Parallel Execution:[/]")
        for i, task in enumerate(parallel, 1):
            lines.append(f"  {i}. [{task['agent']}] {task['task'][:80]}")
        lines.append("")

    if sequential:
        phase = 2 if parallel else 1
        lines.append(f"[bold]Phase {phase} — Sequential Execution:[/]")
        for i, task in enumerate(sequential, 1):
            lines.append(f"  {i}. [{task['agent']}] {task['task'][:80]}")

    return "\n".join(lines)


def print_sub_agent_result(result: dict) -> None:
    """Display a sub-agent's result."""
    icon = "✅" if result.get("success") else "❌"
    style = "green" if result.get("success") else "red"
    role = result.get("role", "Unknown Agent")
    iterations = result.get("iterations", 0)
    content = result.get("result", "No result")

    if len(content) > 2000:
        content = content[:2000] + "\n... (truncated)"

    try:
        md = Markdown(content)
        display = md
    except Exception:
        display = content

    console.print(Panel(
        display,
        title=f"{icon} {role} ({iterations} steps)",
        border_style=style,
        padding=(0, 1),
    ))


# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

def print_help() -> None:
    """Print help text for available commands."""
    # Get actual tool count
    try:
        from apk_agent.agent.tools_def import ALL_TOOLS
        tool_count = str(len(ALL_TOOLS))
    except Exception:
        tool_count = "90"

    header = Panel(
        f"[bold bright_white]{tool_count} tools across analysis, patching, validation, packaging, and runtime follow-up.[/]\n"
        "[dim]Use the cockpit commands below to move between project overview, patch execution, and delivery without losing session context.[/]",
        title="📖 APK Agent Help",
        border_style="bright_cyan",
        padding=(1, 2),
    )

    project_panel = _make_info_panel(
        "📦 Project & Sessions",
        [
            "/new <apk_path> — create another project from an APK/XAPK file",
            "/list — list all projects in the workspace",
            "Existing project entry: restart with --project <id>",
        ],
        border_style="cyan",
    )
    cockpit_panel = _make_info_panel(
        "🧭 Cockpit & Visibility",
        [
            "/dashboard — full overview: findings, patches, progress, context",
            "/findings  /patches  /tools  /status  /session",
            "/tokens  /logs  /report  /progress  /plan",
        ],
        border_style="green",
    )
    mode_panel = _make_info_panel(
        "🎛 Execution Modes",
        [
            "/auto — one-shot execution with minimal interruption",
            "/human — subtask-by-subtask control with clarification pauses",
            "/orchestrator — parallel sub-agents for decomposed work",
            "/normal — switch back to standard chat execution",
        ],
        border_style="magenta",
    )
    control_panel = _make_info_panel(
        "⚙ Runtime Controls",
        [
            "/context — view or set context window (example: /context 1000000)",
            "/compact — show compaction status",
            "/reset — delete session history and start fresh",
            "/stop  /quit — stop work or exit the CLI",
        ],
        border_style="yellow",
    )
    flags_panel = _make_info_panel(
        "🧪 CLI Flags",
        [
            "--project / -p ID — start directly in an existing project",
            "--model / -m MODEL — override the LLM model name",
            "--context-window / -c N — set context window in tokens (0=auto)",
            "--telegram / --no-telegram — start/skip the Telegram bridge",
            "--auto  --verbose / -v",
        ],
        border_style="blue",
    )
    examples_panel = _make_info_panel(
        "🔥 High-Value Prompts",
        [
            '"full security audit of this APK"',
            '"bypass premium and validate every patch"',
            '"find hardcoded API keys and secrets"',
            '"run taint analysis to find data leaks"',
            '"remove ads, rebuild, and sign"',
        ],
        border_style="bright_red",
    )

    console.print(header)
    console.print(project_panel)
    console.print(cockpit_panel)
    console.print(mode_panel)
    console.print(control_panel)
    console.print(flags_panel)
    console.print(examples_panel)


_TOOL_CATEGORY_ORDER = [
    "Planning & Memory",
    "Decompilation & Build",
    "Manifest & Components",
    "Smali Analysis",
    "Graph, Index & Architecture",
    "Search & Discovery",
    "Security & Scanning",
    "Feature & Bypass",
    "Deep Tracing & Injection",
    "File & Evidence",
    "Patching & Validation",
    "Other & Unsorted",
]

_TOOL_CATEGORY_ICONS = {
    "Planning & Memory": "🧠",
    "Decompilation & Build": "🔨",
    "Manifest & Components": "📋",
    "Smali Analysis": "🔬",
    "Graph, Index & Architecture": "🕸️ ",
    "Search & Discovery": "🔍",
    "Security & Scanning": "🛡️ ",
    "Feature & Bypass": "🔓",
    "Deep Tracing & Injection": "💉",
    "File & Evidence": "📁",
    "Patching & Validation": "🩹",
    "Other & Unsorted": "📦",
}

_PLANNING_TOOL_NAMES = {
    "update_task_plan",
    "edit_task_plan",
    "mark_task_done",
    "update_scratchpad",
    "update_execution_plan",
    "set_active_plan_task",
    "record_plan_outcome",
    "get_execution_plan_status",
}


def _plan_progress_snapshot(state: dict[str, Any]) -> dict[str, Any] | None:
    execution_plan = state.get("execution_plan") or {}
    execution_tasks = list(execution_plan.get("tasks") or [])
    if execution_tasks:
        summary = state.get("execution_plan_summary") or {}
        done = int(summary.get("done", sum(1 for item in execution_tasks if item.get("status") == "done")) or 0)
        total = int(summary.get("total_tasks", len(execution_tasks)) or len(execution_tasks))
        return {
            "label": "Adaptive Plan",
            "done": done,
            "total": total,
            "active_path": list(
                summary.get("active_task_path")
                or execution_plan.get("active_task_path")
                or state.get("active_task_path")
                or []
            ),
            "revision": int(
                summary.get("revision")
                or execution_plan.get("revision")
                or state.get("plan_revision")
                or 0
            ),
            "mode": str(
                summary.get("mode")
                or execution_plan.get("mode")
                or state.get("plan_mode")
                or ""
            ).strip(),
        }

    task_plan = state.get("task_plan") or []
    if task_plan:
        return {
            "label": "Plan",
            "done": sum(1 for item in task_plan if item.get("status") == "done"),
            "total": len(task_plan),
            "active_path": [],
            "revision": 0,
            "mode": "",
        }

    return None


def _categorize_tool_name(name: str) -> str:
    if name in _PLANNING_TOOL_NAMES:
        return "Planning & Memory"
    if name in {"apktool_decompile", "jadx_decompile", "dex2jar_convert", "aapt2_dump", "apktool_build", "zipalign_apk_tool", "sign_apk"}:
        return "Decompilation & Build"
    if name in {
        "parse_manifest", "identify_app_packages", "analyze_attack_surface", "analyze_network_config",
        "rename_package_identity", "find_resource_colors", "find_resource_styles", "replace_resource_colors",
        "list_resource_drawables", "analyze_native_libs", "analyze_native_re_core", "analyze_manifest_deep",
        "score_permissions", "analyze_certificate",
    }:
        return "Manifest & Components"
    if name in {
        "scan_smali_classes", "analyze_smali_class", "find_string_decryption_patterns", "find_method_xrefs",
        "analyze_method_deep", "detect_protections", "trace_call_chain", "reconstruct_strings",
    }:
        return "Smali Analysis"
    if name.startswith("graph_") or name.startswith("index_") or name in {
        "build_graph_and_index", "build_smali_index", "smali_index_stats", "semantic_method_slice",
        "find_enforcement_surfaces", "map_semantic_architecture", "recover_hidden_state_model",
        "profile_guard_and_revalidation_surface", "build_app_knowledge_pack", "summarize_app_knowledge",
        "query_app_knowledge", "build_behavior_graph", "summarize_behavior_graph", "query_behavior_graph",
        "build_source_of_truth_pack", "summarize_source_of_truth", "query_source_of_truth",
        "recover_state_transitions", "map_security_surfaces", "analyze_network_behavior",
        "recover_semantic_symbols", "build_dart_aot_index",
    }:
        return "Graph, Index & Architecture"
    if name in {
        "context_search", "multi_search", "xref_search", "directory_overview", "refine_search",
        "batch_read_smali_methods", "smart_search", "extract_strings", "search_in_code", "search_interceptors",
        "search_native_code", "search_dynamic_loaders", "route_reverse_engineering_workflow", "find_entry_points",
        "map_hierarchy", "analyze_shared_prefs", "extract_native_strings", "scan_assets_secrets", "search_binary_strings",
        "analyze_dart_aot", "locate_dart_aot_candidates", "plan_native_patch_targets",
    }:
        return "Search & Discovery"
    if name in {
        "scan_vulnerabilities", "list_vuln_patterns", "unified_scan", "get_threat_model", "analyze_data_flow",
        "run_taint_analysis", "find_hardcoded_crypto", "scan_cloud_secrets",
    }:
        return "Security & Scanning"
    if name in {
        "map_feature_checks", "analyze_subscription_model", "auto_patch_bypass", "patch_flutter_ssl",
        "inject_network_security_config", "patch_manifest_security", "remove_ads", "list_bypass_categories",
        "generate_bypass_plans", "locate_feature_controls", "discover_entity_classes", "detect_gate_chain",
        "trace_field_writers", "validate_patch_completeness", "smart_entity_patch", "frida_script_generator",
        "diff_apk_variants",
    }:
        return "Feature & Bypass"
    if name in {
        "trace_field_access", "find_class_instantiations", "inject_smali_code", "generate_constructor_override",
        "inject_startup_hook", "batch_patch_methods", "trace_data_pipeline", "map_ui_gates",
        "patch_shared_prefs_reads", "identify_server_checks", "cross_reference_map", "deobfuscate_names",
        "find_dynamic_checks", "extract_all_urls", "verify_bypass_completeness", "plan_runtime_hooks",
        "plan_runtime_menu_workflow", "draft_runtime_menu_from_hooks", "inject_runtime_menu_scaffold",
        "configure_runtime_menu_manifest", "inject_runtime_override_layer",
    }:
        return "Deep Tracing & Injection"
    if name in {
        "read_file", "write_file", "list_files", "save_evidence", "load_evidence", "search_evidence",
        "get_evidence_summary", "generate_report",
    }:
        return "File & Evidence"
    if name in {
        "validate_patch", "diff_patched_file", "apply_text_patch", "preview_text_patch", "apply_smali_patch",
        "preview_smali_patch", "restore_smali_backup", "patch_binary_hex", "patch_binary_strings",
        "patch_api_response_flow", "validate_patch_pipeline", "generate_runtime_validation_plan",
        "preview_dart_aot_patch", "apply_dart_aot_patch", "validate_dart_aot_patch",
    }:
        return "Patching & Validation"
    return "Other & Unsorted"


def _build_tool_categories(tool_names: list[str]) -> dict[str, list[str]]:
    categories = {category: [] for category in _TOOL_CATEGORY_ORDER}
    for name in tool_names:
        categories[_categorize_tool_name(name)].append(name)
    return categories


# ---------------------------------------------------------------------------
# Print helpers that use the new TokenTracker / LiveStatusBar
# ---------------------------------------------------------------------------


def print_status_bar() -> None:
    """Print a one-shot snapshot of the current token/tool state.

    For the `/tokens` command — NOT the persistent bar.
    """
    tt = token_tracker
    table = Table(
        title="🪙 Token Usage",
        show_header=True,
        header_style="bold cyan",
        border_style="dim",
        padding=(0, 1),
    )
    table.add_column("Metric", style="bold")
    table.add_column("This Turn", justify="right")
    table.add_column("Session", justify="right")

    table.add_row(
        "Prompt tokens",
        f"{tt.turn_prompt_tokens:,}",
        f"{tt.total_prompt_tokens:,}",
    )
    table.add_row(
        "Completion tokens",
        f"{tt.turn_completion_tokens:,}",
        f"{tt.total_completion_tokens:,}",
    )
    table.add_row(
        "Total tokens",
        f"{tt.turn_prompt_tokens + tt.turn_completion_tokens:,}",
        f"{tt.total_tokens:,}",
    )
    table.add_row(
        "LLM calls",
        str(tt.turn_calls),
        str(tt.total_calls),
    )
    table.add_row(
        "Cached tokens",
        f"{tt.turn_cached_tokens:,}",
        f"{tt.total_cached_tokens:,}",
    )
    if tt.total_cached_tokens > 0:
        save_pct = (tt.total_cached_tokens / max(tt.total_prompt_tokens, 1)) * 100
        table.add_row(
            "Cache hit rate",
            "",
            f"[green]⚡ {save_pct:.0f}%[/green]",
        )

    console.print(table)

    # Context window
    try:
        from apk_agent.agent.graph import _compactor
        meter = _context_meter(_compactor)
        if meter:
            ctx_pct, color = meter
            bar_str = _context_bar(ctx_pct, color, 30)
            console.print(
                f"  Context window: [{bar_str}] [{color}]{ctx_pct:.0f}%[/{color}]"
            )
    except Exception:
        pass


def print_turn_summary() -> None:
    """Print a compact summary line at the end of an agent turn."""
    tt = token_tracker
    if not tt.turn_start:
        return

    elapsed = tt.turn_elapsed
    parts = []
    parts.append(f"{elapsed:.1f}s")
    if tt.turn_calls:
        parts.append(f"{tt.turn_calls} calls")
    if tt.turn_prompt_tokens or tt.turn_completion_tokens:
        in_k = tt.turn_prompt_tokens / 1000
        out_k = tt.turn_completion_tokens / 1000
        parts.append(f"↑{in_k:.1f}k ↓{out_k:.1f}k")
    if tt.turn_cached_tokens:
        cache_pct = (tt.turn_cached_tokens / max(tt.turn_prompt_tokens, 1)) * 100
        parts.append(f"⚡{cache_pct:.0f}%")
    if tt._tools_completed_this_turn:
        parts.append(f"{tt._tools_completed_this_turn} tools")

    # Context usage
    try:
        from apk_agent.agent.graph import _compactor
        meter = _context_meter(_compactor)
        if meter:
            ctx_pct, color = meter
            parts.append(f"[{color}]ctx {ctx_pct:.0f}%[/{color}]")
    except Exception:
        pass

    if tt.total_tokens:
        total_k = tt.total_tokens / 1000
        parts.append(f"Σ{total_k:.1f}k")

    separator = " │ "
    console.print(Panel(f"[dim]{separator.join(parts)}[/]", title="Turn Summary", border_style="dim", padding=(0, 1), expand=False))


# ---------------------------------------------------------------------------
# Dashboard — rich multi-panel overview
# ---------------------------------------------------------------------------


def print_dashboard(state: dict | None = None) -> None:
    """Print a rich multi-panel dashboard showing overall analysis state.

    Args:
        state: The agent's current state dict (from graph checkpoint).
    """
    if not state:
        console.print("[dim]No state available. Run an analysis first.[/]")
        return

    findings = state.get("findings") or []
    patches = state.get("patch_results") or []
    patch_registry = state.get("patch_registry") or []
    scratchpad = state.get("scratchpad") or {}
    graph_ready = state.get("graph_ready", False)
    target_pkgs = state.get("target_packages") or []
    plan_snapshot = _plan_progress_snapshot(state)

    kpi_panels = [
        Panel(f"[bold cyan]{len(findings)}[/]\n[dim]Findings[/]", title="🔍 Risks", border_style="cyan", padding=(0, 1), expand=True),
        Panel(f"[bold green]{len(patches)}[/]\n[dim]Patch runs[/]", title="🩹 Mutations", border_style="green", padding=(0, 1), expand=True),
        Panel(f"[bold yellow]{len(patch_registry)}[/]\n[dim]Registry entries[/]", title="📚 Journal", border_style="yellow", padding=(0, 1), expand=True),
        Panel(f"[bold magenta]{len(scratchpad)}[/]\n[dim]Scratchpad notes[/]", title="🧠 Memory", border_style="magenta", padding=(0, 1), expand=True),
    ]

    # ── Findings summary panel ──
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = (f.get("severity") or "INFO").upper()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    findings_lines = []
    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}
    icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️ "}
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = severity_counts[sev]
        if count > 0:
            findings_lines.append(f"  {icons[sev]} [{colors[sev]}]{sev}: {count}[/{colors[sev]}]")
    if not findings_lines:
        findings_lines.append("  [dim]No findings yet[/]")

    findings_panel = Panel(
        "\n".join(findings_lines),
        title=f"[bold]🔍 Findings ({len(findings)})[/]",
        border_style="cyan",
        padding=(0, 1),
    )

    # ── Patches summary panel ──
    patch_ok = sum(1 for p in patches if p.get("success"))
    patch_fail = sum(1 for p in patches if not p.get("success"))
    reg_status = {"applied": 0, "verified": 0, "failed": 0, "user_rejected": 0}
    for r in patch_registry:
        st = r.get("status", "unknown")
        reg_status[st] = reg_status.get(st, 0) + 1

    patch_lines = []
    if patches:
        patch_lines.append(f"  [green]✅ {patch_ok} applied[/]  [red]❌ {patch_fail} failed[/]")
    if reg_status.get("verified"):
        patch_lines.append(f"  [bold green]✔️  {reg_status['verified']} verified[/]")
    if reg_status.get("user_rejected"):
        patch_lines.append(f"  [yellow]🔄 {reg_status['user_rejected']} user rejected[/]")
    if not patch_lines:
        patch_lines.append("  [dim]No patches yet[/]")

    patches_panel = Panel(
        "\n".join(patch_lines),
        title=f"[bold]🔧 Patches ({len(patches)})[/]",
        border_style="green",
        padding=(0, 1),
    )

    # ── Progress panel ──
    progress_lines = []
    if plan_snapshot:
        done = int(plan_snapshot["done"])
        total = int(plan_snapshot["total"])
        bar_w = 20
        filled = int(done / max(total, 1) * bar_w)
        bar = f"[green]{'█' * filled}[/][dim]{'░' * (bar_w - filled)}[/]"
        progress_lines.append(f"  {plan_snapshot['label']}: [{bar}] {done}/{total}")
        active_path = list(plan_snapshot.get("active_path") or [])
        if active_path:
            progress_lines.append(f"  Active: {' > '.join(active_path[:3])}")
        revision = int(plan_snapshot.get("revision", 0) or 0)
        mode = str(plan_snapshot.get("mode") or "").strip()
        if revision > 0:
            suffix = f" ({mode})" if mode else ""
            progress_lines.append(f"  Plan rev: {revision}{suffix}")
    if scratchpad:
        progress_lines.append(f"  Scratchpad: {len(scratchpad)} entries")
    if target_pkgs:
        progress_lines.append(f"  Scope: {', '.join(target_pkgs[:3])}")
    if graph_ready:
        progress_lines.append("  Code Graph: [green]● loaded[/]")
    if not progress_lines:
        progress_lines.append("  [dim]No progress data yet[/]")

    progress_panel = Panel(
        "\n".join(progress_lines),
        title="[bold]📊 Progress[/]",
        border_style="yellow",
        padding=(0, 1),
    )

    # ── Context panel ──
    tt = token_tracker
    ctx_lines = []
    if tt.total_tokens:
        ctx_lines.append(f"  Tokens: {tt.total_tokens:,}  ({tt.total_calls} calls)")
    try:
        from apk_agent.agent.graph import _compactor
        if _compactor:
            meter = _context_meter(_compactor)
            if meter:
                ctx_pct, color = meter
                bar = _context_bar(ctx_pct, color, 20)
                ctx_lines.append(f"  Context: [{bar}] [{color}]{ctx_pct:.0f}%[/{color}]")
            if meter or _compactor.compact_count:
                ctx_lines.append(f"  Compactions: {_compactor.compact_count}")
    except Exception:
        pass
    if tt.total_cached_tokens > 0:
        cache_pct = (tt.total_cached_tokens / max(tt.total_prompt_tokens, 1)) * 100
        ctx_lines.append(f"  Cache hit: [green]⚡ {cache_pct:.0f}%[/green]")
    if not ctx_lines:
        ctx_lines.append("  [dim]No data yet[/]")

    context_panel = Panel(
        "\n".join(ctx_lines),
        title="[bold]🪙 Context[/]",
        border_style="magenta",
        padding=(0, 1),
    )

    highlights_lines = []
    if findings:
        top = findings[0]
        highlights_lines.append(f"Top finding: {(top.get('severity') or 'INFO').upper()} • {top.get('title') or top.get('name') or 'Finding'}")
    if patch_registry:
        latest_patch = patch_registry[-1]
        highlights_lines.append(f"Latest patch: {latest_patch.get('tool', 'patch')} → {latest_patch.get('status', 'unknown')}")
    if target_pkgs:
        highlights_lines.append(f"Target packages: {', '.join(target_pkgs[:4])}")
    if plan_snapshot and plan_snapshot.get("active_path"):
        highlights_lines.append(f"Active path: {' > '.join(plan_snapshot['active_path'][:4])}")
    if not highlights_lines:
        highlights_lines.append("No recent highlights yet — run analysis or patching to populate the cockpit.")

    highlights_panel = Panel(
        "\n".join(f"• {line}" for line in highlights_lines),
        title="[bold]✨ Highlights[/]",
        border_style="bright_cyan",
        padding=(0, 1),
    )

    console.print(Columns(kpi_panels, equal=True, expand=True))
    console.print(Columns([findings_panel, patches_panel], equal=True, expand=True))
    console.print(Columns([progress_panel, context_panel], equal=True, expand=True))
    console.print(highlights_panel)


def print_findings_list(findings: list[dict]) -> None:
    """Print all findings with severity highlighting in a rich table."""
    if not findings:
        console.print("[dim]No findings recorded yet.[/]")
        return

    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}
    icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️ "}

    table = Table(
        title=f"🔍 Findings ({len(findings)})",
        show_header=True,
        header_style="bold cyan",
        border_style="dim",
        padding=(0, 1),
        expand=True,
    )
    table.add_column("#", style="bold", width=4, justify="center")
    table.add_column("Sev", width=10)
    table.add_column("Category", width=16)
    table.add_column("Title", min_width=30)
    table.add_column("Location", style="dim", width=30)

    for i, f in enumerate(findings, 1):
        sev = (f.get("severity") or "INFO").upper()
        icon = icons.get(sev, "ℹ️ ")
        color = colors.get(sev, "dim")
        category = f.get("category", "—")
        title = f.get("title", "Finding")
        location = f.get("location", "")
        if len(title) > 50:
            title = title[:47] + "..."
        if len(location) > 30:
            location = "…" + location[-28:]
        table.add_row(
            str(i),
            f"[{color}]{icon} {sev}[/{color}]",
            category,
            title,
            location,
        )

    console.print(table)

    # Severity summary
    sev_summary = {}
    for f in findings:
        sev = (f.get("severity") or "INFO").upper()
        sev_summary[sev] = sev_summary.get(sev, 0) + 1
    parts = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sev_summary.get(sev, 0) > 0:
            color = colors.get(sev, "dim")
            parts.append(f"[{color}]{sev}: {sev_summary[sev]}[/{color}]")
    if parts:
        console.print(f"  {' │ '.join(parts)}")


def print_patches_list(patches: list[dict], registry: list[dict] | None = None) -> None:
    """Print all patches with status in a rich table."""
    if not patches and not registry:
        console.print("[dim]No patches applied yet.[/]")
        return

    table = Table(
        title=f"🔧 Patches ({len(patches)})",
        show_header=True,
        header_style="bold cyan",
        border_style="dim",
        padding=(0, 1),
        expand=True,
    )
    table.add_column("#", style="bold", width=4, justify="center")
    table.add_column("Status", width=12)
    table.add_column("Tool", width=18)
    table.add_column("Target", min_width=30)
    table.add_column("Steps", width=8, justify="center")

    status_icons = {
        True: "[green]✅ OK[/]",
        False: "[red]❌ FAIL[/]",
    }

    for i, p in enumerate(patches, 1):
        success = p.get("success", False)
        status = status_icons.get(success, "[dim]?[/]")
        tool_name = p.get("tool", "—")
        target = p.get("target_file", "—")
        if len(target) > 35:
            target = "…" + target[-33:]
        steps = f"{p.get('steps_applied', 0)}/{p.get('steps_total', 0)}"
        table.add_row(str(i), status, tool_name, target, steps)

    console.print(table)

    # Coverage from registry
    if registry:
        ok = sum(1 for r in registry if r.get("status") in ("applied", "verified"))
        failed = sum(1 for r in registry if r.get("status") == "failed")
        rejected = sum(1 for r in registry if r.get("status") == "user_rejected")
        total = len(registry)
        coverage = (ok / max(total, 1)) * 100
        color = "green" if coverage >= 80 else ("yellow" if coverage >= 50 else "red")
        console.print(
            f"  Registry: {total} entries │ "
            f"[green]{ok} applied[/] │ [red]{failed} failed[/] │ [yellow]{rejected} rejected[/] │ "
            f"Coverage: [{color}]{coverage:.0f}%[/{color}]"
        )


def print_tools_list() -> None:
    """Print all tools grouped by category in a compact display."""
    try:
        from apk_agent.agent.tools_def import ALL_TOOLS
    except Exception:
        console.print("[dim]Could not load tools.[/]")
        return

    categories = _build_tool_categories([tool.name for tool in ALL_TOOLS])

    total = len(ALL_TOOLS)
    console.print(Panel(
        f"[bold bright_white]{total} tools[/] grouped by execution surface so you can reach the right capability faster.\n"
        "[dim]Planning, architecture, patching, deep tracing, packaging, and evidence are all separated below.[/]",
        title="🧰 Tool Catalog",
        border_style="bright_cyan",
        padding=(1, 2),
    ))

    tool_panels: list[Panel] = []
    for cat_name, tools in categories.items():
        if not tools:
            continue
        icon = _TOOL_CATEGORY_ICONS.get(cat_name, "📦")
        body = "\n".join(f"• [cyan]{tool}[/]" for tool in tools)
        tool_panels.append(
            Panel(
                body,
                title=f"{icon} {cat_name} [dim]({len(tools)})[/]",
                border_style="dim",
                padding=(0, 1),
                expand=True,
            )
        )

    console.print(Columns(tool_panels, equal=True, expand=True))

