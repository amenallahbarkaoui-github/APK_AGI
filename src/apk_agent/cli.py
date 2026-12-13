"""Interactive Chat CLI — the main entry point for APK Agent.

Usage:
    python -m apk_agent.cli                      — Launch interactive mode
    python -m apk_agent.cli "path/to/app.apk"    — Start with an APK directly
"""

from __future__ import annotations

import json
import logging
import os
import queue
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import click
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from apk_agent.config import AppConfig
from apk_agent.llm.provider import (
    is_connection_lost_error,
    is_quota_exhausted_error,
    is_retryable_api_error,
)
from apk_agent.parallelism import build_langgraph_run_config
from apk_agent.session import (
    ActiveSession,
    SessionMeta,
    clear_active_session,
    delete_session,
    get_sqlite_checkpointer,
    has_session,
    load_active_session,
    load_session_meta,
    save_active_session,
    save_session_meta,
    update_active_session,
)
from apk_agent.ui import (
    console,
    live_bar,
    print_ai_message,
    print_dashboard,
    print_error,
    print_findings_list,
    print_help,
    print_hitl_prompt,
    print_info,
    print_patches_list,
    print_success,
    print_status,
    print_status_bar,
    print_tool_output,
    print_tool_start,
    print_tools_list,
    print_turn_summary,
    print_user_message,
    print_warning,
    print_welcome,
    enable_live_progress,
    token_tracker,
)
from apk_agent.workspace import Project, ProjectManager


# ---------------------------------------------------------------------------
# Module-level workspace root for active session updates from stream processor
# ---------------------------------------------------------------------------
_active_workspace_root: Path | None = None
_last_session_update: float = 0.0  # monotonic timestamp for throttling
_turn_in_progress = False
_WINERROR_LOCK_ATTEMPTS = 20
_WINERROR_LOCK_SECONDS = 30.0
_SIGINT_FORCE_EXIT_SEC = 3.0
_PLAN_UPDATE_TOOL_NAMES = {
    "update_task_plan",
    "edit_task_plan",
    "mark_task_done",
    "update_execution_plan",
    "set_active_plan_task",
    "record_plan_outcome",
    "get_execution_plan_status",
}

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def _setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        handlers=[logging.StreamHandler()],
    )


# ---------------------------------------------------------------------------
# Pretty startup banner
# ---------------------------------------------------------------------------

def _print_startup() -> None:
    """Print the large ASCII startup banner."""
    # Get actual tool count
    try:
        from apk_agent.agent.tools_def import ALL_TOOLS
        tool_count = len(ALL_TOOLS)
    except Exception:
        tool_count = 150

    inner_width = 66

    def _banner_row(text: str = "", *, markup: str | None = None, pad_left: int = 3) -> str:
        visible = text[:inner_width]
        padding = max(0, inner_width - len(visible))
        content = markup if markup is not None else visible
        return (
            "[bold bright_cyan]║[/]"
            f"{' ' * pad_left}{content}{' ' * padding}{' ' * (3 - pad_left)}"
            "[bold bright_cyan]║[/]"
        )

    console.print()
    console.print("[bold bright_cyan]╔══════════════════════════════════════════════════════════════════╗[/]")
    console.print(_banner_row())
    console.print(_banner_row(
        "█▀▀█ █▀▀█ █ █   █▀▀█ █▀▀▀ █▀▀▀ █▄  █ ▀▀█▀▀",
        markup="[bold bright_white]█▀▀█ █▀▀█ █ █   █▀▀█ █▀▀▀ █▀▀▀ █▄  █ ▀▀█▀▀[/]",
    ))
    console.print(_banner_row(
        "█▄▄█ █▄▄█ █▀▄   █▄▄█ █ ▀█ █▀▀▀ █ █ █   █",
        markup="[bold bright_white]█▄▄█ █▄▄█ █▀▄   █▄▄█ █ ▀█ █▀▀▀ █ █ █   █[/]",
    ))
    console.print(_banner_row(
        "█  █ █    █ █   █  █ █▄▄█ █▄▄▄ █  ▀█   █   v5.0",
        markup="[bold bright_white]█  █ █    █ █   █  █ █▄▄█ █▄▄▄ █  ▀█   █[/]   [dim]v5.0[/]",
    ))
    console.print(_banner_row())
    console.print(_banner_row(
        "AI-Powered Android APK Reverse Engineering & Patching",
        markup="[dim italic]AI-Powered Android APK Reverse Engineering & Patching[/]",
    ))
    console.print(_banner_row(
        f"{tool_count} Tools • Taint Analysis • Auto-Bypass • Code Graph",
        markup=f"[bold green]{tool_count}[/] [dim]Tools •[/] [bold yellow]Taint Analysis[/] [dim]•[/] [bold magenta]Auto-Bypass[/] [dim]•[/] [bold cyan]Code Graph[/]",
    ))
    console.print(_banner_row(
        "Reverse engineer • patch • validate • rebuild • ship",
        markup="[bold bright_white]Reverse engineer[/] [dim]•[/] [bold bright_white]patch[/] [dim]•[/] [bold bright_white]validate[/] [dim]•[/] [bold bright_white]rebuild[/] [dim]•[/] [bold bright_white]ship[/]",
    ))
    console.print(_banner_row(
        "Workflow: import APK/XAPK -> describe task -> monitor dashboard",
        markup="[dim]Workflow:[/] import APK/XAPK [dim]->[/] describe task [dim]->[/] monitor /dashboard",
    ))
    console.print(_banner_row(
        "Modes: /auto /human /orchestrator   Commands: /tools /status /help",
        markup="[dim]Modes:[/] /auto /human /orchestrator   [dim]Commands:[/] /tools /status /help",
    ))
    console.print(_banner_row())
    console.print("[bold bright_cyan]╚══════════════════════════════════════════════════════════════════╝[/]")
    console.print()


def _print_tools_status(config: AppConfig) -> None:
    """Show which tools are available in a compact grid."""
    tools = {
        "apktool": config.get_tool_path("apktool"),
        "jadx": config.get_tool_path("jadx"),
        "dex2jar": config.get_tool_path("dex2jar"),
        "aapt2": config.get_tool_path("aapt2"),
        "zipalign": config.get_tool_path("zipalign"),
        "apksigner": config.get_tool_path("apksigner"),
    }
    from rich.columns import Columns
    from rich.panel import Panel
    from rich.table import Table
    table = Table(
        show_header=False, show_edge=False, padding=(0, 1),
        expand=False, border_style="dim",
    )
    table.add_column(style="bold", width=14)
    table.add_column(width=14)
    table.add_column(width=14)

    # Arrange tools in 3 columns
    tool_items = list(tools.items())
    rows = [tool_items[i:i+3] for i in range(0, len(tool_items), 3)]
    for row in rows:
        cells = []
        for name, path in row:
            if path:
                cells.append(f"[green]● {name}[/]")
            else:
                cells.append(f"[yellow]○ {name}[/]")
        while len(cells) < 3:
            cells.append("")
        table.add_row(*cells)

    runtime_lines = []

    # Show model
    model_display = config.model_name.split("/")[-1] if "/" in config.model_name else config.model_name
    # Resolve context window for display
    from apk_agent.llm.provider import _FALLBACK_CONTEXT_WINDOW
    _ctx = config.context_window if config.context_window > 0 else _FALLBACK_CONTEXT_WINDOW
    _compact_at = int(_ctx * 0.50)
    _ctx_display = f"{_ctx:,}" if _ctx >= 1000 else str(_ctx)
    _ctx_note = "" if config.context_window > 0 else "  [yellow]⚠ not set, using fallback — set via --context-window or CONTEXT_WINDOW[/]"
    runtime_lines.append(f"Model: [bold]{model_display}[/]")
    runtime_lines.append(f"Context: {_ctx_display} tokens [dim](compact at {_compact_at:,})[/]{_ctx_note}")
    if config.telegram_enabled:
        telegram_status = "[bold green]●[/] configured"
    else:
        telegram_status = "[dim]off[/]"
    runtime_lines.append(f"Telegram: {telegram_status}")
    console.print(Columns([
        Panel(table, title="🔧 Toolchain", border_style="dim", padding=(0, 1)),
        Panel("\n".join(runtime_lines), title="🧪 Runtime", border_style="dim", padding=(0, 1)),
    ], equal=True, expand=False))
    console.print()


def _maybe_start_telegram_bridge(config: AppConfig, enabled_override: bool | None, verbose: bool) -> None:
    """Start the Telegram bridge in a detached background process if enabled."""
    should_start = config.telegram_auto_start if enabled_override is None else enabled_override
    if not should_start:
        return
    if not config.telegram_enabled:
        print_warning("Telegram bridge requested, but TELEGRAM_BOT_TOKEN / TELEGRAM_ALLOWED_CHAT_IDS are not fully configured.")
        return

    try:
        from apk_agent.telegram_bot import ensure_telegram_bot_running

        started, message = ensure_telegram_bot_running(config, verbose=verbose)
        if started:
            print_success(message)
        else:
            print_info(message)
    except Exception as e:
        print_warning(f"Failed to start Telegram bridge: {e}")


# ---------------------------------------------------------------------------
# Interactive project picker
# ---------------------------------------------------------------------------

def _pick_or_create_project(pm: ProjectManager, config: AppConfig, apk_path: str | None = None) -> Project | None:
    """Interactively pick an existing project or create a new one."""

    # If APK path was provided, just create the project
    if apk_path:
        apk_p = Path(apk_path.strip().strip('"').strip("'"))
        if not apk_p.is_file():
            print_error(f"APK file not found: {apk_p}")
            return None
        try:
            project = pm.create_project(str(apk_p), config.max_apk_size_mb)
            print_success(f"Project created: {project.id}")
            print_info(f"APK: {project.apk_name}")
            return project
        except ValueError as e:
            print_error(str(e))
            return None

    # Show existing projects
    projects = pm.list_projects()

    if projects:
        console.print("[bold]📦 Your projects:[/]\n")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold cyan", border_style="dim",
                      padding=(0, 1), expand=False)
        table.add_column("#", style="bold cyan", width=4, justify="center")
        table.add_column("APK Name", min_width=30)
        table.add_column("ID", style="dim", width=10)
        table.add_column("Status", width=12)

        for i, p in enumerate(projects, 1):
            status_style = "green" if p.status == "active" else "dim"
            status_icon = "●" if p.status == "active" else "○"
            table.add_row(
                str(i),
                p.apk_name,
                f"{p.id[:8]}…",
                f"[{status_style}]{status_icon} {p.status}[/]",
            )

        console.print(table)
        console.print(f"\n  [bold cyan][0][/] 📁 Load a new APK file\n")

        choice = console.input("[bold green]➜ Select a project (number): [/]").strip()

        if choice == "0" or not choice:
            return _ask_for_apk(pm, config)
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(projects):
                    project = projects[idx]
                    print_success(f"Opened: {project.apk_name} ({project.id[:8]}…)")
                    return project
                else:
                    print_error("Invalid selection.")
                    return None
            except ValueError:
                print_error("Please enter a number.")
                return None
    else:
        console.print("[bold]📦 No projects yet![/]\n")
        return _ask_for_apk(pm, config)


def _ask_for_apk(pm: ProjectManager, config: AppConfig) -> Project | None:
    """Ask the user for an APK file path and create a project."""

    # Auto-detect APK files in common locations (deep scan)
    search_dirs: list[Path] = []
    search_dirs.append(Path.cwd())
    # Project root (where the source code lives)
    project_root = Path(__file__).resolve().parent.parent.parent
    if project_root not in search_dirs:
        search_dirs.append(project_root)
    # Workspace root
    ws = config.workspace_path
    if ws.is_dir() and ws not in search_dirs:
        search_dirs.append(ws)
    # Also scan common user directories
    home = Path.home()
    for candidate in [home / "Desktop", home / "Downloads", home / "Documents"]:
        if candidate.is_dir() and candidate not in search_dirs:
            search_dirs.append(candidate)

    found_apks: list[Path] = []
    seen: set[str] = set()  # normalized resolved path strings for robust dedup
    for d in search_dirs:
        if not d.is_dir():
            continue
        # Scan top-level files
        try:
            for f in sorted(d.iterdir()):
                if f.is_file() and f.suffix.lower() in (".apk", ".xapk"):
                    resolved = f.resolve()
                    key = str(resolved).casefold()
                    if key not in seen:
                        seen.add(key)
                        found_apks.append(f)
        except PermissionError:
            continue
        # Also scan one level deeper (common: Downloads/subfolder/app.apk)
        try:
            for sub in d.iterdir():
                if sub.is_dir():
                    try:
                        for f in sorted(sub.iterdir()):
                            if f.is_file() and f.suffix.lower() in (".apk", ".xapk"):
                                resolved = f.resolve()
                                key = str(resolved).casefold()
                                if key not in seen:
                                    seen.add(key)
                                    found_apks.append(f)
                    except PermissionError:
                        continue
        except PermissionError:
            continue

    if found_apks:
        console.print("[bold]📱 APK files detected:[/]\n")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold cyan", border_style="dim",
                      padding=(0, 1), expand=False)
        table.add_column("#", style="bold cyan", width=4, justify="center")
        table.add_column("File Name", min_width=35)
        table.add_column("Size", style="dim", width=10, justify="right")

        for i, apk in enumerate(found_apks, 1):
            size_mb = apk.stat().st_size / (1024 * 1024)
            table.add_row(str(i), apk.name, f"{size_mb:.1f} MB")

        console.print(table)
        console.print(f"\n  [bold cyan][0][/] 📂 Enter a custom path\n")

        choice = console.input("[bold green]➜ Select APK (number): [/]").strip()

        if choice and choice != "0":
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(found_apks):
                    apk_p = found_apks[idx]
                    try:
                        project = pm.create_project(str(apk_p), config.max_apk_size_mb)
                        print_success(f"Project created: {project.id}")
                        print_info(f"APK: {project.apk_name}")
                        return project
                    except ValueError as e:
                        print_error(str(e))
                        return None
                else:
                    print_error("Invalid selection.")
                    return None
            except ValueError:
                print_error("Please enter a number.")
                return None

    # Manual path entry
    console.print("[dim]Tip: drag & drop an APK file into this terminal, or paste the full path[/]")
    apk_input = console.input("[bold green]➜ APK file path: [/]").strip()

    if not apk_input:
        print_error("No path provided.")
        return None

    # Clean up path — handle drag-and-drop quotes and whitespace
    apk_input = apk_input.strip().strip('"').strip("'")

    apk_p = Path(apk_input)
    if not apk_p.is_file():
        print_error(f"File not found: {apk_p}")
        return None

    if not apk_p.name.lower().endswith(".apk"):
        print_warning("File doesn't end in .apk — trying anyway...")

    try:
        project = pm.create_project(str(apk_p), config.max_apk_size_mb)
        print_success(f"Project created: {project.id}")
        print_info(f"APK: {project.apk_name}")
        return project
    except ValueError as e:
        print_error(str(e))
        return None


# ---------------------------------------------------------------------------
# Main entry — single interactive command
# ---------------------------------------------------------------------------

@click.command()
@click.argument("apk_path", required=False, default=None)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.option("--project", "-p", "project_id", default=None, help="Open project by ID")
@click.option("--model", "-m", "model_name", default=None,
              help="Override model name (e.g. 'anthropic/claude-sonnet-4-6-20260218')")
@click.option("--context-window", "-c", "context_window", default=None, type=int,
              help="Override context window size in tokens (0=auto-detect from model)")
@click.option("--auto", "auto_mode", is_flag=True, help="Start in auto mode (no confirmations)")
@click.option("--telegram/--no-telegram", "telegram_enabled", default=None,
            help="Start/skip the Telegram bridge background process (default: from .env)")
def main(apk_path: str | None, verbose: bool, project_id: str | None,
        model_name: str | None, context_window: int | None, auto_mode: bool,
        telegram_enabled: bool | None) -> None:
    """🔬 APK Agent — Interactive Static Android APK Reverse Engineering

    Run without arguments for the interactive menu.
    Or pass an APK path directly:

        python -m apk_agent.cli "path/to/app.apk"
    """
    _setup_logging(verbose)

    # Load config
    config = AppConfig.load()

    # CLI overrides
    if model_name is not None:
        config.model_name = model_name
    if context_window is not None:
        config.context_window = context_window

    warnings = config.validate()

    # Startup
    _print_startup()
    _print_tools_status(config)
    _maybe_start_telegram_bridge(config, telegram_enabled, verbose)

    for w in warnings:
        if "not found" not in w.lower():  # Don't spam optional tool warnings
            print_warning(w)

    pm = ProjectManager(config.workspace_path)
    project: Project | None = None

    # Open by project ID
    if project_id:
        try:
            project = pm.open_project(project_id)
            print_success(f"Opened: {project.apk_name}")
        except FileNotFoundError:
            print_error(f"Project {project_id} not found.")
            sys.exit(1)
    else:
        # Interactive project picker (or use provided APK path)
        project = _pick_or_create_project(pm, config, apk_path)

    if not project:
        console.print("[dim]No project selected. Goodbye! 👋[/]")
        return

    # Announce active project to shared state (CLI ↔ Telegram)
    global _active_workspace_root
    _active_workspace_root = config.workspace_path
    save_active_session(
        config.workspace_path,
        ActiveSession(
            project_id=project.id,
            apk_name=project.apk_name,
            started_by="cli",
            started_at=datetime.now(timezone.utc).isoformat(),
            status="idle",
            pid=os.getpid(),
            workspace_root=str(config.workspace_path),
        ),
    )

    # ------------------------------------------------------------------
    # Session restoration — check for existing session on this project
    # ------------------------------------------------------------------
    session_meta: SessionMeta | None = None
    resumed = False

    if has_session(project.workspace_path):
        session_meta = load_session_meta(project.workspace_path)
        if session_meta and session_meta.status == "active":
            console.print()
            console.print("[bold yellow]📂 Previous session found[/]")
            from rich.table import Table
            tbl = Table(show_header=False, padding=(0, 1), border_style="dim", expand=False)
            tbl.add_column(style="dim", width=14)
            tbl.add_column()
            tbl.add_row("Thread", f"{session_meta.thread_id[:12]}…")
            tbl.add_row("Messages", str(session_meta.message_count))
            tbl.add_row("Last active", session_meta.last_active_at[:19] if session_meta.last_active_at else "—")
            if session_meta.last_user_input:
                tbl.add_row("Last input", f"{session_meta.last_user_input[:60]}…")
            console.print(tbl)
            console.print()
            choice = console.input(
                "[bold green]➜ Resume session? (yes/no): [/]"
            ).strip().lower()
            if choice in ("yes", "y", ""):
                resumed = True
                console.print("[bold green]✅ Session restored — continuing from where you left off.[/]")
            else:
                # User wants a fresh start
                delete_session(project.workspace_path)
                session_meta = None
                console.print("[dim]Starting fresh session.[/]")

    # Create session meta if new
    if session_meta is None or not resumed:
        session_meta = SessionMeta(
            thread_id=str(uuid.uuid4()),
            project_id=project.id,
            created_at=datetime.now(timezone.utc).isoformat(),
            last_active_at=datetime.now(timezone.utc).isoformat(),
            auto_mode=auto_mode,
        )
        save_session_meta(session_meta, project.workspace_path)

    # Build the agent graph with SQLite checkpointer for persistence
    console.print()
    print_info("Initializing agent...")

    # Enable live progress updates for long-running tools
    enable_live_progress()

    try:
        from apk_agent.agent.graph import build_graph

        checkpointer = get_sqlite_checkpointer(project.workspace_path)
        graph, _ = build_graph(config, project, checkpointer=checkpointer)
    except Exception as e:
        print_error(f"Failed to initialize agent: {e}")
        import traceback
        traceback.print_exc()
        return

    print_welcome(project.id, project.apk_name)

    # Thread config for LangGraph (uses persistent thread_id)
    thread_id = session_meta.thread_id
    graph_config = build_langgraph_run_config(thread_id)

    # Ensure loop/nudge trackers are scoped to this session
    from apk_agent.agent.graph import set_active_thread
    set_active_thread(thread_id)

    if resumed:
        # Sync message count from checkpoint (more accurate than metadata counter)
        try:
            ckpt = graph.get_state(graph_config)
            if ckpt and ckpt.values and ckpt.values.get("messages"):
                actual_count = len(ckpt.values["messages"])
                session_meta.message_count = actual_count

                # ── Pre-compact on resume if context is already over threshold ──
                # Without this, the first LLM call would fail or produce
                # degraded output because there's no headroom for a response.
                from apk_agent.agent.graph import _compactor, _raw_llm
                if _compactor is not None:
                    cur_messages = list(ckpt.values["messages"])
                    if _compactor.should_compact(cur_messages):
                        tok_before = _compactor.last_token_count
                        print_warning(
                            f"Context at {tok_before:,} tokens "
                            f"({tok_before * 100 // _compactor.token_threshold}%) — "
                            f"auto-compacting before resume..."
                        )
                        compacted = _compactor.compact(
                            cur_messages, _raw_llm, agent_state=ckpt.values,
                        )
                        if compacted is not cur_messages:
                            # Persist compaction via RemoveMessage + summary.
                            _persist_compacted_messages(
                                graph, graph_config, cur_messages, compacted,
                            )
                            tok_after = _compactor.estimate_tokens(compacted)
                            _compactor.last_token_count = tok_after  # update so status bar shows correct %
                            session_meta.compact_count = _compactor.compact_count
                            save_session_meta(session_meta, project.workspace_path)
                            print_success(
                                f"Pre-compacted: {actual_count} → {len(compacted)} messages, "
                                f"~{tok_before:,} → ~{tok_after:,} tokens"
                            )
                            actual_count = len(compacted)
                            session_meta.message_count = actual_count

                # Show restored state summary
                findings = ckpt.values.get("findings") or []
                patches = ckpt.values.get("patch_results") or []
                scratchpad = ckpt.values.get("scratchpad") or {}
                task_plan = ckpt.values.get("task_plan") or []
                execution_plan_summary = ckpt.values.get("execution_plan_summary") or {}
                graph_ready = ckpt.values.get("graph_ready", False)
                target_pkgs = ckpt.values.get("target_packages") or []

                parts = [f"{actual_count} messages"]
                if findings:
                    parts.append(f"{len(findings)} findings")
                if patches:
                    ok = sum(1 for p in patches if p.get("success"))
                    parts.append(f"{ok}/{len(patches)} patches")
                if scratchpad:
                    parts.append(f"{len(scratchpad)} scratchpad entries")
                if task_plan:
                    done = sum(1 for t in task_plan if t.get("status") == "done")
                    parts.append(f"plan {done}/{len(task_plan)} done")
                elif execution_plan_summary:
                    total = int(
                        execution_plan_summary.get("total_tasks")
                        or execution_plan_summary.get("task_count")
                        or 0
                    )
                    if total > 0:
                        done = int(execution_plan_summary.get("done") or 0)
                        parts.append(f"plan {done}/{total} done")
                if target_pkgs:
                    parts.append(f"scope: {', '.join(target_pkgs[:3])}")
                if graph_ready:
                    parts.append("graph ✓")

                console.print(
                    f"[bold cyan]🔄 Session restored — {' │ '.join(parts)}. "
                    f"Compacted {session_meta.compact_count} time(s).[/]"
                )
        except Exception:
            console.print(
                f"[bold cyan]🔄 Session resumed — {session_meta.message_count} messages in history.[/]"
            )
        console.print("[dim]Type your next message to continue, or /help for commands.[/]")
        console.print()

    # Chat loop
    _chat_loop(graph, graph_config, project, pm, config, session_meta)


# ---------------------------------------------------------------------------
# Chat loop
# ---------------------------------------------------------------------------

def _chat_loop(
    graph, graph_config: dict, project: Project,
    pm: ProjectManager, config: AppConfig,
    session_meta: SessionMeta,
) -> None:
    """Main interactive chat loop with normal and orchestrator modes."""
    orchestrator_mode = session_meta.orchestrator_mode
    auto_mode = session_meta.auto_mode
    human_mode = session_meta.human_mode

    while True:
        try:
            # Build mode indicator
            mode_parts = []
            if auto_mode:
                mode_parts.append("[bold yellow]auto[/]")
            if human_mode:
                mode_parts.append("[bold cyan]human[/]")
            if orchestrator_mode:
                mode_parts.append("[bold magenta]orchestrator[/]")

            mode_tag = f" [{', '.join(mode_parts)}]" if mode_parts else ""
            user_input = console.input(f"\n[bold green]You{mode_tag} ➜ [/]").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye! 👋[/]")
            # Save session before exit
            session_meta.status = "active"
            session_meta.touch()
            save_session_meta(session_meta, project.workspace_path)
            update_active_session(config.workspace_path, status="idle", phase="exited")
            break

        if not user_input:
            continue

        # Handle commands
        if user_input.startswith("/"):
            result = _handle_command(user_input, project, pm, config, session_meta, graph, graph_config)
            if isinstance(result, dict) and result.get("action") == "rebind":
                graph = result["graph"]
                graph_config = result["graph_config"]
                project = result["project"]
                session_meta = result["session_meta"]
                orchestrator_mode = bool(session_meta.orchestrator_mode)
                auto_mode = bool(session_meta.auto_mode)
                human_mode = bool(session_meta.human_mode)
                continue
            if isinstance(result, dict) and result.get("action") == "retry":
                user_input = str(result.get("text") or "")
            elif result == "quit":
                # Save session on quit
                session_meta.status = "active"
                session_meta.touch()
                save_session_meta(session_meta, project.workspace_path)
                update_active_session(config.workspace_path, status="idle", phase="quit")
                break
            elif result == "orchestrator_on":
                orchestrator_mode = True
                session_meta.orchestrator_mode = True
                print_success("Switched to Orchestrator mode — tasks will use parallel sub-agents")
                continue
            elif result == "orchestrator_off":
                orchestrator_mode = False
                session_meta.orchestrator_mode = False
                print_success("Switched to Normal chat mode")
                continue
            elif result == "auto_on":
                auto_mode = True
                session_meta.auto_mode = True
                print_success(
                    "Switched to Auto mode — patches auto-approved, "
                    "agent questions auto-answered. Full one-shot execution."
                )
                continue
            elif result == "auto_off":
                auto_mode = False
                session_meta.auto_mode = False
                print_success("Auto mode disabled — back to interactive confirmations.")
                continue
            elif result == "human_on":
                human_mode = True
                session_meta.human_mode = True
                print_success(
                    "Human Thinking mode ON — you guide each subtask.\n"
                    "The agent keeps working across as many internal steps as needed, then asks you after a subtask is completed, blocked, or needs clarification."
                )
                continue
            elif result == "human_off":
                human_mode = False
                session_meta.human_mode = False
                print_success("Human Thinking mode OFF — agent runs autonomously.")
                continue
            else:
                continue

        # Send to agent
        print_user_message(user_input)

        # Update session metadata
        session_meta.message_count += 1
        session_meta.last_user_input = user_input
        session_meta.touch()

        update_active_session(config.workspace_path, status="running", phase="agent_turn")

        if orchestrator_mode:
            _run_orchestrator_turn(user_input, project, config)
        else:
            _run_agent_turn(graph, graph_config, user_input, project, session_meta, auto_mode=auto_mode, human_mode=human_mode)

        # Save session after each turn
        save_session_meta(session_meta, project.workspace_path)
        update_active_session(config.workspace_path, status="idle", phase="turn_complete")


def _handle_command(
    cmd: str, project: Project, pm: ProjectManager,
    config: AppConfig, session_meta: SessionMeta,
    graph=None, graph_config: dict | None = None,
) -> str | None:
    """Handle / commands. Returns 'quit' to exit, mode changes, or None."""
    parts = cmd.split(maxsplit=1)
    command = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else ""

    match command:
        case "/help":
            print_help()
        case "/dashboard":
            _show_dashboard(graph, graph_config)
        case "/findings":
            _show_findings(graph, graph_config)
        case "/patches":
            _show_patches(graph, graph_config)
        case "/tools":
            print_tools_list()
        case "/status":
            print_status(project.id, project.apk_name, project.status)
            from apk_agent.progress import list_orphans
            orphans = list_orphans()
            if orphans:
                print_warning("Background: " + ", ".join(orphans))
            else:
                print_info("No background tools still finishing.")
        case "/session":
            _show_session_info(session_meta, project)
        case "/reset":
            confirm = console.input(
                "[bold red]⚠️  This will delete the session history. Are you sure? (yes/no): [/]"
            ).strip().lower()
            if confirm in ("yes", "y"):
                try:
                    _close_checkpointer(graph)
                    delete_session(project.workspace_path)
                    fresh = _fresh_session(
                        project,
                        auto_mode=session_meta.auto_mode,
                        orchestrator_mode=session_meta.orchestrator_mode,
                        human_mode=session_meta.human_mode,
                    )
                    new_graph, new_config = _build_session_graph(config, project, fresh)
                    _announce_active_project(config, project)
                    print_success("Session reset. Continuing in this process.")
                    return {
                        "action": "rebind",
                        "graph": new_graph,
                        "graph_config": new_config,
                        "project": project,
                        "session_meta": fresh,
                    }
                except Exception as exc:
                    print_error(f"Reset failed: {exc}")
            else:
                print_info("Reset cancelled.")
        case "/retry":
            last_text = (session_meta.last_user_input or "").strip()
            if not last_text:
                print_info("No previous message to retry.")
            else:
                return {"action": "retry", "text": last_text}
        case "/compact":
            _manual_compact(session_meta, graph, graph_config, project)
        case "/context":
            from apk_agent.llm.provider import _FALLBACK_CONTEXT_WINDOW as _fb_ctx
            if arg:
                try:
                    val = int(arg.strip())
                    if val <= 0:
                        raise ValueError
                    config.context_window = val
                    threshold = int(val * 0.50)
                    print_success(f"Context window → {val:,} tokens (compact at {threshold:,})")
                    print_info("This applies to the current session only.")
                    # Hot-update compactor threshold
                    try:
                        from apk_agent.agent.graph import _compactor
                        if _compactor:
                            _compactor.token_threshold = threshold
                            if hasattr(_compactor, "context_window"):
                                _compactor.context_window = val
                    except Exception:
                        pass
                except ValueError:
                    print_error("Usage: /context <tokens>  (e.g. /context 128000, /context 1000000)")
            else:
                if config.context_window > 0:
                    threshold = int(config.context_window * 0.50)
                    console.print(f"[dim]Context window:[/] [bold]{config.context_window:,}[/] tokens")
                    console.print(f"[dim]Compact at:[/] {threshold:,} tokens (50%)")
                else:
                    threshold = int(_fb_ctx * 0.50)
                    console.print(f"[yellow]Context window not set[/] — using fallback {_fb_ctx:,} tokens")
                    console.print(f"[dim]Compact at:[/] {threshold:,} tokens (50%)")
                    console.print(f"[dim]Set with:[/] /context <tokens>  (e.g. /context 128000)")
        case "/tokens":
            _show_token_count()
        case "/logs":
            log_file = Path(project.workspace_path) / "logs" / "tools.log"
            if log_file.is_file():
                lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = "\n".join(lines[-50:])
                console.print(f"[dim]{tail}[/]")
            else:
                print_info("No logs yet.")
        case "/report":
            report_file = Path(project.workspace_path) / "outputs" / "report.md"
            if report_file.is_file():
                from rich.markdown import Markdown
                console.print(Markdown(report_file.read_text(encoding="utf-8")))
            else:
                print_info("No report generated yet.")
        case "/progress":
            from apk_agent.progress import progress_manager
            from apk_agent.ui import print_progress_summary
            summary = progress_manager.get_summary()
            if summary["total"] > 0:
                print_progress_summary(summary)
            else:
                print_info("No tasks tracked yet.")
        case "/plan":
            from apk_agent.agent.tools_def import _get_task_plan
            from apk_agent.ui import print_task_plan
            plan = _get_task_plan()
            if plan:
                print_task_plan(plan)
            else:
                print_info("No task plan created yet. The agent creates one when starting a complex task.")
        case "/orchestrator":
            return "orchestrator_on"
        case "/normal":
            return "orchestrator_off"
        case "/auto":
            if session_meta.auto_mode:
                return "auto_off"
            return "auto_on"
        case "/human":
            if session_meta.human_mode:
                return "human_off"
            return "human_on"
        case "/stop":
            if _turn_in_progress:
                _cancel_running_work()
                print_info("Stopping the current operation.")
            else:
                print_info("Nothing is running.")
        case "/quit" | "/exit" | "/q":
            console.print("[dim]Goodbye! 👋[/]")
            return "quit"
        case "/new":
            if arg:
                new_path = arg.strip().strip('"').strip("'")
                try:
                    new_project = pm.create_project(new_path, config.max_apk_size_mb)
                    fresh = _fresh_session(
                        new_project,
                        auto_mode=session_meta.auto_mode,
                        orchestrator_mode=session_meta.orchestrator_mode,
                        human_mode=session_meta.human_mode,
                    )
                    rebound = _rebind_session(config, new_project, fresh, old_graph=graph)
                    print_success(f"Switched to new project {new_project.id} ({new_project.apk_name}).")
                    return rebound
                except ValueError as e:
                    print_error(str(e))
                except Exception as exc:
                    print_error(f"Could not switch to the new project: {exc}")
            else:
                print_error("Usage: /new <apk_path>")
        case "/open":
            if not arg:
                print_error("Usage: /open <project_id>")
            else:
                target_id = arg.strip()
                try:
                    target = pm.open_project(target_id)
                except FileNotFoundError:
                    print_error(f"Project {target_id} not found.")
                else:
                    if graph is None or not getattr(target, "workspace_path", None):
                        print_info(
                            f"Project {target.id} ({target.apk_name}) is available. "
                            f"Restart with --project {target.id} to make it the active session."
                        )
                        return None
                    loaded = load_session_meta(target.workspace_path) if has_session(target.workspace_path) else None
                    if loaded is None:
                        loaded = _fresh_session(
                            target,
                            auto_mode=session_meta.auto_mode,
                            orchestrator_mode=session_meta.orchestrator_mode,
                            human_mode=session_meta.human_mode,
                        )
                    try:
                        rebound = _rebind_session(config, target, loaded, old_graph=graph)
                    except Exception as exc:
                        print_error(f"Could not open project {target_id}: {exc}")
                    else:
                        print_success(f"Switched to project {target.id} ({target.apk_name}).")
                        return rebound
        case "/list":
            projects = pm.list_projects()
            if projects:
                for p in projects:
                    console.print(f"  [cyan]{p.id[:8]}…[/]  {p.apk_name:30s}  [{p.status}]")
            else:
                print_info("No projects.")
        case _:
            print_warning(f"Unknown command: {command}. Type /help for help.")

    return None


def _clear_agent_phase() -> None:
    clearer = getattr(token_tracker, "clear_agent_phase", None)
    if callable(clearer):
        try:
            clearer()
        except Exception:
            return


def _tracker_call(method: str, *args, **kwargs):
    """Call a TokenTracker method, ignoring methods WS4 has not added yet."""
    fn = getattr(token_tracker, method, None)
    if not callable(fn):
        return None
    try:
        return fn(*args, **kwargs)
    except TypeError:
        if kwargs:
            try:
                return fn(*args)
            except Exception:
                return None
        return None


def _cancel_running_work() -> None:
    """Cancel the model call and any tools that check the cancellation token."""
    from apk_agent.agent.graph import _raw_llm, request_model_cancel
    from apk_agent.llm.provider import abort_llm
    from apk_agent.progress import cancel_task, progress_manager

    request_model_cancel()
    if _raw_llm is not None:
        try:
            abort_llm(_raw_llm)
        except Exception:
            pass
    try:
        for task in progress_manager.get_active_tasks():
            cancel_task(task.id)
    except Exception:
        pass


def _refresh_orphans() -> None:
    from apk_agent.progress import list_orphans

    _tracker_call("set_orphans", list_orphans())


def _note_keyboard_interrupt(state: dict) -> None:
    now = time.monotonic()
    previous = float(state.get("sigint_at") or 0.0)
    if previous and (now - previous) < _SIGINT_FORCE_EXIT_SEC:
        os._exit(130)
    state["sigint_at"] = now
    state["cancelled"] = True
    _cancel_running_work()


def _close_checkpointer(graph) -> None:
    checkpointer = getattr(graph, "checkpointer", None)
    if checkpointer is None:
        return
    for attr in ("conn", "connection"):
        conn = getattr(checkpointer, attr, None)
        if conn is None:
            continue
        try:
            conn.close()
        except Exception:
            pass
        break


def _fresh_session(
    project: Project,
    *,
    auto_mode: bool = False,
    orchestrator_mode: bool = False,
    human_mode: bool = False,
) -> SessionMeta:
    meta = SessionMeta(
        thread_id=str(uuid.uuid4()),
        project_id=project.id,
        created_at=datetime.now(timezone.utc).isoformat(),
        last_active_at=datetime.now(timezone.utc).isoformat(),
        auto_mode=auto_mode,
        orchestrator_mode=orchestrator_mode,
        human_mode=human_mode,
    )
    save_session_meta(meta, project.workspace_path)
    return meta


def _build_session_graph(config: AppConfig, project: Project, session_meta: SessionMeta):
    from apk_agent.agent.graph import build_graph, set_active_thread

    checkpointer = get_sqlite_checkpointer(project.workspace_path)
    graph, _ = build_graph(config, project, checkpointer=checkpointer)
    graph_config = build_langgraph_run_config(session_meta.thread_id)
    set_active_thread(session_meta.thread_id)
    return graph, graph_config


def _announce_active_project(config: AppConfig, project: Project) -> None:
    save_active_session(
        config.workspace_path,
        ActiveSession(
            project_id=project.id,
            apk_name=project.apk_name,
            started_by="cli",
            started_at=datetime.now(timezone.utc).isoformat(),
            status="idle",
            pid=os.getpid(),
            workspace_root=str(config.workspace_path),
        ),
    )


def _rebind_session(config: AppConfig, project: Project, session_meta: SessionMeta, old_graph=None) -> dict:
    graph, graph_config = _build_session_graph(config, project, session_meta)
    if old_graph is not None and old_graph is not graph:
        _close_checkpointer(old_graph)
    _announce_active_project(config, project)
    return {
        "action": "rebind",
        "graph": graph,
        "graph_config": graph_config,
        "project": project,
        "session_meta": session_meta,
    }


def _persist_compacted_messages(graph, graph_config, original, compacted) -> None:
    """Persist a compaction the same way session resume does."""
    from langchain_core.messages import RemoveMessage

    old_ids = {m.id for m in original if getattr(m, "id", None)}
    survived = {m.id for m in compacted if getattr(m, "id", None)}
    removals = [RemoveMessage(id=mid) for mid in old_ids if mid not in survived]
    new_msgs = [
        m for m in compacted
        if getattr(m, "id", None) is None or m.id not in old_ids
    ]
    state_update = removals + new_msgs
    if state_update:
        graph.update_state(graph_config, {"messages": state_update})


def _start_graph_stream(graph, graph_config, stream_input, is_resume):
    from langgraph.types import Command

    events_queue: queue.Queue = queue.Queue()

    def worker() -> None:
        try:
            if is_resume:
                events = graph.stream(
                    Command(resume=stream_input),
                    config=graph_config,
                    stream_mode="updates",
                )
            else:
                events = graph.stream(
                    stream_input,
                    config=graph_config,
                    stream_mode="updates",
                )
            for event in events:
                events_queue.put(("event", event))
            events_queue.put(("end", None))
        except BaseException as exc:
            events_queue.put(("error", exc))

    thread = threading.Thread(target=worker, name="apk-agent-stream", daemon=True)
    thread.start()
    return events_queue, thread


def _next_stream_item(events_queue: queue.Queue, thread: threading.Thread, sigint_state: dict):
    """Poll the graph worker so Ctrl+C is delivered on this thread."""
    while True:
        try:
            return events_queue.get(timeout=0.5)
        except queue.Empty:
            _refresh_orphans()
            if not thread.is_alive() and events_queue.empty():
                return ("end", None)
            continue
        except KeyboardInterrupt:
            _note_keyboard_interrupt(sigint_state)
            _refresh_orphans()
            continue


def _checkpoint_lock_exhausted(attempts: int, started: float | None, now: float) -> bool:
    if attempts >= _WINERROR_LOCK_ATTEMPTS:
        return True
    if started is not None and (now - started) >= _WINERROR_LOCK_SECONDS:
        return True
    return False


def _is_winerror_lock(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and getattr(exc, "winerror", 0) == 32


# ---------------------------------------------------------------------------
# Agent turn (normal mode)
# ---------------------------------------------------------------------------

def _run_agent_turn(graph, graph_config: dict, user_input: str, project: Project, session_meta: SessionMeta, *, auto_mode: bool = False, human_mode: bool = False) -> None:
    """Run one turn of the agent with streaming output and error recovery."""
    # Set auto_mode flag at graph/tool level so interrupts are skipped entirely
    import apk_agent.agent.tools_def as _td
    _td._auto_mode = auto_mode
    _td._human_mode = human_mode

    from apk_agent.progress import progress_manager
    progress_manager.set_overall_task(user_input)

    # Start turn tracking
    token_tracker.start_turn()

    # ── Build input state ──────────────────────────────────────────────
    # Only send the new message + task + project context (idempotent).
    # Do NOT send empty lists/dicts for accumulated state fields like
    # findings, scratchpad, task_plan, etc. — those must survive across
    # turns via the checkpointer. Overwriting them with [] would wipe
    # everything the agent discovered so far.
    input_state: dict = {
        "messages": [HumanMessage(content=user_input)],
        "task": user_input,
        "human_feedback": "",
        # Project context — always set, idempotent
        "project_id": project.id,
        "project_path": project.workspace_path,
        "apk_name": project.apk_name,
        "apktool_dir": str(project.apktool_dir),
        "jadx_dir": str(project.jadx_dir),
    }

    # Only initialize accumulated fields on the very first turn
    # (no checkpoint yet). On subsequent turns / resumed sessions,
    # the checkpoint preserves findings, scratchpad, patches, etc.
    try:
        existing = graph.get_state(graph_config)
        is_first_turn = (
            not existing
            or not existing.values
            or not existing.values.get("messages")
        )
    except Exception:
        is_first_turn = True

    if is_first_turn:
        input_state.update({
            "findings": [],
            "patch_results": [],
            "patch_registry": [],
            "patch_plans": [],
            "tool_history": [],
            "current_plan": "",
            "plan_step_index": 0,
            "graph_ready": False,
            "target_packages": [],
            "excluded_packages": [],
            "scratchpad": {},
            "task_plan": [],
            "planning_started": False,
            "analysis_complete_for_patching": False,
            "patch_plan_ready": False,
            "prebuild_validation_ready": False,
            "runtime_validation_ready": False,
        })

    max_consecutive_errors = 3
    error_count = 0
    auto_continue_count = 0
    _MAX_AUTO_CONTINUES = 30  # safety limit for auto mode loops

    from apk_agent.agent import graph as graph_mod
    from apk_agent.llm.provider import LLMCancelled, LLMDeadlineExceeded
    from langgraph.errors import GraphRecursionError

    global _turn_in_progress
    _turn_in_progress = True
    preview = {"text": ""}
    sigint_state = {"sigint_at": 0.0, "cancelled": False}

    def _on_chunk(tokens, text_delta) -> None:
        try:
            if text_delta:
                preview["text"] = (preview["text"] + str(text_delta))[-240:]
            _tracker_call("set_stream_progress", int(tokens), preview["text"][-60:])
            _tracker_call("set_agent_phase", "model generating")
        except Exception:
            return

    def _on_phase(label, restart=False) -> None:
        try:
            if restart or label != "model generating":
                preview["text"] = ""
            _tracker_call("set_agent_phase", label, restart=bool(restart))
        except Exception:
            return

    graph_mod.set_model_stream_hooks(on_chunk=_on_chunk, on_phase=_on_phase)
    graph_mod.clear_model_cancel()

    try:
        # Start the live status bar
        live_bar.start()

        # ── Flat interrupt loop ────────────────────────────────────────
        # The graph runs on a worker thread. This thread polls so Ctrl+C
        # lands here, and each stream is finished before the next starts.
        stream_input = input_state
        is_resume = False
        lock_attempts = 0
        lock_started = None

        while True:
            interrupt_info = None
            saw_stream_event = False
            stream_error = None
            _tracker_call("set_agent_phase", "waiting for first token")
            live_bar.update()
            events_queue, thread = _start_graph_stream(
                graph, graph_config, stream_input, is_resume,
            )

            while True:
                kind, payload = _next_stream_item(events_queue, thread, sigint_state)
                if kind == "end":
                    break
                if kind == "error":
                    stream_error = payload
                    break
                saw_stream_event = True
                try:
                    result = _process_stream_event(event=payload, graph=graph, graph_config=graph_config, auto_mode=auto_mode)
                    error_count = 0
                    if result and result.get("interrupt"):
                        interrupt_info = result
                        while True:
                            kind, payload = _next_stream_item(events_queue, thread, sigint_state)
                            if kind == "error":
                                stream_error = payload
                                break
                            if kind == "end":
                                break
                        break
                except KeyboardInterrupt:
                    _note_keyboard_interrupt(sigint_state)
                except Exception as e:
                    error_count += 1
                    print_warning(f"Stream processing error ({error_count}/{max_consecutive_errors}): {e}")
                    if error_count >= max_consecutive_errors:
                        print_error("Too many consecutive errors. Stopping this turn.")
                        break

            if thread.is_alive():
                while True:
                    kind, payload = _next_stream_item(events_queue, thread, sigint_state)
                    if kind == "error" and stream_error is None:
                        stream_error = payload
                    if kind in ("end", "error"):
                        break

            if stream_error is not None and not sigint_state.get("cancelled"):
                if _is_winerror_lock(stream_error) and not saw_stream_event:
                    now = time.monotonic()
                    if lock_started is None:
                        lock_started = now
                    lock_attempts += 1
                    if _checkpoint_lock_exhausted(lock_attempts, lock_started, now):
                        print_warning("Checkpoint file stayed locked. Ending this turn.")
                        break
                    print_warning(f"File lock during checkpoint — retrying: {stream_error}")
                    if graph_mod.get_session_cancel_event().wait(0.5):
                        sigint_state["cancelled"] = True
                        break
                    continue
                if isinstance(stream_error, GraphRecursionError):
                    limit = graph_config.get("recursion_limit", 300)
                    print_error(
                        f"Agent stopped because it reached the recursion limit ({limit}). "
                        "This turn has ended. Set AGENT_RECURSION_LIMIT to a higher value or narrow the task."
                    )
                    break
                if isinstance(stream_error, (LLMDeadlineExceeded, LLMCancelled)):
                    print_warning(f"Model call stopped: {stream_error}")
                    break
                if isinstance(stream_error, KeyboardInterrupt):
                    _note_keyboard_interrupt(sigint_state)
                    break
                if is_connection_lost_error(stream_error):
                    print_warning(
                        "The provider closed the connection. "
                        "Send your message again or /retry."
                    )
                    break
                _transient = is_retryable_api_error(stream_error)
                if _transient and error_count < max_consecutive_errors and not saw_stream_event:
                    error_count += 1
                    _wait = error_count * 5
                    print_warning(
                        f"Transient API error ({error_count}/{max_consecutive_errors}): "
                        f"{str(stream_error)[:100]} — retrying in {_wait}s..."
                    )
                    if graph_mod.get_session_cancel_event().wait(_wait):
                        sigint_state["cancelled"] = True
                        break
                    continue
                raise stream_error

            if sigint_state.get("cancelled") or error_count >= max_consecutive_errors:
                break

            if interrupt_info is None:
                # No interrupt — turn finished normally.
                # In auto mode: check if the agent is truly done or just
                # stopped to ask a question / announce next steps.
                # If not done, auto-feed a continue message.
                if auto_mode and auto_continue_count < _MAX_AUTO_CONTINUES:
                    try:
                        ckpt = graph.get_state(graph_config)
                        last_msgs = (ckpt.values or {}).get("messages", [])
                        if last_msgs:
                            last_ai = None
                            for m in reversed(last_msgs):
                                if isinstance(m, AIMessage):
                                    last_ai = m
                                    break
                            if last_ai:
                                # Extract text from both str and list content
                                raw = last_ai.content
                                if isinstance(raw, str):
                                    content = (raw or "").strip().lower()
                                elif isinstance(raw, list):
                                    # List of content blocks — extract text parts
                                    parts = []
                                    for blk in raw:
                                        if isinstance(blk, str):
                                            parts.append(blk)
                                        elif isinstance(blk, dict) and blk.get("type") == "text":
                                            parts.append(blk.get("text", ""))
                                    content = " ".join(parts).strip().lower()
                                else:
                                    content = ""

                                task_plan = (ckpt.values or {}).get("task_plan", [])
                                if _should_auto_continue_after_turn(last_ai, task_plan, last_msgs):
                                    auto_continue_count += 1
                                    console.print(
                                        f"[dim]⚡ Auto-mode: continuing "
                                        f"({auto_continue_count}/{_MAX_AUTO_CONTINUES})...[/]"
                                    )
                                    # Feed a continue message as new input
                                    stream_input = {
                                        "messages": [HumanMessage(
                                            content="Continue. Proceed with the task without asking questions."
                                        )]
                                    }
                                    is_resume = False
                                    live_bar.start()
                                    continue  # loop back to stream again
                    except Exception as _auto_err:
                        # Log but don't silently swallow — helps debug auto-mode issues
                        print_warning(f"Auto-continue check error: {_auto_err}")
                break  # truly done or not auto mode

            # Resume with user's response
            stream_input = interrupt_info["response"]
            is_resume = True
            live_bar.start()  # restart bar after user input

    except KeyboardInterrupt:
        _cancel_running_work()
        print_warning("Operation interrupted by user.")
    except Exception as e:
        error_str = str(e)
        err_lower = error_str.lower()
        if isinstance(e, GraphRecursionError):
            limit = graph_config.get("recursion_limit", 300)
            print_error(
                f"Agent stopped because it reached the recursion limit ({limit}). "
                "This turn has ended. Set AGENT_RECURSION_LIMIT to a higher value or narrow the task."
            )
        elif isinstance(e, (LLMDeadlineExceeded, LLMCancelled)):
            print_warning(f"Model call stopped: {e}")
        elif is_quota_exhausted_error(e):
            print_error("API quota exhausted. Top up your API credits or wait for reset.")
        elif "rate_limit" in err_lower or "429" in error_str:
            print_warning("Rate limited by API. Wait a moment and try again.")
        elif "502" in error_str or "fetch failed" in err_lower or "bad gateway" in err_lower:
            print_warning("API gateway timeout (502). The proxy reset the connection. Try again — this is transient.")
        elif "timeout" in err_lower:
            print_warning("API timeout. The request took too long. Try a simpler query.")
        elif "authentication" in err_lower or "401" in error_str:
            print_error("API authentication failed. Check your API_KEY in .env")
        elif "must be in json format" in err_lower or "invalidparameter" in err_lower:
            print_warning(
                "LLM produced malformed tool arguments (JSON error). "
                "This is transient — try again. If it persists, try a simpler prompt."
            )
        else:
            print_error(f"Agent error: {e}")
            import traceback
            traceback.print_exc()
    finally:
        _turn_in_progress = False
        _clear_agent_phase()
        live_bar.stop()
        graph_mod.set_model_stream_hooks(on_chunk=None, on_phase=None)
        graph_mod.clear_model_cancel()

    # Update session with compact info
    try:
        from apk_agent.agent.graph import _compactor
        if _compactor and _compactor.compact_count > session_meta.compact_count:
            old_count = session_meta.compact_count
            session_meta.compact_count = _compactor.compact_count
            console.print(
                f"[bold yellow]📋 Auto-compact triggered "
                f"(#{session_meta.compact_count}) — context was summarized "
                f"to stay within limits.[/]"
            )
    except Exception:
        pass

    # Stop the live status bar before printing final summary
    live_bar.stop()

    # Print turn summary with token usage
    token_tracker.clear_active_tool()
    print_turn_summary()


# ---------------------------------------------------------------------------
# Session info helpers
# ---------------------------------------------------------------------------


def _show_session_info(session_meta: SessionMeta, project: Project) -> None:
    """Display current session information."""
    from rich.table import Table

    table = Table(title="📂 Session Info", show_header=False, padding=(0, 2))
    table.add_column("Key", style="bold cyan")
    table.add_column("Value")
    table.add_row("Thread ID", session_meta.thread_id[:16] + "…")
    table.add_row("Project", session_meta.project_id)
    table.add_row("Created", session_meta.created_at)
    table.add_row("Last Active", session_meta.last_active_at)
    table.add_row("Messages", str(session_meta.message_count))
    table.add_row("Auto-compacts", str(session_meta.compact_count))
    mode_parts = []
    if session_meta.orchestrator_mode:
        mode_parts.append("Orchestrator")
    if session_meta.auto_mode:
        mode_parts.append("Auto")
    if not mode_parts:
        mode_parts.append("Normal")
    table.add_row("Mode", " + ".join(mode_parts))
    table.add_row("Status", session_meta.status)

    # Token usage
    tt = token_tracker
    if tt.total_tokens:
        table.add_row("Total Tokens", f"{tt.total_tokens:,}")
        table.add_row("LLM Calls", str(tt.total_calls))

    # Context window
    try:
        from apk_agent.compactor import count_message_tokens, DEFAULT_TOKEN_THRESHOLD
        from apk_agent.agent.graph import _compactor
        if _compactor and _compactor.last_token_count > 0:
            token_pct = (_compactor.last_token_count / _compactor.token_threshold) * 100
            color = "green" if token_pct < 60 else ("yellow" if token_pct < 85 else "red")
            table.add_row(
                "Context Usage",
                f"[{color}]~{_compactor.last_token_count:,} tokens ({token_pct:.0f}%)[/]",
            )
    except Exception:
        pass

    console.print(table)


def _manual_compact(session_meta: SessionMeta, graph=None, graph_config: dict | None = None, project: Project | None = None) -> None:
    """Compact the checkpoint and persist the summary the same way resume does."""
    from apk_agent.agent.graph import _compactor, _raw_llm

    if graph is None or graph_config is None or _compactor is None or _raw_llm is None:
        print_info("Agent is not ready to compact.")
        return
    try:
        ckpt = graph.get_state(graph_config)
    except Exception as exc:
        print_error(f"Could not read the session: {exc}")
        return
    messages = list((getattr(ckpt, "values", None) or {}).get("messages") or [])
    if not messages:
        print_info("No messages to compact.")
        return
    _tracker_call("set_agent_phase", "compacting context")
    try:
        compacted = _compactor.compact(messages, _raw_llm, agent_state=dict(ckpt.values or {}))
    except Exception as exc:
        print_error(f"Compact failed: {exc}")
        return
    finally:
        _clear_agent_phase()
    if compacted is messages:
        print_info(
            f"Context is within the threshold "
            f"(~{_compactor.last_token_count:,} / {_compactor.token_threshold:,} tokens)."
        )
        return
    try:
        _persist_compacted_messages(graph, graph_config, messages, compacted)
    except Exception as exc:
        print_error(f"Could not save the compacted session: {exc}")
        return
    tok_after = _compactor.estimate_tokens(compacted)
    _compactor.last_token_count = tok_after
    session_meta.compact_count = _compactor.compact_count
    session_meta.message_count = len(compacted)
    if project is not None:
        save_session_meta(session_meta, project.workspace_path)
    print_success(
        f"Compacted {len(messages)} → {len(compacted)} messages, ~{tok_after:,} tokens."
    )


def _show_token_count() -> None:
    """Show the current estimated token count."""
    from rich.table import Table

    table = Table(title="📊 Token Usage", show_header=False, padding=(0, 2))
    table.add_column("Key", style="bold cyan")
    table.add_column("Value")

    # Session totals from token tracker
    tt = token_tracker
    table.add_row("Session Prompt Tokens", f"{tt.total_prompt_tokens:,}")
    table.add_row("Session Completion Tokens", f"{tt.total_completion_tokens:,}")
    table.add_row("Session Total", f"[bold]{tt.total_tokens:,}[/]")
    table.add_row("LLM Calls", str(tt.total_calls))

    # Context window usage from compactor
    try:
        from apk_agent.agent.graph import _compactor
        if _compactor and _compactor.last_token_count > 0:
            ctx_pct = (_compactor.last_token_count / _compactor.token_threshold) * 100
            bar_len = 20
            filled = int(ctx_pct / 100 * bar_len)
            bar = "█" * filled + "░" * (bar_len - filled)
            color = "green" if ctx_pct < 60 else ("yellow" if ctx_pct < 85 else "red")
            table.add_row("Context Window", f"[{color}][{bar}] {ctx_pct:.0f}%[/]")
            table.add_row("Context Tokens", f"~{_compactor.last_token_count:,} / {_compactor.token_threshold:,}")
            table.add_row("Auto-Compactions", str(_compactor.compact_count))
    except Exception:
        pass

    console.print(table)


# ---------------------------------------------------------------------------
# Dashboard / Findings / Patches helpers
# ---------------------------------------------------------------------------

def _get_agent_state(graph, graph_config) -> dict | None:
    """Safely retrieve the current agent state from the graph checkpoint."""
    if not graph or not graph_config:
        return None
    try:
        ckpt = graph.get_state(graph_config)
        if ckpt and ckpt.values:
            return ckpt.values
    except Exception:
        pass
    return None


def _show_dashboard(graph, graph_config) -> None:
    """Show the full dashboard."""
    state = _get_agent_state(graph, graph_config)
    print_dashboard(state)


def _show_findings(graph, graph_config) -> None:
    """Show all findings."""
    state = _get_agent_state(graph, graph_config)
    if not state:
        print_info("No state available. Run an analysis first.")
        return
    findings = state.get("findings") or []
    print_findings_list(findings)


def _show_patches(graph, graph_config) -> None:
    """Show all patches."""
    state = _get_agent_state(graph, graph_config)
    if not state:
        print_info("No state available. Run a patching task first.")
        return
    patches = state.get("patch_results") or []
    registry = state.get("patch_registry") or []
    print_patches_list(patches, registry)


# ---------------------------------------------------------------------------
# Orchestrator turn
# ---------------------------------------------------------------------------

def _run_orchestrator_turn(user_input: str, project, config) -> None:
    """Run an orchestrator turn — either dispatch sub-agents or chat."""
    global _turn_in_progress
    from apk_agent.agent.orchestrator import Orchestrator
    from apk_agent.ui import print_orchestrator_plan, print_progress_summary, print_sub_agent_result

    _turn_in_progress = True
    orchestrator = Orchestrator(config, project, max_parallel=3)

    # Route: does this need sub-agents or is it a conversational message?
    route = orchestrator.route_message(user_input)

    if route == "chat":
        # Conversational response using previous results
        console.print("[dim]💬 Answering from previous results...[/]")
        try:
            answer = orchestrator.chat(user_input)
            from apk_agent.ui import print_ai_message
            print_ai_message(answer)
        except KeyboardInterrupt:
            _cancel_running_work()
            print_warning("Orchestrator interrupted by user.")
        except Exception as e:
            print_error(f"Chat error: {e}")
        finally:
            _turn_in_progress = False
        return

    def _callback(event: str, data):
        if event == "plan_created":
            print_orchestrator_plan(data)
        elif event == "phase_start":
            phase = data.get("phase", "")
            if phase == "parallel":
                tasks = data.get("tasks", [])
                agents = ", ".join(t["agent"] for t in tasks)
                print_info(f"Starting parallel phase: {agents}")
            elif phase == "sequential":
                task = data.get("task", {})
                print_info(f"Starting: {task.get('agent', 'unknown')} — {task.get('task', '')[:60]}")

    try:
        console.print("[bold cyan]🎯 Orchestrator analyzing task and creating execution plan...[/]")
        results = orchestrator.plan_and_execute(user_input, callback=_callback)

        console.print()
        console.print("[bold cyan]═══ Orchestrator Results ═══[/]")
        for result in results:
            print_sub_agent_result(result)

        # Show final progress
        from apk_agent.progress import progress_manager
        summary = progress_manager.get_summary()
        if summary["total"] > 0:
            print_progress_summary(summary)

    except KeyboardInterrupt:
        _cancel_running_work()
        print_warning("Orchestrator interrupted by user.")
    except Exception as e:
        err_str = str(e).lower()
        if is_quota_exhausted_error(e):
            print_error("API quota exhausted. Top up your API credits or wait for reset.")
        elif "429" in err_str or "rate_limit" in err_str:
            print_error("Rate limited by API. Wait a moment and try again.")
        elif "401" in err_str or "auth" in err_str:
            print_error("Authentication failed. Check your API key.")
        else:
            print_error(f"Orchestrator error: {e}")
            import traceback
            traceback.print_exc()
    finally:
        _turn_in_progress = False


def _extract_ai_text_content(raw: object) -> str:
    """Coerce AIMessage content into plain text for control-flow checks."""
    if isinstance(raw, str):
        return raw.strip().lower()
    if isinstance(raw, list):
        parts = []
        for blk in raw:
            if isinstance(blk, str):
                parts.append(blk)
            elif isinstance(blk, dict) and blk.get("type") == "text":
                parts.append(blk.get("text", ""))
        return " ".join(parts).strip().lower()
    return ""


def _tool_calls_have_results(last_ai: AIMessage, messages: list | None) -> bool:
    """True when every tool call on last_ai has a later ToolMessage."""
    calls = [tc for tc in (last_ai.tool_calls or []) if tc.get("id")]
    if not calls:
        return not bool(last_ai.tool_calls)
    if not messages:
        return False
    start = 0
    for index, message in enumerate(messages):
        if message is last_ai:
            start = index + 1
            break
    found = {
        message.tool_call_id
        for message in messages[start:]
        if isinstance(message, ToolMessage) and message.tool_call_id
    }
    return all(tc.get("id") in found for tc in calls)


def _should_auto_continue_after_turn(
    last_ai: AIMessage,
    task_plan: list[dict] | None = None,
    messages: list | None = None,
) -> bool:
    """Return True only when auto-mode clearly needs another turn."""
    content = _extract_ai_text_content(last_ai.content)
    if last_ai.tool_calls:
        return _tool_calls_have_results(last_ai, messages)
    if not content:
        return False

    pending_statuses = {"pending", "in_progress", "in-progress", "not-started", "not_started"}
    has_pending_plan = any(
        str(item.get("status", "")).strip().lower() in pending_statuses
        for item in (task_plan or [])
    )
    if not has_pending_plan:
        return False

    is_announcing = any(phrase in content for phrase in [
        "let me", "i'll ", "i will", "i'm going to", "phase ", "step ",
        "first,", "next,", "now i", "starting", "let's ", "i need to",
        "going to ", "begin by", "start by", "proceed to", "kick off",
    ])
    is_follow_up_prompt = any(phrase in content for phrase in [
        "what should i do next", "should i continue", "do you want me to",
        "would you like me to", "shall i", "?",
    ])
    return is_announcing or is_follow_up_prompt


def _process_stream_event(event: dict, graph, graph_config: dict, *, auto_mode: bool = False) -> dict | None:
    """Process a single stream event from the LangGraph agent.

    Returns None normally, or a dict with interrupt info:
        {"interrupt": True, "response": "<user response>"}
    The caller must handle the interrupt by resuming graph.stream().
    """
    from apk_agent.ui import print_tool_start

    for node_name, node_output in event.items():
        if node_name == "agent":
            # Agent node produced messages
            messages = node_output.get("messages", [])
            for msg in messages:
                if isinstance(msg, AIMessage):
                    token_tracker.clear_agent_phase()
                    live_bar.update()
                    # Track token usage from response metadata
                    usage = getattr(msg, "usage_metadata", None) or getattr(msg, "response_metadata", {}).get("token_usage", {})
                    if usage:
                        prompt_t = usage.get("input_tokens", 0) or usage.get("prompt_tokens", 0)
                        compl_t = usage.get("output_tokens", 0) or usage.get("completion_tokens", 0)
                        # Z.AI reports cached tokens in prompt_tokens_details
                        cached_t = 0
                        if isinstance(usage, dict):
                            ptd = usage.get("prompt_tokens_details") or {}
                            cached_t = ptd.get("cached_tokens", 0)
                        elif hasattr(usage, "get"):
                            ptd = usage.get("prompt_tokens_details") or {}
                            cached_t = ptd.get("cached_tokens", 0)
                        if prompt_t or compl_t:
                            token_tracker.record_call(prompt_t, compl_t, cached_t)
                            live_bar.update()

                    # Display thinking/reasoning if captured from API
                    from apk_agent.llm.provider import pop_last_reasoning
                    from apk_agent.ui import print_thinking
                    reasoning = pop_last_reasoning()
                    # Also check additional_kwargs for reasoning (some LangChain versions)
                    if not reasoning:
                        ak = getattr(msg, "additional_kwargs", {}) or {}
                        reasoning = (
                            ak.get("reasoning_text")
                            or ak.get("reasoning_content")
                            or ak.get("thinking")
                        )
                        if reasoning and isinstance(reasoning, str) and reasoning.strip():
                            reasoning = reasoning.strip()
                        else:
                            reasoning = None
                    if reasoning:
                        print_thinking(reasoning)

                    # Extract text content (handle both str and list formats)
                    text_content = ""
                    if isinstance(msg.content, str):
                        text_content = msg.content.strip()
                    elif isinstance(msg.content, list):
                        # Some models return content as list of blocks
                        parts = []
                        for block in msg.content:
                            if isinstance(block, str):
                                parts.append(block)
                            elif isinstance(block, dict):
                                btype = block.get("type", "")
                                if btype == "text":
                                    parts.append(block.get("text", ""))
                                elif btype in ("thinking", "reasoning"):
                                    # Display inline thinking blocks too
                                    think_text = block.get("thinking") or block.get("text") or ""
                                    if think_text.strip() and not reasoning:
                                        print_thinking(think_text.strip())
                        text_content = "\n".join(p for p in parts if p.strip())

                    # Print text content
                    if text_content:
                        print_ai_message(text_content)
                    # Show tool calls being made with args summary
                    if msg.tool_calls:
                        n_calls = len(msg.tool_calls)
                        tool_names = [tc["name"] for tc in msg.tool_calls if tc.get("name")]
                        if n_calls > 1:
                            console.print(f"[dim]  ⚡ {n_calls} tools in parallel[/]")
                            token_tracker.sync_running_tools(tool_names)
                        for tc in msg.tool_calls:
                            # Update active session so Telegram can see live tool progress
                            # Throttled to max once per 2 seconds to avoid disk I/O spam
                            import time as _time
                            global _last_session_update
                            _now = _time.monotonic()
                            if _active_workspace_root and (_now - _last_session_update) > 2.0:
                                _last_session_update = _now
                                try:
                                    update_active_session(
                                        _active_workspace_root,
                                        status="running",
                                        last_tool=tc['name'],
                                    )
                                except Exception:
                                    pass
                            args = tc.get("args", {})
                            arg_summary = ""
                            if args:
                                parts = []
                                for k, v in list(args.items())[:2]:
                                    v_str = str(v)[:40]
                                    parts.append(f"{k}={v_str}")
                                arg_summary = ", ".join(parts)
                            print_tool_start(tc['name'], arg_summary)
                            if n_calls == 1:
                                token_tracker.set_active_tool(tc['name'])
                            live_bar.update()

        elif node_name == "tools":
            # Tool node produced results
            messages = node_output.get("messages", [])
            for msg in messages:
                if isinstance(msg, ToolMessage):
                    live_bar.update()
                    # Better success detection
                    tool_content = _extract_ai_text_content(msg.content)
                    content_start = tool_content[:100].lower()
                    success = (
                        '"success": false' not in content_start
                        and "❌" not in content_start
                        and '"error"' not in content_start[:50]
                    )
                    print_tool_output(msg.name or "tool", tool_content, success=success)

                    # Show task plan whenever it changes
                    if msg.name in _PLAN_UPDATE_TOOL_NAMES:
                        try:
                            from apk_agent.agent.tools_def import _get_task_plan
                            from apk_agent.ui import print_task_plan
                            plan = _get_task_plan()
                            if plan:
                                print_task_plan(plan)
                        except Exception:
                            pass

        elif node_name == "tools_post":
            # The tool batch is fully post-processed; the next visible wait is the model.
            token_tracker.set_agent_phase("waiting for model")
            live_bar.update()

        elif node_name == "human_review":
            pass

        elif node_name == "nudge":
            # Agent announced intent without calling tools — auto-nudging
            console.print("[dim]⚡ Auto-nudging agent to execute tools...[/]")

        elif node_name == "__interrupt__":
            # Signal interrupt back to caller — do NOT start graph.stream() here.
            # The caller handles resume in a flat loop to avoid nested SQLite locks.
            live_bar.stop()
            interrupts = node_output
            if isinstance(interrupts, (list, tuple)):
                for intr in interrupts:
                    value = intr.value if hasattr(intr, 'value') else str(intr)
                    value_str = str(value)

                    # Human Thinking mode interrupts always require user input
                    is_human_step = "💬 What should I do next?" in value_str

                    if auto_mode and not is_human_step:
                        if "❓" in value_str:
                            human_response = "Proceed with your best judgment."
                            console.print("[dim]⚡ Auto-mode: agent question auto-answered[/]")
                        else:
                            human_response = "yes"
                            console.print("[dim]⚡ Auto-mode: patch auto-approved[/]")
                    else:
                        print_hitl_prompt(value_str)
                        prompt_label = "[bold cyan]Next step: [/]" if is_human_step else "[bold magenta]Your response: [/]"
                        human_response = console.input(prompt_label).strip()

                    return {"interrupt": True, "response": human_response}

    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()
