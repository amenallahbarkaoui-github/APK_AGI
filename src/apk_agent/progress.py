"""Real-time progress tracking for APK Agent tasks.

Provides a thread-safe progress manager that tracks tool executions,
sub-agent tasks, and overall workflow progress displayed in the CLI.
"""

from __future__ import annotations

import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Callable


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"
    RETRYING = "retrying"


@dataclass
class TaskProgress:
    """Tracks a single task/tool execution."""
    id: str
    name: str
    description: str = ""
    status: TaskStatus = TaskStatus.PENDING
    started_at: float = 0.0
    completed_at: float = 0.0
    progress_pct: float = 0.0  # 0-100
    error: str = ""
    retries: int = 0
    max_retries: int = 3
    parent_id: Optional[str] = None  # for sub-tasks
    metadata: dict = field(default_factory=dict)

    @property
    def elapsed(self) -> float:
        if self.started_at == 0:
            return 0
        end = self.completed_at if self.completed_at else time.time()
        return end - self.started_at

    @property
    def is_terminal(self) -> bool:
        return self.status in (TaskStatus.SUCCESS, TaskStatus.FAILED, TaskStatus.SKIPPED)


class ProgressManager:
    """Thread-safe progress manager for the entire agent session."""

    def __init__(self):
        self._lock = threading.Lock()
        self._tasks: dict[str, TaskProgress] = {}
        self._task_order: list[str] = []
        self._listeners: list = []
        self._overall_description: str = ""
        self._overall_started: float = 0.0

    def set_overall_task(self, description: str) -> None:
        with self._lock:
            self._overall_description = description
            self._overall_started = time.time()

    def start_task(self, task_id: str, name: str, description: str = "",
                   parent_id: str | None = None) -> TaskProgress:
        with self._lock:
            task = TaskProgress(
                id=task_id,
                name=name,
                description=description,
                status=TaskStatus.RUNNING,
                started_at=time.time(),
                parent_id=parent_id,
            )
            self._tasks[task_id] = task
            if task_id not in self._task_order:
                self._task_order.append(task_id)
            listeners = list(self._listeners)
        self._notify("start", task, listeners)
        return task

    def update_task(self, task_id: str, progress_pct: float = 0,
                    status: TaskStatus | None = None,
                    detail: str = "", **metadata) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            if progress_pct:
                task.progress_pct = min(100.0, progress_pct)
            if status:
                task.status = status
            if detail:
                metadata["detail"] = detail
            if metadata:
                task.metadata.update(metadata)
            listeners = list(self._listeners)
        self._notify("update", task, listeners)

    def complete_task(self, task_id: str, success: bool = True, error: str = "") -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            task.status = TaskStatus.SUCCESS if success else TaskStatus.FAILED
            task.completed_at = time.time()
            task.progress_pct = 100.0 if success else task.progress_pct
            task.error = error
            listeners = list(self._listeners)
        self._notify("complete", task, listeners)

    def retry_task(self, task_id: str) -> bool:
        """Mark a task for retry. Returns False if max retries exceeded."""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return False
            if task.retries >= task.max_retries:
                return False
            task.retries += 1
            task.status = TaskStatus.RETRYING
            task.started_at = time.time()
            task.completed_at = 0.0
            task.error = ""
            listeners = list(self._listeners)
        self._notify("retry", task, listeners)
        return True

    def get_summary(self) -> dict:
        """Get a summary of all task progress."""
        with self._lock:
            tasks = [self._tasks[tid] for tid in self._task_order if tid in self._tasks]
            completed = sum(1 for t in tasks if t.status == TaskStatus.SUCCESS)
            failed = sum(1 for t in tasks if t.status == TaskStatus.FAILED)
            running = sum(1 for t in tasks if t.status == TaskStatus.RUNNING)
            pending = sum(1 for t in tasks if t.status == TaskStatus.PENDING)
            total = len(tasks)

            return {
                "overall": self._overall_description,
                "elapsed": time.time() - self._overall_started if self._overall_started else 0,
                "total": total,
                "completed": completed,
                "failed": failed,
                "running": running,
                "pending": pending,
                "progress_pct": (completed / total * 100) if total > 0 else 0,
                "tasks": [
                    {
                        "id": t.id,
                        "name": t.name,
                        "status": t.status.value,
                        "elapsed": round(t.elapsed, 1),
                        "progress_pct": round(t.progress_pct, 1),
                        "error": t.error,
                        "retries": t.retries,
                    }
                    for t in tasks
                ],
            }

    def get_active_tasks(self) -> list[TaskProgress]:
        with self._lock:
            return [
                self._tasks[tid]
                for tid in self._task_order
                if tid in self._tasks and self._tasks[tid].status == TaskStatus.RUNNING
            ]

    def add_listener(self, callback) -> None:
        with self._lock:
            if callback in self._listeners:
                return
            self._listeners.append(callback)

    def _notify(self, event: str, task: TaskProgress, listeners: list | None = None) -> None:
        listeners = list(listeners) if listeners is not None else list(self._listeners)
        for listener in listeners:
            try:
                listener(event, task)
            except Exception:
                pass


# Global progress instance
progress_manager = ProgressManager()

# Thread-local storage for current running task ID
_thread_local = threading.local()

# Task id is copied into the tool worker via contextvars.copy_context().
_current_task_id: ContextVar[str | None] = ContextVar("apk_agent_current_task_id", default=None)

_cancel_lock = threading.Lock()
_cancelled_tasks: set[str] = set()
_stale_tasks: set[str] = set()
_worker_finished_at: dict[str, float] = {}
_orphans: dict[str, dict] = {}

_ORPHAN_RESTART_GRACE_SEC = 300
_FINISHED_TASK_TTL_SEC = 60


class ToolCancelled(Exception):
    """Raised when the current tool task was cancelled or has gone stale."""

    def __init__(self, task_id: str | None = None):
        self.task_id = task_id
        super().__init__(task_id or "tool cancelled")


def set_current_task(task_id: str | None) -> None:
    """Set the current task ID for this context (called by _safe_call)."""
    _current_task_id.set(task_id)
    _thread_local.current_task_id = task_id


def get_current_task() -> str | None:
    """Get the current task ID for this context."""
    task_id = _current_task_id.get()
    if task_id:
        return task_id
    return getattr(_thread_local, "current_task_id", None)


def cancel_task(task_id: str) -> None:
    """Mark a task cancelled and stale so the worker stops at the next check."""
    if not task_id:
        return
    with _cancel_lock:
        _cancelled_tasks.add(task_id)
        _stale_tasks.add(task_id)


def mark_task_stale(task_id: str) -> None:
    """Ignore late progress from a task that has already timed out."""
    cancel_task(task_id)


def check_cancelled() -> None:
    """Raise ToolCancelled if the current task was cancelled or marked stale."""
    task_id = get_current_task()
    if not task_id:
        return
    with _cancel_lock:
        cancelled = task_id in _cancelled_tasks or task_id in _stale_tasks
    if cancelled:
        raise ToolCancelled(task_id)


def report_progress(pct: float, detail: str = "") -> None:
    """Convenience: report progress on the current thread's task.

    Called from within tool functions (e.g. scan_smali_directory)
    to provide intermediate progress updates. Stale updates are ignored.
    """
    task_id = get_current_task()
    if task_id:
        with _cancel_lock:
            stale = task_id in _stale_tasks
        if stale:
            check_cancelled()
            return
    check_cancelled()
    if task_id:
        progress_manager.update_task(task_id, progress_pct=pct, detail=detail)


def _prune_finished_locked(now: float) -> None:
    expired = [
        task_id
        for task_id, finished_at in _worker_finished_at.items()
        if now - finished_at > _FINISHED_TASK_TTL_SEC and task_id not in _orphans
    ]
    for task_id in expired:
        _worker_finished_at.pop(task_id, None)
        _cancelled_tasks.discard(task_id)
        _stale_tasks.discard(task_id)


def finish_worker(task_id: str) -> None:
    """Drop a finished worker from the orphan registry."""
    if not task_id:
        return
    with _cancel_lock:
        now = time.time()
        _worker_finished_at[task_id] = now
        _orphans.pop(task_id, None)
        _cancelled_tasks.discard(task_id)
        _stale_tasks.discard(task_id)
        _prune_finished_locked(now)


def register_orphan(
    task_id: str,
    tool_name: str,
    started_at: float,
    thread: threading.Thread | None,
    timeout_sec: float | None = None,
) -> bool:
    """Track a thread that outlived its timeout. Returns False if it already exited."""
    if not task_id:
        return False
    with _cancel_lock:
        if task_id in _worker_finished_at:
            return False
        if thread is not None and not thread.is_alive():
            return False
        _orphans[task_id] = {
            "task_id": task_id,
            "name": tool_name,
            "started_at": started_at,
            "thread": thread,
            "timeout_sec": timeout_sec,
        }
        return True


def _orphan_alive(info: dict) -> bool:
    thread = info.get("thread")
    if thread is None:
        return True
    return bool(thread.is_alive())


def blocking_orphan(tool_name: str) -> dict | None:
    """Return a live orphan record for this tool name, if one is still running."""
    with _cancel_lock:
        dead = [task_id for task_id, info in _orphans.items() if not _orphan_alive(info)]
        for task_id in dead:
            _orphans.pop(task_id, None)
        for info in _orphans.values():
            if info.get("name") == tool_name and _orphan_alive(info):
                return {
                    "task_id": info.get("task_id"),
                    "name": info.get("name"),
                    "started_at": info.get("started_at"),
                    "timeout_sec": info.get("timeout_sec"),
                }
    return None


def list_orphans() -> list[str]:
    """Names of tool threads that are still running after their timeout.

    A tool that is still alive after its timeout plus 5 minutes is labeled so
    the caller can tell the user a restart is the only way to free it.
    """
    now = time.time()
    names: list[str] = []
    with _cancel_lock:
        dead = [task_id for task_id, info in _orphans.items() if not _orphan_alive(info)]
        for task_id in dead:
            _orphans.pop(task_id, None)
        for info in _orphans.values():
            name = str(info.get("name") or "tool")
            timeout_sec = info.get("timeout_sec") or 0
            started_at = float(info.get("started_at") or now)
            if timeout_sec and (now - started_at) > (float(timeout_sec) + _ORPHAN_RESTART_GRACE_SEC):
                name = f"{name} (restart is the only way to free it)"
            names.append(name)
    return names
