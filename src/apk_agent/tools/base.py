"""Base tool utilities — ToolResult, subprocess runner, retry logic, and error recovery."""

from __future__ import annotations

import atexit
import ctypes
import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from apk_agent.progress import report_progress

try:
    from apk_agent.progress import check_cancelled
except ImportError:
    def check_cancelled() -> None:
        return None

logger = logging.getLogger("apk_agent.tools")

# Max output lines sent to the LLM (kept short to avoid token bloat)
MAX_OUTPUT_LINES = 120

_CREATE_SUSPENDED = 0x00000004
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_TH32CS_SNAPTHREAD = 0x00000004
_THREAD_SUSPEND_RESUME = 0x0002

_CLASS_IN_BAT_RE = re.compile(r"\bcom\.googlecode\.dex2jar\.tools\.[A-Za-z0-9_]+\b")
_D2J_MAIN = {
    "d2j-dex2jar": "com.googlecode.dex2jar.tools.Dex2jarCmd",
}

_registry_lock = threading.Lock()
_live_jobs: dict[int, int] = {}
_live_pids: dict[int, int] = {}
_next_token = 0
_KERNEL32 = None


def _is_cancelled(exc: BaseException) -> bool:
    return type(exc).__name__ == "ToolCancelled"


def _register(kind: str, value: int) -> int:
    global _next_token
    with _registry_lock:
        _next_token += 1
        token = _next_token
        if kind == "job":
            _live_jobs[token] = value
        else:
            _live_pids[token] = value
        return token


def _pop_registered(kind: str, token: Optional[int]) -> Optional[int]:
    if token is None:
        return None
    with _registry_lock:
        table = _live_jobs if kind == "job" else _live_pids
        return table.pop(token, None)


def _kernel32():
    global _KERNEL32
    if _KERNEL32 is not None:
        return _KERNEL32
    windll = ctypes.WinDLL("kernel32", use_last_error=True)
    windll.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    windll.CreateJobObjectW.restype = wintypes.HANDLE
    windll.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    windll.SetInformationJobObject.restype = wintypes.BOOL
    windll.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    windll.AssignProcessToJobObject.restype = wintypes.BOOL
    windll.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    windll.TerminateJobObject.restype = wintypes.BOOL
    windll.CloseHandle.argtypes = [wintypes.HANDLE]
    windll.CloseHandle.restype = wintypes.BOOL
    windll.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    windll.OpenProcess.restype = wintypes.HANDLE
    windll.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    windll.OpenThread.restype = wintypes.HANDLE
    windll.ResumeThread.argtypes = [wintypes.HANDLE]
    windll.ResumeThread.restype = wintypes.DWORD
    windll.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    windll.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _KERNEL32 = windll
    return windll


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
    ]


def _close_handle(handle: Optional[int]) -> None:
    if not handle or os.name != "nt":
        return
    try:
        _kernel32().CloseHandle(handle)
    except Exception:
        logger.debug("CloseHandle failed", exc_info=True)


def _taskkill_tree(pid: int) -> None:
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except Exception:
        logger.debug("taskkill /F /T failed for pid %s", pid, exc_info=True)


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _kill_tree(proc: subprocess.Popen, job: Optional[int]) -> None:
    if os.name == "nt":
        if job:
            ok = _kernel32().TerminateJobObject(job, 1)
            if not ok:
                logger.warning(
                    "TerminateJobObject failed (error %s); falling back to taskkill /F /T",
                    ctypes.get_last_error(),
                )
                _taskkill_tree(proc.pid)
        else:
            _taskkill_tree(proc.pid)
    else:
        _kill_process_group(proc.pid)
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1)
        except Exception:
            pass


def _terminate_registered_processes() -> None:
    with _registry_lock:
        jobs = list(_live_jobs.values())
        pids = list(_live_pids.values())
        _live_jobs.clear()
        _live_pids.clear()
    if os.name == "nt":
        kernel32 = _kernel32()
        for handle in jobs:
            try:
                kernel32.TerminateJobObject(handle, 1)
            except Exception:
                logger.debug("atexit TerminateJobObject failed", exc_info=True)
            _close_handle(handle)
        for pid in pids:
            _taskkill_tree(pid)
        return
    for pid in pids:
        _kill_process_group(pid)


atexit.register(_terminate_registered_processes)


def _create_kill_job() -> Optional[int]:
    kernel32 = _kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        logger.warning(
            "Windows Job Object creation failed (error %s); falling back to taskkill /F /T",
            ctypes.get_last_error(),
        )
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        job,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        err = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        logger.warning(
            "Windows Job Object creation failed (error %s); falling back to taskkill /F /T",
            err,
        )
        return None
    return int(job)


def _assign_to_job(job: int, proc: subprocess.Popen) -> bool:
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(_PROCESS_TERMINATE | _PROCESS_SET_QUOTA, False, proc.pid)
    owned = bool(handle)
    if not handle:
        raw = getattr(proc, "_handle", None)
        try:
            handle = int(raw) if raw else None
        except (TypeError, ValueError):
            handle = None
    if not handle:
        logger.warning(
            "AssignProcessToJobObject failed (error %s); falling back to taskkill /F /T",
            ctypes.get_last_error(),
        )
        return False
    ok = bool(kernel32.AssignProcessToJobObject(job, handle))
    err = ctypes.get_last_error()
    if owned:
        kernel32.CloseHandle(handle)
    if not ok:
        logger.warning(
            "AssignProcessToJobObject failed (error %s); falling back to taskkill /F /T",
            err,
        )
    return ok


def _thread_ids(pid: int) -> list[int]:
    kernel32 = _kernel32()
    if not getattr(kernel32.Thread32First, "argtypes", None):
        kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        kernel32.Thread32First.restype = wintypes.BOOL
        kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        kernel32.Thread32Next.restype = wintypes.BOOL
    snapshot = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if not snapshot or int(snapshot) == ctypes.c_void_p(-1).value:
        return []
    entry = _THREADENTRY32()
    entry.dwSize = ctypes.sizeof(entry)
    found: list[int] = []
    try:
        if not kernel32.Thread32First(snapshot, ctypes.byref(entry)):
            return []
        while True:
            if entry.th32OwnerProcessID == pid:
                found.append(int(entry.th32ThreadID))
            if not kernel32.Thread32Next(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)
    return found


def _resume_process(pid: int) -> bool:
    kernel32 = _kernel32()
    thread_ids: list[int] = []
    for _ in range(25):
        thread_ids = _thread_ids(pid)
        if thread_ids:
            break
        time.sleep(0.02)
    if not thread_ids:
        return False
    resumed = False
    for thread_id in thread_ids:
        handle = kernel32.OpenThread(_THREAD_SUSPEND_RESUME, False, thread_id)
        if not handle:
            continue
        result = kernel32.ResumeThread(handle)
        kernel32.CloseHandle(handle)
        if result != 0xFFFFFFFF:
            resumed = True
    return resumed


def _java_executable() -> Optional[str]:
    java_home = os.environ.get("JAVA_HOME", "").strip().strip('"')
    if java_home:
        name = "java.exe" if os.name == "nt" else "java"
        candidate = Path(java_home) / "bin" / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("java")


def _jar_files(directory: Path) -> list[str]:
    if not directory.is_dir():
        return []
    return [str(path) for path in sorted(directory.glob("*.jar")) if path.is_file()]


def _dex2jar_main_class(bat: Path) -> Optional[str]:
    known = _D2J_MAIN.get(bat.stem.lower())
    if known:
        return known
    try:
        text = bat.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _CLASS_IN_BAT_RE.search(text)
    return match.group(0) if match else None


def resolve_direct_java_command(cmd: list[str]) -> list[str]:
    """Launch java directly when a Windows wrapper bat has a discoverable jar."""
    if not cmd:
        return cmd
    exe = Path(cmd[0])
    if exe.suffix.lower() not in {".bat", ".cmd"} or not exe.is_file():
        return cmd
    java = _java_executable()
    if not java:
        return cmd
    args = [str(part) for part in cmd[1:]]
    stem = exe.stem.lower()
    if stem in {"apktool", "apksigner"}:
        jar = exe.with_suffix(".jar")
        if jar.is_file():
            return [java, "-jar", str(jar), *args]
        return cmd
    if stem == "jadx":
        jars = _jar_files(exe.parent.parent / "lib") or _jar_files(exe.parent / "lib")
        if not jars:
            return cmd
        return [
            java,
            "-Xms256M",
            "-XX:MaxRAMPercentage=70.0",
            "-Djdk.util.zip.disableZip64ExtraFieldValidation=true",
            "-cp",
            os.pathsep.join(jars),
            "jadx.cli.JadxCLI",
            *args,
        ]
    if stem == "d2j-dex2jar" or "dex2jar" in stem:
        jars = _jar_files(exe.parent / "lib") or _jar_files(exe.parent.parent / "lib")
        main_class = _dex2jar_main_class(exe)
        if not jars or not main_class:
            return cmd
        return [
            java,
            "-Xms512m",
            "-Xmx2048m",
            "-cp",
            os.pathsep.join(jars),
            main_class,
            *args,
        ]
    return cmd


def _spawn(cmd: list[str] | str, cwd: Optional[str | Path], shell: bool) -> subprocess.Popen:
    kwargs: dict = {
        "args": cmd,
        "cwd": str(cwd) if cwd else None,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": shell,
    }
    if os.name == "nt":
        kwargs["creationflags"] = _CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(**kwargs)


def _read_pipe(pipe, chunks: list[str]) -> None:
    try:
        data = pipe.read()
        if data:
            chunks.append(data)
    except Exception:
        logger.debug("reading tool output failed", exc_info=True)
    finally:
        try:
            pipe.close()
        except Exception:
            pass


def _start_readers(proc: subprocess.Popen, stdout_chunks: list[str], stderr_chunks: list[str]) -> list[threading.Thread]:
    threads: list[threading.Thread] = []
    if proc.stdout is not None:
        thread = threading.Thread(
            target=_read_pipe,
            args=(proc.stdout, stdout_chunks),
            name="tool-stdout",
            daemon=True,
        )
        thread.start()
        threads.append(thread)
    if proc.stderr is not None:
        thread = threading.Thread(
            target=_read_pipe,
            args=(proc.stderr, stderr_chunks),
            name="tool-stderr",
            daemon=True,
        )
        thread.start()
        threads.append(thread)
    return threads


def _join_readers(threads: list[threading.Thread], timeout: float = 5.0) -> None:
    for thread in threads:
        thread.join(timeout)


def _heartbeat(elapsed: float, timeout: float) -> None:
    try:
        pct = 0.0 if timeout <= 0 else min(99.0, (elapsed / timeout) * 100.0)
        report_progress(pct, f"running {int(elapsed)}s")
    except Exception as exc:
        if _is_cancelled(exc):
            raise
        logger.debug("progress heartbeat failed", exc_info=True)


def _sleep_with_cancel(seconds: float) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        try:
            check_cancelled()
        except Exception as exc:
            if _is_cancelled(exc):
                raise
            logger.debug("check_cancelled failed", exc_info=True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.5, remaining))


def _wait_for_exit(
    proc: subprocess.Popen,
    timeout: float,
    job: Optional[int],
    *,
    started: float,
) -> bool:
    deadline = started + max(0.0, timeout)
    next_heartbeat = started + 10.0
    while True:
        if proc.poll() is not None:
            return False
        now = time.monotonic()
        if now >= deadline:
            _kill_tree(proc, job)
            return True
        try:
            check_cancelled()
        except Exception as exc:
            if _is_cancelled(exc):
                _kill_tree(proc, job)
                raise
            logger.debug("check_cancelled failed", exc_info=True)
        if now >= next_heartbeat:
            try:
                _heartbeat(now - started, timeout)
            except Exception as exc:
                if _is_cancelled(exc):
                    _kill_tree(proc, job)
                    raise
            next_heartbeat += 10.0
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            continue
        try:
            proc.wait(timeout=min(0.5, remaining))
        except subprocess.TimeoutExpired:
            pass


def _append_log(
    log_file: Optional[Path],
    cmd_str: str,
    exit_code: int,
    elapsed: float,
    attempt: int,
    max_retries: int,
    stdout: str,
    stderr: str,
) -> None:
    if not log_file:
        return
    try:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"\n{'=' * 60}\n")
            handle.write(f"CMD: {cmd_str}\n")
            handle.write(f"EXIT: {exit_code}  TIME: {elapsed:.1f}s")
            if attempt > 0:
                handle.write(f"  RETRY: {attempt}/{max_retries}")
            handle.write(f"\n--- STDOUT ---\n{stdout}\n")
            handle.write(f"--- STDERR ---\n{stderr}\n")
    except Exception:
        pass


@dataclass
class ToolResult:
    """Structured result of a tool/command execution."""

    success: bool
    exit_code: int
    stdout: str  # full output; to_llm_str() applies the tail
    stderr: str  # full output; to_llm_str() applies the tail
    command: str
    duration_seconds: float = 0.0
    artifacts: dict = field(default_factory=dict)  # extra structured data
    retries: int = 0

    def to_llm_str(self) -> str:
        """Compact string representation for the LLM context window."""
        stdout = _tail(self.stdout)
        stderr = _tail(self.stderr)
        status = "✅ SUCCESS" if self.success else "❌ FAILED"
        parts = [
            f"[{status}] exit_code={self.exit_code}  duration={self.duration_seconds:.1f}s",
            f"command: {self.command}",
        ]
        if self.retries > 0:
            parts.append(f"retries: {self.retries}")
        if stdout.strip():
            parts.append(f"--- stdout (last {MAX_OUTPUT_LINES} lines) ---")
            parts.append(stdout.strip())
        if stderr.strip():
            parts.append(f"--- stderr (last {MAX_OUTPUT_LINES} lines) ---")
            parts.append(stderr.strip())
        if self.artifacts:
            parts.append("--- artifacts ---")
            for k, v in self.artifacts.items():
                parts.append(f"  {k}: {v}")
        if not self.success:
            parts.append("--- error recovery hints ---")
            parts.append(self._suggest_recovery())
        return "\n".join(parts)

    def _suggest_recovery(self) -> str:
        """Provide actionable recovery hints based on error type."""
        stderr_lower = self.stderr.lower()
        hints = []

        if "out of memory" in stderr_lower or "heap" in stderr_lower:
            hints.append("Try with fewer threads or on a smaller subset of files")
        if "permission denied" in stderr_lower:
            hints.append("Check file permissions or run with elevated privileges")
        if "not found" in stderr_lower or self.exit_code == -2:
            hints.append("Tool binary not found. Check tool path in config or install the tool")
        if "timeout" in stderr_lower or self.exit_code == -1:
            hints.append("Command timed out. Consider increasing timeout or processing fewer files")
        if "invalid" in stderr_lower or "malformed" in stderr_lower:
            hints.append("Input file may be corrupted or in unexpected format")
        if self.exit_code == 1 and "brut" in stderr_lower:
            hints.append("Apktool error — try with --force-all flag or update apktool")

        return "; ".join(hints) if hints else "Check stderr for details and try an alternative approach"


def _tail(text: str, max_lines: int = MAX_OUTPUT_LINES) -> str:
    """Keep only the last *max_lines* lines of text."""
    lines = text.splitlines()
    if len(lines) > max_lines:
        return f"... ({len(lines) - max_lines} lines truncated) ...\n" + "\n".join(
            lines[-max_lines:]
        )
    return text


def _execute_once(
    cmd: list[str] | str,
    cwd: Optional[str | Path],
    timeout: float,
    shell: bool,
    log_file: Optional[Path],
    cmd_str: str,
    attempt: int,
    max_retries: int,
    started: float,
) -> ToolResult:
    job: Optional[int] = None
    job_token: Optional[int] = None
    pid_token: Optional[int] = None
    proc: Optional[subprocess.Popen] = None
    threads: list[threading.Thread] = []
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []
    timed_out = False
    startup_error: Optional[str] = None
    try:
        if os.name == "nt":
            job = _create_kill_job()
        proc = _spawn(cmd, cwd, shell)
        active_job: Optional[int] = None
        if os.name == "nt":
            if job is not None and _assign_to_job(job, proc):
                active_job = job
                job_token = _register("job", int(job))
            else:
                if job is not None:
                    _close_handle(job)
                    job = None
                pid_token = _register("pid", proc.pid)
            if not _resume_process(proc.pid):
                startup_error = "Failed to resume suspended process"
                _kill_tree(proc, active_job)
            else:
                threads = _start_readers(proc, stdout_chunks, stderr_chunks)
                timed_out = _wait_for_exit(proc, timeout, active_job, started=started)
        else:
            pid_token = _register("pid", proc.pid)
            threads = _start_readers(proc, stdout_chunks, stderr_chunks)
            timed_out = _wait_for_exit(proc, timeout, None, started=started)
    finally:
        if proc is not None and proc.poll() is None:
            _kill_tree(proc, job if job_token is not None else None)
        handle = _pop_registered("job", job_token)
        if handle:
            _close_handle(handle)
        elif job is not None and job_token is None:
            _close_handle(job)
        _join_readers(threads)
        _pop_registered("pid", pid_token)
        if proc is not None:
            try:
                proc.wait(timeout=2)
            except Exception:
                pass

    elapsed = time.monotonic() - started
    stdout = "".join(stdout_chunks)
    stderr = "".join(stderr_chunks)
    if startup_error:
        stderr = f"{stderr}\n{startup_error}".strip() if stderr else startup_error
        exit_code = -99
        success = False
    elif timed_out or proc is None:
        message = f"Command timed out after {timeout}s"
        stderr = f"{stderr}\n{message}".strip() if stderr else message
        exit_code = -1
        success = False
    else:
        exit_code = proc.returncode if proc.returncode is not None else -99
        success = exit_code == 0
    _append_log(log_file, cmd_str, exit_code, elapsed, attempt, max_retries, stdout, stderr)
    return ToolResult(
        success=success,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        command=cmd_str,
        duration_seconds=round(elapsed, 2),
        retries=attempt,
    )


def run_tool_command(
    cmd: list[str] | str,
    cwd: Optional[str | Path] = None,
    timeout: int = 600,
    log_file: Optional[Path] = None,
    shell: bool = False,
    max_retries: int = 0,
    retry_delay: float = 2.0,
) -> ToolResult:
    """Run a subprocess, capture output, return structured ToolResult.

    Full stdout and stderr are kept on the result. ``to_llm_str()`` tails them
    for the LLM. On Windows the child starts suspended inside a Job Object with
    ``KILL_ON_JOB_CLOSE`` so grandchildren are killed on timeout or cancel.
    ``taskkill /F /T`` is used only when the job cannot be created.

    Args:
        max_retries: Number of retries on failure (0 = no retry).
        retry_delay: Seconds to wait between retries.
    """
    if isinstance(cmd, list) and not shell:
        cmd = resolve_direct_java_command([str(part) for part in cmd])
    cmd_str = cmd if isinstance(cmd, str) else " ".join(str(part) for part in cmd)
    logger.info("Running: %s  (cwd=%s)", cmd_str, cwd)

    last_result: Optional[ToolResult] = None
    for attempt in range(max_retries + 1):
        if attempt > 0:
            logger.info("Retry %d/%d for: %s", attempt, max_retries, cmd_str)
            _sleep_with_cancel(retry_delay)

        started = time.monotonic()
        try:
            last_result = _execute_once(
                cmd,
                cwd,
                timeout,
                shell,
                log_file,
                cmd_str,
                attempt,
                max_retries,
                started,
            )
        except FileNotFoundError as exc:
            last_result = ToolResult(
                success=False,
                exit_code=-2,
                stdout="",
                stderr=f"Command not found: {exc}",
                command=cmd_str,
                duration_seconds=0.0,
                retries=attempt,
            )
            return last_result
        except Exception as exc:
            if _is_cancelled(exc):
                raise
            elapsed = time.monotonic() - started
            last_result = ToolResult(
                success=False,
                exit_code=-99,
                stdout="",
                stderr=f"Unexpected error: {exc}",
                command=cmd_str,
                duration_seconds=round(elapsed, 2),
                retries=attempt,
            )

        if last_result.success or last_result.exit_code == -2:
            return last_result

    return last_result  # type: ignore[return-value]


def safe_tool_call(func, *args, **kwargs) -> str:
    """Wrap any tool function call with error handling.

    Returns a JSON error string on any exception instead of crashing.
    """
    import json
    import traceback

    try:
        return func(*args, **kwargs)
    except Exception as e:
        logger.error("Tool call failed: %s — %s", func.__name__ if hasattr(func, '__name__') else 'unknown', e)
        return json.dumps({
            "success": False,
            "error": str(e),
            "error_type": type(e).__name__,
            "recovery_hint": "The tool encountered an unexpected error. "
                           "Try a different approach or check the input parameters.",
            "traceback": traceback.format_exc()[-500:],
        })
