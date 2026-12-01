"""Tool-process cancellation: a java-like grandchild dies with the job object."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from apk_agent.tools import base as tool_base
from apk_agent.tools.base import run_tool_command


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return False
    code = wintypes.DWORD()
    ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
    kernel32.CloseHandle(handle)
    return bool(ok) and code.value == 259


def _kill_pid(pid: int) -> None:
    if pid <= 0 or not _pid_alive(pid):
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        return
    try:
        os.kill(pid, 9)
    except OSError:
        pass


def test_java_like_grandchild_is_gone_after_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pidfile = tmp_path / "java-grandchild.pid"
    child = tmp_path / "java_like_child.py"
    child.write_text(
        "\n".join(
            [
                "import os",
                "import pathlib",
                "import sys",
                "import time",
                "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8')",
                "time.sleep(60)",
            ]
        ),
        encoding="utf-8",
    )
    if os.name == "nt":
        # cmd.exe -> long-lived child, the same shape as a .bat launching java.exe.
        # Disable taskkill so only the job object can reap the grandchild.
        monkeypatch.setattr(tool_base, "_taskkill_tree", lambda pid: None)
        launcher = tmp_path / "java_wrapper.bat"
        launcher.write_text(
            f'@"{sys.executable}" "{child}" "{pidfile}"\r\n',
            encoding="utf-8",
        )
        command = ["cmd.exe", "/d", "/c", str(launcher)]
    else:
        parent = tmp_path / "java_wrapper.py"
        parent.write_text(
            "\n".join(
                [
                    "import pathlib, subprocess, sys",
                    "pidfile = pathlib.Path(sys.argv[1])",
                    "proc = subprocess.Popen([sys.executable, sys.argv[2], pidfile])",
                    "proc.wait()",
                ]
            ),
            encoding="utf-8",
        )
        command = [sys.executable, str(parent), str(pidfile), str(child)]

    grandchild = 0
    started = time.monotonic()
    try:
        result = run_tool_command(command, timeout=2)
        elapsed = time.monotonic() - started
        assert elapsed < 5.0, elapsed
        assert result.success is False
        assert result.exit_code == -1
        assert "timed out" in result.stderr
        assert pidfile.is_file()
        grandchild = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2
        while _pid_alive(grandchild) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _pid_alive(grandchild) is False
    finally:
        _kill_pid(grandchild)
