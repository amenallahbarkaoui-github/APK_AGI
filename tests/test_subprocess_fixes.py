"""Subprocess runner: job-object tree kill, full output, and direct java invocation."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from apk_agent.tools.aapt2 import _parse_badging_output, dump_badging, dump_resources
from apk_agent.tools.apktool import build as apktool_build
from apk_agent.tools.apktool import decompile as apktool_decompile
from apk_agent.tools.base import (
    ToolResult,
    _tail,
    resolve_direct_java_command,
    run_tool_command,
)
from apk_agent.tools.dex2jar import convert as dex2jar_convert
from apk_agent.tools.jadx import decompile as jadx_decompile
from apk_agent.tools.signer import (
    _extract_verified_signature_schemes,
    _run_keytool,
    _validate_keystore,
)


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


def test_timeout_kills_grandchild_process(tmp_path: Path) -> None:
    pidfile = tmp_path / "grandchild.pid"
    parent = tmp_path / "parent.py"
    parent.write_text(
        "\n".join(
            [
                "import pathlib, subprocess, sys",
                "pidfile = pathlib.Path(sys.argv[1])",
                "proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
                "pidfile.write_text(str(proc.pid), encoding='utf-8')",
                "proc.wait()",
            ]
        ),
        encoding="utf-8",
    )
    grandchild = 0
    started = time.monotonic()
    try:
        result = run_tool_command(
            [sys.executable, str(parent), str(pidfile)],
            timeout=2,
        )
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


def test_cancel_kills_grandchild_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class ToolCancelled(Exception):
        pass

    pidfile = tmp_path / "grandchild.pid"
    parent = tmp_path / "parent.py"
    parent.write_text(
        "\n".join(
            [
                "import pathlib, subprocess, sys",
                "pidfile = pathlib.Path(sys.argv[1])",
                "proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
                "pidfile.write_text(str(proc.pid), encoding='utf-8')",
                "proc.wait()",
            ]
        ),
        encoding="utf-8",
    )
    started = time.monotonic()

    def cancel_after_start() -> None:
        if pidfile.is_file() or time.monotonic() - started > 1.5:
            raise ToolCancelled("stop")

    monkeypatch.setattr("apk_agent.tools.base.check_cancelled", cancel_after_start)
    grandchild = 0
    try:
        with pytest.raises(ToolCancelled):
            run_tool_command([sys.executable, str(parent), str(pidfile)], timeout=30)
        assert time.monotonic() - started < 5.0
        assert pidfile.is_file()
        grandchild = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2
        while _pid_alive(grandchild) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _pid_alive(grandchild) is False
    finally:
        _kill_pid(grandchild)


def test_non_utf8_output_does_not_raise() -> None:
    code = (
        "import sys\n"
        "sys.stdout.buffer.write(bytes([0xff, 0xfe, 0x80]) + b'ok\\n')\n"
        "sys.stderr.buffer.write(bytes([0xc3, 0x28]) + b'err\\n')\n"
    )
    result = run_tool_command([sys.executable, "-c", code], timeout=30)
    assert result.exit_code == 0
    assert "ok" in result.stdout
    assert "err" in result.stderr


def _python_launcher(tmp_path: Path, script: Path, name: str) -> Path:
    """A launcher the current OS can execute. Windows uses a .bat; POSIX uses a shell script."""
    if os.name == "nt":
        launcher = tmp_path / f"{name}.bat"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
        return launcher
    launcher = tmp_path / name
    launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)
    return launcher


def test_aapt2_parser_finds_package_line_in_500_line_output(tmp_path: Path) -> None:
    script = tmp_path / "emit_badging.py"
    script.write_text(
        "\n".join(
            [
                "import sys",
                "lines = [f'noise {i}' for i in range(500)]",
                "lines[4] = \"package: name='com.example.longoutput' versionCode='7' versionName='1.2'\"",
                "lines[8] = \"sdkVersion:'21'\"",
                "sys.stdout.write('\\n'.join(lines) + '\\n')",
            ]
        ),
        encoding="utf-8",
    )
    launcher = _python_launcher(tmp_path, script, "aapt2")
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"apk")

    result = dump_badging(str(launcher), apk)
    assert result.success is True
    assert len(result.stdout.splitlines()) == 500
    assert result.artifacts["package_name"] == "com.example.longoutput"
    assert result.artifacts["version_code"] == "7"
    assert result.artifacts["version_name"] == "1.2"
    assert result.artifacts["min_sdk"] == 21
    assert "com.example.longoutput" not in _tail(result.stdout)
    llm_stdout = result.to_llm_str().split("--- artifacts ---")[0]
    assert "com.example.longoutput" not in llm_stdout
    assert "package_name: com.example.longoutput" in result.to_llm_str()

    parsed = ToolResult(
        success=True,
        exit_code=0,
        stdout=result.stdout,
        stderr="",
        command="aapt2",
    )
    _parse_badging_output(parsed)
    assert parsed.artifacts["package_name"] == "com.example.longoutput"


def test_dump_resources_reads_match_outside_llm_tail(tmp_path: Path) -> None:
    script = tmp_path / "emit_resources.py"
    script.write_text(
        "\n".join(
            [
                "import sys",
                "lines = [f'noise {i}' for i in range(500)]",
                "lines[3] = 'resource 0x7f010001 string/early_marker'",
                "sys.stdout.write('\\n'.join(lines) + '\\n')",
            ]
        ),
        encoding="utf-8",
    )
    launcher = _python_launcher(tmp_path, script, "aapt2")
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"apk")

    result = dump_resources(str(launcher), apk, resource_type="early_marker")
    assert result.success is True
    assert len(result.stdout.splitlines()) == 500
    assert result.artifacts["filtered_resources"] == ["resource 0x7f010001 string/early_marker"]
    assert "early_marker" not in _tail(result.stdout)


def test_signature_scheme_parser_reads_full_stdout(tmp_path: Path) -> None:
    script = tmp_path / "emit_verify.py"
    script.write_text(
        "\n".join(
            [
                "import sys",
                "lines = [f'noise {i}' for i in range(500)]",
                "lines[2] = 'Verified using v2 scheme (APK Signature Scheme v2): true'",
                "lines[3] = 'Verified using v3 scheme (APK Signature Scheme v3): false'",
                "sys.stdout.write('\\n'.join(lines) + '\\n')",
            ]
        ),
        encoding="utf-8",
    )
    result = run_tool_command([sys.executable, str(script)], timeout=30)
    assert result.exit_code == 0
    assert len(result.stdout.splitlines()) == 500
    schemes, details = _extract_verified_signature_schemes(result.stdout)
    assert schemes == ["v2"]
    assert details["v2"] is True
    assert details["v3"] is False
    assert "Verified using v2" not in _tail(result.stdout)


def test_to_llm_str_tails_but_result_keeps_full_output() -> None:
    stdout = "\n".join(f"line {i}" for i in range(500))
    result = ToolResult(success=True, exit_code=0, stdout=stdout, stderr="", command="cmd")
    text = result.to_llm_str()
    assert result.stdout.splitlines()[0] == "line 0"
    assert "line 0" not in text
    assert "line 499" in text
    assert "lines truncated" in text


def test_apktool_bat_with_jar_invokes_java_directly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "bat_ran.txt"
    bat = tmp_path / "apktool.bat"
    jar = tmp_path / "apktool.jar"
    bat.write_text(f'@echo off\r\necho ran>"{marker}"\r\n', encoding="utf-8")
    jar.write_bytes(b"not-a-jar")
    monkeypatch.setattr("apk_agent.tools.base._java_executable", lambda: sys.executable)
    spaced = "My App.apk"
    result = run_tool_command([str(bat), "d", spaced], timeout=30)
    assert marker.exists() is False
    assert result.command.startswith(sys.executable)
    assert "-jar" in result.command
    assert str(jar) in result.command
    assert spaced in result.command


@pytest.mark.skipif(os.name != "nt", reason="Running a .bat launcher requires Windows")
def test_missing_jar_falls_back_to_bat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "bat_ran.txt"
    bat = tmp_path / "apktool.bat"
    bat.write_text(f'@echo off\r\necho ran>"{marker}"\r\n', encoding="utf-8")
    monkeypatch.setattr("apk_agent.tools.base._java_executable", lambda: sys.executable)
    result = run_tool_command([str(bat)], timeout=30)
    assert result.success is True
    assert marker.is_file()


def test_missing_java_falls_back_to_bat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bat = tmp_path / "apktool.bat"
    jar = tmp_path / "apktool.jar"
    bat.write_text("@echo off\r\n", encoding="utf-8")
    jar.write_bytes(b"jar")
    monkeypatch.setattr("apk_agent.tools.base._java_executable", lambda: None)
    cmd = resolve_direct_java_command([str(bat), "d"])
    assert cmd == [str(bat), "d"]


def test_jadx_and_dex2jar_and_apksigner_rewrite_to_java(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("apk_agent.tools.base._java_executable", lambda: r"C:\Java\bin\java.exe")

    lib = tmp_path / "jadx" / "lib"
    lib.mkdir(parents=True)
    (lib / "b.jar").write_bytes(b"b")
    (lib / "a.jar").write_bytes(b"a")
    jadx_bat = tmp_path / "jadx" / "bin" / "jadx.bat"
    jadx_bat.parent.mkdir()
    jadx_bat.write_text("@echo off\r\n", encoding="utf-8")
    jadx_cmd = resolve_direct_java_command(
        [str(jadx_bat), r"C:\My Apps\app.apk", "-d", r"C:\out dir"]
    )
    assert jadx_cmd[0] == r"C:\Java\bin\java.exe"
    assert "jadx.cli.JadxCLI" in jadx_cmd
    classpath = jadx_cmd[jadx_cmd.index("-cp") + 1]
    assert str(lib / "a.jar") in classpath
    assert str(lib / "b.jar") in classpath
    assert jadx_cmd[-3:] == [r"C:\My Apps\app.apk", "-d", r"C:\out dir"]

    d2j_root = tmp_path / "dex2jar"
    d2j_lib = d2j_root / "lib"
    d2j_lib.mkdir(parents=True)
    (d2j_lib / "dex-tools.jar").write_bytes(b"x")
    d2j_bat = d2j_root / "d2j-dex2jar.bat"
    d2j_bat.write_text("@echo off\r\n", encoding="utf-8")
    d2j_cmd = resolve_direct_java_command([str(d2j_bat), "in.apk", "-o", "out.jar", "--force"])
    assert "com.googlecode.dex2jar.tools.Dex2jarCmd" in d2j_cmd
    assert str(d2j_lib / "dex-tools.jar") in d2j_cmd[d2j_cmd.index("-cp") + 1]
    assert d2j_cmd[-4:] == ["in.apk", "-o", "out.jar", "--force"]

    signer_bat = tmp_path / "apksigner.bat"
    signer_jar = tmp_path / "apksigner.jar"
    signer_bat.write_text("@echo off\r\n", encoding="utf-8")
    signer_jar.write_bytes(b"jar")
    signer_cmd = resolve_direct_java_command(
        [str(signer_bat), "sign", "--out", r"C:\signed out\app.apk"]
    )
    assert signer_cmd[:3] == [r"C:\Java\bin\java.exe", "-jar", str(signer_jar)]
    assert signer_cmd[3:] == ["sign", "--out", r"C:\signed out\app.apk"]


def test_inner_timeouts_match_tool_budgets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []

    def fake(cmd, **kwargs):
        seen.append(kwargs.get("timeout"))
        return ToolResult(success=True, exit_code=0, stdout="", stderr="", command="x")

    monkeypatch.setattr("apk_agent.tools.apktool.run_tool_command", fake)
    apktool_decompile("apktool", tmp_path / "a.apk", tmp_path / "decoded")
    assert seen[-1] == 3600
    apktool_build("apktool", tmp_path / "decoded", tmp_path / "out.apk")
    assert seen[-1] == 3600

    monkeypatch.setattr("apk_agent.tools.jadx.run_tool_command", fake)
    jadx_decompile("jadx", tmp_path / "a.apk", tmp_path / "java")
    assert seen[-1] == 3000

    monkeypatch.setattr("apk_agent.tools.dex2jar.run_tool_command", fake)
    dex2jar_convert("d2j-dex2jar", tmp_path / "a.apk", tmp_path / "classes.jar")
    assert seen[-1] == 3000


def test_apktool_build_retry_uses_same_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []

    def fake(cmd, **kwargs):
        seen.append(kwargs.get("timeout"))
        if len(seen) == 1:
            return ToolResult(
                success=False,
                exit_code=1,
                stdout="",
                stderr="resource is private",
                command="apktool",
            )
        return ToolResult(success=True, exit_code=0, stdout="built", stderr="", command="apktool")

    monkeypatch.setattr("apk_agent.tools.apktool.run_tool_command", fake)
    result = apktool_build("apktool", tmp_path / "decoded", tmp_path / "out.apk")
    assert result.success is True
    assert seen == [3600, 3600]


def test_keytool_uses_run_tool_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    keystore = tmp_path / "debug.keystore"
    keystore.write_bytes(b"keystore")
    seen: list[tuple[list[str], dict]] = []

    def fake(cmd, **kwargs):
        seen.append((list(cmd), kwargs))
        return ToolResult(
            success=False,
            exit_code=1,
            stdout="",
            stderr="bad keystore",
            command="keytool",
        )

    monkeypatch.setattr("apk_agent.tools.signer.run_tool_command", fake)
    ok, details = _validate_keystore(keystore)
    assert ok is False
    assert "bad keystore" in details
    assert seen[0][0][0] == "keytool"
    assert "-list" in seen[0][0]
    assert seen[0][1]["timeout"] == 30
    assert _run_keytool(["keytool", "-list"], timeout=15).exit_code == 1
