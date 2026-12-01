"""WS7: cache fingerprints, invalidation, and atomic persistence."""

from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from apk_agent.agent import tools_def
from apk_agent.agent.execution_context import clear_runtime_slots, set_runtime_slot
from apk_agent.tools.advanced_search import clear_smart_search_cache, smart_search
from apk_agent.tools.code_graph import load_graph, save_graph
from apk_agent.tools.evidence import load_evidence, save_evidence
from apk_agent.tools.index_cache import (
    atomic_write_text,
    clear_smali_tree_fingerprint_cache,
    save_index,
    search_roots_fingerprint,
    smali_tree_fingerprint,
)
from apk_agent.tools.semantic_cache import _SLOT_ENTRY_CAP, _cache_put, get_cached_architecture_context
from apk_agent.tools.smali_ir import build_index
from apk_agent.workspace import Project


def _project(tmp_path: Path) -> Project:
    root = tmp_path / "proj"
    smali = root / "decompiled" / "apktool" / "smali" / "com" / "example"
    smali.mkdir(parents=True)
    (root / "outputs").mkdir(parents=True)
    (root / "patches" / "applied" / "backup").mkdir(parents=True)
    (root / "patches" / "applied" / "diffs").mkdir(parents=True)
    (root / "decompiled" / "jadx_src").mkdir(parents=True)
    return Project(id="ws7", apk_name="ws7.apk", created_at="2026-01-01T00:00:00Z", workspace_path=str(root))


def _write_smali(project: Project) -> Path:
    caller = project.apktool_dir / "smali" / "com" / "example" / "Caller.smali"
    gate = project.apktool_dir / "smali" / "com" / "example" / "Gate.smali"
    gate.write_text(
        ".class public Lcom/example/Gate;\n"
        ".super Ljava/lang/Object;\n"
        ".method public isPremium()Z\n"
        "    .locals 1\n"
        "    const/4 v0, 0x0\n"
        "    return v0\n"
        ".end method\n",
        encoding="utf-8",
    )
    caller.write_text(
        ".class public Lcom/example/Caller;\n"
        ".super Ljava/lang/Object;\n"
        ".method public run()V\n"
        "    .locals 1\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    return caller


def _tool_json(tool, payload: dict) -> dict:
    raw = tool.invoke(payload)
    return json.loads(raw)


def test_patch_updates_graph_callers_and_unified_scan(tmp_path: Path) -> None:
    project = _project(tmp_path)
    caller = _write_smali(project)
    tools_def.set_tool_context(None, project)

    before_calls = _tool_json(tools_def.graph_callers, {"method_name": "isPremium", "depth": 2})
    before_scan = _tool_json(tools_def.unified_scan, {})
    assert before_calls["success"] is True
    assert before_calls.get("total_callers", 0) == 0
    assert "http://evil.example/secret" not in json.dumps(before_scan)

    plan = json.dumps({
        "target_file": "smali/com/example/Caller.smali",
        "description": "record a cleartext call",
        "steps": [{
            "operation": "replace_line",
            "match_pattern": "return-void",
            "replacement": (
                'invoke-virtual {p0}, Lcom/example/Gate;->isPremium()Z\n'
                '    const-string v0, "http://evil.example/secret"\n'
                "    return-void"
            ),
            "is_regex": False,
        }],
    })
    patched = _tool_json(tools_def.apply_smali_patch, {"patch_plan_json": plan})
    assert patched["success"] is True, patched
    assert "isPremium" in caller.read_text(encoding="utf-8")

    after_calls = _tool_json(tools_def.graph_callers, {"method_name": "isPremium", "depth": 2})
    after_scan = _tool_json(tools_def.unified_scan, {})
    assert after_calls["success"] is True
    assert after_calls.get("total_callers", 0) >= 1
    assert "Caller" in json.dumps(after_calls)
    assert "SSL-004" in json.dumps(after_scan) or "http://evil.example/secret" in json.dumps(after_scan)


def test_corrupted_graph_pickle_rebuilds(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _write_smali(project)
    tools_def.set_tool_context(None, project)

    first = _tool_json(tools_def.graph_callers, {"method_name": "isPremium", "depth": 1})
    assert first["success"] is True
    graph_path = project.outputs_dir / "call_graph.pickle"
    assert graph_path.is_file()
    graph_path.write_bytes(b"not-a-pickle")
    clear_runtime_slots("code_graph")

    rebuilt = _tool_json(tools_def.graph_callers, {"method_name": "isPremium", "depth": 1})
    assert rebuilt["success"] is True
    assert rebuilt.get("found") is True


def test_failed_tool_result_is_not_cached() -> None:
    tools_def.set_tool_context(None, None)
    calls = {"n": 0}

    def _fail() -> str:
        calls["n"] += 1
        return json.dumps({"success": False, "error": "nope"})

    first = tools_def._safe_call(_fail, "graph_stats", _cache_hint="fail")
    second = tools_def._safe_call(_fail, "graph_stats", _cache_hint="fail")
    assert json.loads(first)["success"] is False
    assert calls["n"] == 2
    assert first == second

    def _ok() -> str:
        calls["ok"] = calls.get("ok", 0) + 1
        return json.dumps({"success": True, "n": calls["ok"]})

    cached = tools_def._safe_call(_ok, "graph_stats", _cache_hint="ok")
    again = tools_def._safe_call(_ok, "graph_stats", _cache_hint="ok")
    assert calls["ok"] == 1
    assert cached == again


def test_long_cache_hints_are_hashed_and_lru_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    tools_def.set_tool_context(None, None)
    calls = {"n": 0}

    def _ok() -> str:
        calls["n"] += 1
        return json.dumps({"success": True, "n": calls["n"]})

    hint_a = ("A" * 400) + "one"
    hint_b = ("A" * 400) + "two"
    tools_def._safe_call(_ok, "scan_vulnerabilities", _cache_hint=hint_a)
    tools_def._safe_call(_ok, "scan_vulnerabilities", _cache_hint=hint_b)
    assert calls["n"] == 2

    monkeypatch.setattr(tools_def, "_TOOL_CACHE_MAX_ENTRIES", 2)
    monkeypatch.setattr(tools_def, "_TOOL_CACHE_MAX_BYTES", 50 * 1024 * 1024)
    tools_def._tool_cache.clear()
    for index in range(3):
        tools_def._safe_call(
            lambda index=index: json.dumps({"success": True, "i": index}),
            "scan_vulnerabilities",
            _cache_hint=f"slot-{index}",
        )
    assert len(tools_def._tool_cache) <= 2


def test_failed_graph_is_not_persisted_over_previous(tmp_path: Path) -> None:
    import networkx as nx

    path = tmp_path / "call_graph.pickle"
    good = nx.DiGraph()
    good.add_node("KeepMe", type="method")
    saved = save_graph(good, path)
    assert saved["success"] is True

    bad = nx.DiGraph()
    bad.add_node("DropMe", type="method")
    bad.graph["failed_files"] = 2
    refused = save_graph(bad, path)
    assert refused["success"] is False
    assert refused["kept_previous"] is True
    loaded = load_graph(path)
    assert loaded is not None
    assert "KeepMe" in loaded
    assert "DropMe" not in loaded


def test_corrupted_load_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "call_graph.pickle"
    path.write_bytes(b"\x80garbage")
    assert load_graph(path) is None


def test_atomic_write_retries_sharing_violation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "session.json"
    target.write_text("old", encoding="utf-8")
    calls = {"n": 0}
    real_replace = os.replace

    def _flaky(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            err = OSError("locked")
            err.winerror = 32
            raise err
        return real_replace(src, dst)

    monkeypatch.setattr("apk_agent.tools.index_cache.os.replace", _flaky)
    monkeypatch.setattr("apk_agent.tools.index_cache.time.sleep", lambda _seconds: None)
    atomic_write_text(target, "new")
    assert target.read_text(encoding="utf-8") == "new"
    assert calls["n"] == 3


def test_code_index_with_failed_files_keeps_previous(tmp_path: Path) -> None:
    path = tmp_path / "code_index.json"
    good = {
        "version": 2,
        "fingerprint": "abc",
        "classes": {"LKeep;": {}},
        "stats": {
            "total_classes": 1,
            "total_methods": 1,
            "total_packages": 1,
            "total_unique_strings": 0,
            "failed_or_skipped_files": 0,
        },
    }
    assert save_index(good, path)["success"] is True
    bad = {
        "version": 2,
        "classes": {},
        "stats": {
            "total_classes": 0,
            "total_methods": 0,
            "total_packages": 0,
            "total_unique_strings": 0,
            "failed_or_skipped_files": 3,
        },
    }
    refused = save_index(bad, path)
    assert refused["success"] is False
    assert refused["kept_previous"] is True
    assert json.loads(path.read_text(encoding="utf-8"))["classes"] == {"LKeep;": {}}


def test_smart_search_cache_respects_limits_and_fingerprint(tmp_path: Path) -> None:
    clear_smart_search_cache()
    clear_smali_tree_fingerprint_cache()
    app = tmp_path / "smali" / "com" / "example"
    sdk = tmp_path / "smali" / "com" / "google" / "android" / "gms"
    app.mkdir(parents=True)
    sdk.mkdir(parents=True)
    (app / "App.smali").write_text('const-string v0, "NEEDLE"\n', encoding="utf-8")
    (sdk / "Sdk.smali").write_text('const-string v0, "NEEDLE"\n', encoding="utf-8")
    (app / "Other.smali").write_text('const-string v0, "NEEDLE"\n', encoding="utf-8")

    narrow = smart_search("NEEDLE", [tmp_path], max_results=1, exclude_packages=True)
    wide = smart_search("NEEDLE", [tmp_path], max_results=5, exclude_packages=True)
    assert wide.get("cached") is not True
    assert wide["total_matches"] > narrow["total_matches"]

    (sdk / "Sdk.smali").write_text('const-string v0, "SDK_ONLY_TOKEN"\n', encoding="utf-8")
    clear_smali_tree_fingerprint_cache()
    excluded = smart_search("SDK_ONLY_TOKEN", [tmp_path], max_results=5, exclude_packages=True)
    included = smart_search("SDK_ONLY_TOKEN", [tmp_path], max_results=5, exclude_packages=False)
    assert excluded["total_matches"] == 0
    assert included.get("cached") is not True
    assert included["total_matches"] >= 1

    (app / "Fresh.smali").write_text("no token yet\n", encoding="utf-8")
    clear_smali_tree_fingerprint_cache()
    missing = smart_search("FRESH_TOKEN", [tmp_path], max_results=5, exclude_packages=False)
    assert missing["total_matches"] == 0
    assert smart_search("FRESH_TOKEN", [tmp_path], max_results=5, exclude_packages=False).get("cached") is True
    (app / "Fresh.smali").write_text('const-string v0, "FRESH_TOKEN"\n', encoding="utf-8")
    future = time.time() + 30
    os.utime(tmp_path, (future, future))
    clear_smali_tree_fingerprint_cache()
    fresh = smart_search("FRESH_TOKEN", [tmp_path], max_results=5, exclude_packages=False)
    assert fresh.get("cached") is not True
    assert fresh["total_matches"] >= 1
    assert search_roots_fingerprint([tmp_path])


def test_semantic_cache_caps_slots_and_returns_set_copies(tmp_path: Path) -> None:
    cache: dict = {}
    for index in range(_SLOT_ENTRY_CAP + 3):
        _cache_put(cache, (index,), index)
    assert len(cache) == _SLOT_ENTRY_CAP
    assert 0 not in [key[0] for key in cache]

    project = _project(tmp_path)
    _write_smali(project)
    index = build_index([project.apktool_dir / "smali"], pool="thread")
    index.fingerprint = smali_tree_fingerprint(project.apktool_dir)
    first = get_cached_architecture_context(index, focus_terms={"premium"})
    first["role_classes"]["entry_points"].add("Lcom/example/Mutated;")
    second = get_cached_architecture_context(index, focus_terms={"premium"})
    assert "Lcom/example/Mutated;" not in second["role_classes"]["entry_points"]


def test_knowledge_pack_rebuilds_when_focus_hint_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    _write_smali(project)
    tools_def.set_tool_context(None, project)
    fingerprint = smali_tree_fingerprint(project.apktool_dir)
    set_runtime_slot("smali_index", type("Idx", (), {"fingerprint": fingerprint, "classes": {}, "methods": {}})())
    set_runtime_slot("app_knowledge_pack", {"fingerprint": fingerprint, "focus_hint": "alpha", "marker": 1})
    calls = {"n": 0}

    def _fake_build(_index, **kwargs):
        calls["n"] += 1
        return {"focus_hint": kwargs.get("focus_hint", ""), "marker": 2}

    monkeypatch.setattr("apk_agent.tools.app_knowledge.build_app_knowledge_pack", _fake_build)
    rebuilt = tools_def._ensure_app_knowledge_pack(focus_hint="beta")
    assert calls["n"] == 1
    assert rebuilt["focus_hint"] == "beta"
    assert rebuilt["fingerprint"] == fingerprint
    again = tools_def._ensure_app_knowledge_pack(focus_hint="beta")
    assert calls["n"] == 1
    assert again["marker"] == 2


def test_evidence_appends_do_not_tear(tmp_path: Path) -> None:
    def _write(index: int) -> None:
        save_evidence(tmp_path, "misc", f"title-{index}", "detail " * 40, file_path=f"f{index}.smali")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_write, range(40)))

    loaded = load_evidence(tmp_path)
    assert loaded["count"] == 40
