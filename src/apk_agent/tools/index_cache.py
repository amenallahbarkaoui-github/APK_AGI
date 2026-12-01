"""Persistent Index & Cache — survives across agent sessions.

Builds a lightweight index of ALL classes and methods after decompilation,
and caches expensive search/scan results. Eliminates redundant file scans.

Storage:
  {project.outputs_dir}/code_index.json   — class/method metadata index
  {project.outputs_dir}/search_cache.json — cached search results

The index is built ONCE after decompilation. All subsequent queries
(class lookup, method finding, string search) hit the index first.
"""

from __future__ import annotations

import hashlib
import json
import logging
import multiprocessing
import os
import re
import threading
import time
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from pathlib import Path

from apk_agent.parallelism import recommended_file_scan_workers
from apk_agent.progress import ToolCancelled, check_cancelled

_log = logging.getLogger(__name__)
_POOL_CHUNK = 200
_POOL_STALL_SEC = 180
_FINGERPRINT_CACHE: dict[str, tuple[int, str]] = {}
_FINGERPRINT_LOCK = threading.Lock()


def _is_sharing_violation(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and getattr(exc, "winerror", None) == 32


def atomic_replace(src: str | Path, dest: str | Path) -> None:
    """Replace dest with src, retrying Windows sharing violations."""
    source = Path(src)
    target = Path(dest)
    for attempt in range(10):
        try:
            os.replace(source, target)
            return
        except OSError as exc:
            if not _is_sharing_violation(exc) or attempt == 9:
                raise
            time.sleep(0.2)


def atomic_write_bytes(path: str | Path, data: bytes) -> None:
    """Write bytes via a temp file and atomic replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_bytes(data)
        atomic_replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(path: str | Path, text: str, encoding: str = "utf-8") -> None:
    """Write text via a temp file and atomic replace."""
    atomic_write_bytes(path, text.encode(encoding))


def _is_smali_root_name(name: str) -> bool:
    return name == "smali" or name.startswith("smali_")


def clear_smali_tree_fingerprint_cache(apktool_dir: str | Path | None = None) -> None:
    """Drop cached smali fingerprints. Pass no path to clear every entry."""
    with _FINGERPRINT_LOCK:
        if apktool_dir is None:
            _FINGERPRINT_CACHE.clear()
            return
        path = Path(apktool_dir)
        keys = {str(path)}
        try:
            if path.exists():
                keys.add(str(path.resolve()))
        except OSError:
            pass
        for key in keys:
            _FINGERPRINT_CACHE.pop(key, None)


def _directory_mtime_ns(path: Path) -> int:
    try:
        if path.exists():
            return path.stat().st_mtime_ns
    except OSError:
        pass
    return 0


def _fingerprint_key(path: Path) -> str:
    try:
        if path.exists():
            return str(path.resolve())
    except OSError:
        pass
    return str(path)


def smali_tree_fingerprint(apktool_dir: str | Path) -> str:
    """Hash smali paths, sizes, and mtimes. Cached while the directory mtime is unchanged."""
    root = Path(apktool_dir)
    key = _fingerprint_key(root)
    dir_mtime = _directory_mtime_ns(root)
    with _FINGERPRINT_LOCK:
        cached = _FINGERPRINT_CACHE.get(key)
        if cached is not None and cached[0] == dir_mtime:
            return cached[1]

    digest = hashlib.sha1()
    if root.is_dir():
        files: list[Path] = []
        try:
            children = list(root.iterdir())
        except OSError:
            children = []
        smali_dirs = [child for child in children if child.is_dir() and _is_smali_root_name(child.name)]
        for smali_dir in smali_dirs:
            try:
                files.extend(smali_dir.rglob("*.smali"))
            except OSError:
                continue
        for smali_file in sorted(files, key=lambda item: item.as_posix().lower()):
            try:
                stat = smali_file.stat()
                rel = smali_file.relative_to(root).as_posix()
            except OSError:
                continue
            digest.update(rel.encode("utf-8", errors="ignore"))
            digest.update(f":{stat.st_size}:{stat.st_mtime_ns};".encode("utf-8"))
    fingerprint = digest.hexdigest()
    with _FINGERPRINT_LOCK:
        _FINGERPRINT_CACHE[key] = (dir_mtime, fingerprint)
    return fingerprint


def _apktool_root_for(path: Path) -> Path | None:
    current = path if path.is_dir() else path.parent
    for _level in range(8):
        try:
            if current.is_dir() and not _is_smali_root_name(current.name):
                for child in current.iterdir():
                    if child.is_dir() and _is_smali_root_name(child.name):
                        return current
        except OSError:
            pass
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def _direct_tree_fingerprint(root: Path) -> str:
    key = "direct:" + _fingerprint_key(root)
    dir_mtime = _directory_mtime_ns(root)
    with _FINGERPRINT_LOCK:
        cached = _FINGERPRINT_CACHE.get(key)
        if cached is not None and cached[0] == dir_mtime:
            return cached[1]

    digest = hashlib.sha1()
    if root.is_file():
        try:
            stat = root.stat()
            digest.update(f"{root.name}:{stat.st_size}:{stat.st_mtime_ns};".encode("utf-8"))
        except OSError:
            pass
    elif root.is_dir():
        paths: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [name for name in dirnames if name not in {"__pycache__", ".git"}]
            for fname in filenames:
                paths.append(Path(dirpath) / fname)
        for fpath in sorted(paths, key=lambda item: item.as_posix().lower()):
            try:
                stat = fpath.stat()
                rel = fpath.relative_to(root).as_posix()
            except OSError:
                continue
            digest.update(rel.encode("utf-8", errors="ignore"))
            digest.update(f":{stat.st_size}:{stat.st_mtime_ns};".encode("utf-8"))
    fingerprint = digest.hexdigest()
    with _FINGERPRINT_LOCK:
        _FINGERPRINT_CACHE[key] = (dir_mtime, fingerprint)
    return fingerprint


def search_roots_fingerprint(dirs) -> str:
    """Stable fingerprint for the directories a search is about to scan."""
    pieces: list[str] = []
    for raw in dirs or []:
        path = Path(str(raw))
        anchor = path if path.is_dir() else path.parent
        apk_root = _apktool_root_for(anchor)
        if apk_root is not None:
            pieces.append(smali_tree_fingerprint(apk_root))
        else:
            pieces.append(_direct_tree_fingerprint(path))
    return hashlib.sha1("|".join(pieces).encode("utf-8")).hexdigest()

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------
_RE_CLASS = re.compile(r"^\.class\s+.*\s+(L[\w/$]+;)", re.MULTILINE)
_RE_SUPER = re.compile(r"^\.super\s+(L[\w/$]+;)", re.MULTILINE)
_RE_INTERFACE = re.compile(r"^\.implements\s+(L[\w/$]+;)", re.MULTILINE)
_RE_METHOD = re.compile(r"^\.method\s+(.*?)([\w<>$]+)\((.*?)\)(.*?)$", re.MULTILINE)
_RE_STRING = re.compile(r'const-string(?:/jumbo)?\s+\w+,\s*"(.*?)"')
_RE_FIELD = re.compile(r"^\.field\s+(.*)", re.MULTILINE)


# ---------------------------------------------------------------------------
# Build the code index
# ---------------------------------------------------------------------------

def _parse_index_chunk(tasks: list[tuple[str, str]]) -> list:
    parsed = []
    for fpath, base in tasks:
        check_cancelled()
        try:
            parsed.append(_parse_smali_for_index(Path(fpath), Path(base)))
        except ToolCancelled:
            raise
        except Exception:
            parsed.append(None)
    return parsed


def _chunk_tasks(tasks: list[tuple[str, str]], size: int) -> list[list[tuple[str, str]]]:
    step = max(1, size)
    return [tasks[index:index + step] for index in range(0, len(tasks), step)]


def _pool_workers() -> int:
    return max(1, min(recommended_file_scan_workers(), os.cpu_count() or 1))


def _shutdown_executor(executor, *, kill_processes: bool = False) -> None:
    if kill_processes:
        processes = getattr(executor, "_processes", None) or {}
        for proc in list(processes.values()):
            try:
                if proc is not None and proc.is_alive():
                    proc.terminate()
            except Exception:
                pass
    try:
        executor.shutdown(wait=False, cancel_futures=True)
    except TypeError:
        executor.shutdown(wait=False)
    except Exception:
        pass


def _parse_index_pool(file_tasks: list[tuple[str, str]], progress_callback, *, kind: str) -> tuple[dict, int, int, int]:
    index = {
        "version": 2,
        "built_at": time.time(),
        "classes": {},
        "packages": {},
        "strings": {},
        "method_index": {},
        "stats": {},
    }
    total_files = len(file_tasks)
    chunks = _chunk_tasks(file_tasks, _POOL_CHUNK)
    workers = _pool_workers()
    max_in_flight = max(1, workers * 4)
    kill_processes = kind == "process"
    if kind == "process":
        executor = ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("spawn"))
    else:
        executor = ThreadPoolExecutor(max_workers=workers)

    pending: dict = {}
    chunk_iter = iter(chunks)
    files_done = 0
    failed = 0
    skipped = 0
    total_methods = 0

    def _submit_more() -> None:
        while len(pending) < max_in_flight:
            try:
                chunk = next(chunk_iter)
            except StopIteration:
                return
            pending[executor.submit(_parse_index_chunk, chunk)] = chunk

    try:
        _submit_more()
        while pending:
            check_cancelled()
            finished, _not_done = wait(set(pending), timeout=_POOL_STALL_SEC, return_when=FIRST_COMPLETED)
            if not finished:
                skipped = sum(len(chunk) for chunk in pending.values()) + sum(len(chunk) for chunk in chunk_iter)
                _shutdown_executor(executor, kill_processes=kill_processes)
                pending.clear()
                break
            for future in finished:
                chunk = pending.pop(future)
                try:
                    payload = future.result()
                except ToolCancelled:
                    raise
                except Exception:
                    if kind == "process":
                        raise
                    failed += len(chunk)
                    continue
                if not isinstance(payload, list):
                    raise TypeError("index parse result is not a picklable list")
                for data in payload:
                    files_done += 1
                    if not data:
                        continue
                    class_name = data["class_name"]
                    index["classes"][class_name] = data["class_info"]
                    for method_name, full_names in data["method_refs"].items():
                        index["method_index"].setdefault(method_name, []).extend(full_names)
                    for string_value, cls_list in data["string_refs"].items():
                        index["strings"].setdefault(string_value, []).extend(cls_list)
                    index["packages"].setdefault(data["package"], []).append(class_name)
                    total_methods += data["method_count"]
                if progress_callback and files_done % 50 == 0:
                    progress_callback(files_done / max(total_files, 1) * 100, f"Indexing: {files_done}/{total_files}")
            _submit_more()
    except ToolCancelled:
        _shutdown_executor(executor, kill_processes=kill_processes)
        raise
    except Exception:
        _shutdown_executor(executor, kill_processes=kill_processes)
        raise
    else:
        _shutdown_executor(executor, kill_processes=bool(pending))
    return index, files_done, total_methods, failed + skipped


def build_code_index(
    smali_dirs: list[Path],
    jadx_dir: Path | None = None,
    progress_callback=None,
    *,
    pool: str = "process",
) -> dict:
    """Build a comprehensive index of all classes/methods/strings.

    Uses ThreadPoolExecutor for parallel file I/O and parsing (8 workers).
    Each worker produces a partial index that is merged into the main index.

    Args:
        smali_dirs: All smali directories (smali/, smali_classes2/, ...).
        jadx_dir: Optional JADX source dir for Java class cataloging.
        progress_callback: fn(percent, message).

    Returns:
        Index dict ready to be saved as JSON.
    """
    smali_dirs = [Path(sd) for sd in smali_dirs]
    if jadx_dir is not None:
        jadx_dir = Path(jadx_dir)

    file_tasks: list[tuple[str, str]] = []
    for sd in smali_dirs:
        if not sd.is_dir():
            continue
        for root, _, files in os.walk(sd):
            check_cancelled()
            for fname in files:
                if fname.endswith(".smali"):
                    file_tasks.append((str(Path(root) / fname), str(sd)))

    if not file_tasks:
        index, files_done, total_methods, skipped_or_failed = {
            "version": 2,
            "built_at": time.time(),
            "classes": {},
            "packages": {},
            "strings": {},
            "method_index": {},
            "stats": {},
        }, 0, 0, 0
    elif pool != "thread":
        try:
            index, files_done, total_methods, skipped_or_failed = _parse_index_pool(
                file_tasks, progress_callback, kind="process",
            )
        except ToolCancelled:
            raise
        except Exception:
            _log.debug("process pool index parse failed; using threads", exc_info=True)
            index, files_done, total_methods, skipped_or_failed = _parse_index_pool(
                file_tasks, progress_callback, kind="thread",
            )
    else:
        index, files_done, total_methods, skipped_or_failed = _parse_index_pool(
            file_tasks, progress_callback, kind="thread",
        )

    # Also index JADX Java files (just package + class names)
    jadx_classes = 0
    if jadx_dir and jadx_dir.is_dir():
        for root, _, files in os.walk(jadx_dir):
            for fname in files:
                if fname.endswith(".java"):
                    jadx_classes += 1

    # Trim string index to avoid huge files: keep only strings referenced by <=10 classes
    trimmed_strings = {}
    for s, classes in index["strings"].items():
        if len(classes) <= 10:
            trimmed_strings[s] = classes[:5]  # Keep max 5 class refs per string
    index["strings"] = trimmed_strings

    # Trim method index: keep only unique entries up to 10 refs
    for name in list(index["method_index"]):
        refs = index["method_index"][name]
        if len(refs) > 10:
            index["method_index"][name] = refs[:10]

    index["stats"] = {
        "total_smali_files": files_done,
        "total_classes": len(index["classes"]),
        "total_methods": total_methods,
        "total_packages": len(index["packages"]),
        "total_unique_strings": len(index["strings"]),
        "jadx_java_files": jadx_classes,
        "failed_or_skipped_files": skipped_or_failed,
    }

    return index


def _parse_smali_for_index(fpath: Path, base_dir: Path) -> dict | None:
    """Parse a single smali file for indexing (thread-safe, no shared state).

    Returns:
        Dict with class_name, class_info, method_refs, string_refs, package, method_count.
        Or None if the file can't be parsed.
    """
    try:
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None

    rel_path = str(fpath.relative_to(base_dir))
    class_match = _RE_CLASS.search(text)
    if not class_match:
        return None

    class_name = class_match.group(1)
    super_match = _RE_SUPER.search(text)
    super_class = super_match.group(1) if super_match else ""
    interfaces = _RE_INTERFACE.findall(text)

    # Methods
    methods = []
    method_refs: dict[str, list[str]] = {}
    for m in _RE_METHOD.finditer(text):
        access = m.group(1).strip()
        name = m.group(2)
        params = m.group(3)
        ret = m.group(4)
        full_sig = f"{name}({params}){ret}"
        full_name = f"{class_name}->{name}"
        methods.append({
            "name": name,
            "signature": full_sig,
            "access": access,
        })
        method_refs.setdefault(name, []).append(full_name)

    # Strings (max 30 per class)
    string_refs: dict[str, list[str]] = {}
    strings = _RE_STRING.findall(text)[:30]
    for s in strings:
        if len(s) >= 3:
            string_refs.setdefault(s, []).append(class_name)

    # Fields
    fields = [f.strip() for f in _RE_FIELD.findall(text)][:20]

    # Package
    pkg = _class_to_package(class_name)

    class_info = {
        "file": rel_path,
        "super": super_class,
        "interfaces": interfaces,
        "methods": methods,
        "method_count": len(methods),
        "fields": fields[:10],
        "field_count": len(fields),
        "string_count": len(strings),
        "line_count": text.count("\n"),
        "package": pkg,
    }

    return {
        "class_name": class_name,
        "class_info": class_info,
        "method_refs": method_refs,
        "string_refs": string_refs,
        "package": pkg,
        "method_count": len(methods),
    }


def _class_to_package(class_name: str) -> str:
    """Convert Lcom/example/Foo; -> com.example"""
    name = class_name.strip("L;").replace("/", ".")
    parts = name.rsplit(".", 1)
    return parts[0] if len(parts) > 1 else ""


# ---------------------------------------------------------------------------
# Save / Load index
# ---------------------------------------------------------------------------

def _failed_or_skipped_files(index: dict) -> int:
    stats = index.get("stats") or {}
    try:
        return int(stats.get("failed_or_skipped_files") or 0)
    except (TypeError, ValueError):
        return 0


def save_index(index: dict, output_path: Path) -> dict:
    """Save code index to JSON file."""
    output_path = Path(output_path)
    failed = _failed_or_skipped_files(index)
    stats = index.get("stats") or {}
    if failed > 0:
        return {
            "success": False,
            "kept_previous": output_path.is_file(),
            "path": str(output_path),
            "error": "Refusing to persist a code index built with failed files.",
            "failed_or_skipped_files": failed,
            "classes": stats.get("total_classes", 0),
            "methods": stats.get("total_methods", 0),
            "packages": stats.get("total_packages", 0),
            "strings": stats.get("total_unique_strings", 0),
        }
    payload = json.dumps(index, ensure_ascii=False, separators=(",", ":"))
    atomic_write_text(output_path, payload)
    size_kb = output_path.stat().st_size / 1024
    return {
        "success": True,
        "path": str(output_path),
        "size_kb": round(size_kb, 1),
        "classes": index["stats"]["total_classes"],
        "methods": index["stats"]["total_methods"],
        "packages": index["stats"]["total_packages"],
        "strings": index["stats"]["total_unique_strings"],
    }


def load_index(index_path: Path) -> dict | None:
    """Load code index from JSON. Returns None if not found or corrupt."""
    if not index_path.is_file():
        return None
    try:
        with open(index_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


# ---------------------------------------------------------------------------
# Query functions
# ---------------------------------------------------------------------------

def lookup_class(index: dict, query: str) -> dict:
    """Find classes matching a query string (partial match)."""
    query_lower = query.lower()
    matches = []
    for cls, info in index.get("classes", {}).items():
        if query_lower in cls.lower():
            matches.append({
                "class": cls,
                "package": info.get("package", ""),
                "file": info.get("file", ""),
                "super": info.get("super", ""),
                "interfaces": info.get("interfaces", []),
                "method_count": info.get("method_count", 0),
                "line_count": info.get("line_count", 0),
                "methods": [m["name"] for m in info.get("methods", [])][:15],
            })

    matches.sort(key=lambda m: m["method_count"], reverse=True)
    return {
        "success": True,
        "query": query,
        "total_matches": len(matches),
        "classes": matches[:30],
    }


def lookup_method(index: dict, method_name: str) -> dict:
    """Find all classes that contain a method with this name."""
    # First check method_index (exact match)
    exact = index.get("method_index", {}).get(method_name, [])

    # Also do partial match
    partial = []
    method_lower = method_name.lower()
    for name, refs in index.get("method_index", {}).items():
        if method_lower in name.lower() and name != method_name:
            partial.extend(refs)

    all_refs = list(set(exact + partial))[:50]

    # Enrich with class info
    results = []
    for ref in all_refs:
        # ref is like "Lcom/Foo;->bar"
        parts = ref.split("->")
        cls = parts[0] if parts else ""
        cls_info = index.get("classes", {}).get(cls, {})
        results.append({
            "full_name": ref,
            "class": cls,
            "file": cls_info.get("file", ""),
            "package": cls_info.get("package", ""),
        })

    return {
        "success": True,
        "query": method_name,
        "exact_matches": len(exact),
        "total_matches": len(results),
        "methods": results[:30],
    }


def lookup_string(index: dict, query: str) -> dict:
    """Unified index search — searches string constants, method names, class names, and fields.

    Automatically detects query type:
    - Smali references (;-> or L...;) → searches classes + methods
    - Otherwise → searches strings first, then methods + classes if no results
    """
    query_lower = query.lower()
    is_smali_ref = ";->" in query or (query.startswith("L") and ";" in query)

    # --- String constant search ---
    string_matches = []
    if not is_smali_ref:
        for s, classes in index.get("strings", {}).items():
            if query_lower in s.lower():
                string_matches.append({
                    "string": s,
                    "used_by": classes,
                })
        string_matches.sort(key=lambda m: len(m["used_by"]), reverse=True)

    # --- Method reference search ---
    method_matches = []
    # Extract method name from smali references: "Lm0$e;->e" → "e", "m0$e;->g" → "g"
    method_query = query
    class_hint = ""
    if ";->" in query:
        parts = query.split(";->")
        class_hint = parts[0].lstrip("L").replace("/", ".").replace("$", "$")
        method_query = parts[1].split("(")[0] if len(parts) > 1 else ""

    if method_query:
        mq_lower = method_query.lower()
        for name, refs in index.get("method_index", {}).items():
            if mq_lower == name.lower() or (len(mq_lower) > 2 and mq_lower in name.lower()):
                for ref in refs:
                    # If we have a class hint, filter to matching classes
                    if class_hint:
                        ref_class = ref.split(";->")[0].lstrip("L").replace("/", ".")
                        if class_hint.lower() not in ref_class.lower():
                            continue
                    cls = ref.split(";->")[0] + ";" if ";->" in ref else ""
                    cls_info = index.get("classes", {}).get(cls, {})
                    method_matches.append({
                        "full_name": ref,
                        "class": cls,
                        "file": cls_info.get("file", ""),
                        "package": cls_info.get("package", ""),
                    })

    # --- Class name search (for smali-style queries) ---
    class_matches = []
    if is_smali_ref or not string_matches:
        # Clean up query for class matching
        class_query = query.split(";->")[0] if ";->" in query else query
        class_query = class_query.lstrip("L").rstrip(";")
        cq_lower = class_query.lower()
        for cls, info in index.get("classes", {}).items():
            cls_clean = cls.lstrip("L").rstrip(";").lower()
            if cq_lower in cls_clean:
                class_matches.append({
                    "class": cls,
                    "file": info.get("file", ""),
                    "package": info.get("package", ""),
                    "method_count": info.get("method_count", 0),
                    "methods": [m["name"] for m in info.get("methods", [])][:15],
                })

    total = len(string_matches) + len(method_matches) + len(class_matches)
    result: dict = {
        "success": True,
        "query": query,
        "total_matches": total,
    }
    if string_matches:
        result["string_results"] = string_matches[:20]
    if method_matches:
        result["method_results"] = method_matches[:20]
    if class_matches:
        result["class_results"] = class_matches[:20]
    if total == 0:
        result["results"] = []
        result["hint"] = (
            "No matches in the index. Try: "
            "search_in_code for grep-style search, "
            "xref_search for cross-references, "
            "or smart_search for semantic search."
        )
    return result


def lookup_package(index: dict, package_name: str) -> dict:
    """List all classes in a package."""
    pkg_lower = package_name.lower()
    matches = {}
    for pkg, classes in index.get("packages", {}).items():
        if pkg_lower in pkg.lower():
            matches[pkg] = classes[:50]

    return {
        "success": True,
        "query": package_name,
        "packages_found": len(matches),
        "packages": matches,
    }


def get_index_stats(index: dict) -> dict:
    """Get overview stats of the index."""
    return {
        "success": True,
        **index.get("stats", {}),
        "built_at": index.get("built_at", 0),
        "version": index.get("version", 0),
    }


# ---------------------------------------------------------------------------
# Search cache
# ---------------------------------------------------------------------------

class SearchCache:
    """Simple persistent cache for expensive search results."""

    def __init__(self, cache_path: Path):
        self.cache_path = cache_path
        self._cache: dict = {}
        self._load()

    def _load(self):
        if self.cache_path.is_file():
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    self._cache = json.load(f)
            except (json.JSONDecodeError, OSError):
                self._cache = {}

    def _save(self):
        atomic_write_text(
            self.cache_path,
            json.dumps(self._cache, ensure_ascii=False, separators=(",", ":")),
        )

    def _make_key(self, tool_name: str, args: dict) -> str:
        """Create a stable cache key from tool name + args."""
        raw = f"{tool_name}:{json.dumps(args, sort_keys=True)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def get(self, tool_name: str, args: dict) -> str | None:
        """Get cached result. Returns None on miss."""
        key = self._make_key(tool_name, args)
        entry = self._cache.get(key)
        if entry is None:
            return None
        # Check TTL (default 1 hour)
        if time.time() - entry.get("ts", 0) > 3600:
            del self._cache[key]
            return None
        return entry.get("result")

    def put(self, tool_name: str, args: dict, result: str):
        """Store a result in cache."""
        key = self._make_key(tool_name, args)
        self._cache[key] = {
            "tool": tool_name,
            "ts": time.time(),
            "result": result,
        }
        # Keep cache bounded
        if len(self._cache) > 200:
            # Remove oldest entries
            sorted_keys = sorted(
                self._cache.keys(),
                key=lambda k: self._cache[k].get("ts", 0),
            )
            for k in sorted_keys[:50]:
                del self._cache[k]
        self._save()

    def clear(self):
        """Clear the cache."""
        self._cache = {}
        if self.cache_path.is_file():
            self.cache_path.unlink()

    def stats(self) -> dict:
        """Cache statistics."""
        return {
            "entries": len(self._cache),
            "path": str(self.cache_path),
            "size_kb": round(self.cache_path.stat().st_size / 1024, 1) if self.cache_path.is_file() else 0,
        }
