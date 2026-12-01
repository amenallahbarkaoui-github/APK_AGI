"""Code Graph — NetworkX-based call graph for APK analysis.

Builds a persistent directed graph of every class → method → call relationship
from the smali bytecode. Once built (after decompilation), queries are instant
instead of re-scanning thousands of files each time.

Graph storage: {project.outputs_dir}/call_graph.pickle
Index storage:  {project.outputs_dir}/code_index.json

Node types:
  - class:  Lcom/example/Foo;
  - method: Lcom/example/Foo;->bar

Edge types:
  - "calls":    method A → method B  (A invokes B)
  - "contains": class → method       (class owns the method)
  - "extends":  class → super_class  (inheritance)
  - "implements": class → interface  (interface impl)
"""

from __future__ import annotations

import json
import logging
import multiprocessing
import os
import pickle
import re
import time
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from pathlib import Path

from apk_agent.parallelism import recommended_file_scan_workers
from apk_agent.progress import ToolCancelled, check_cancelled
from apk_agent.tools.index_cache import atomic_replace

_log = logging.getLogger(__name__)
_POOL_CHUNK = 200
_POOL_STALL_SEC = 180

try:
    import networkx as nx
except ImportError:
    nx = None  # Will check at runtime

# ---------------------------------------------------------------------------
# Regex patterns for smali parsing
# ---------------------------------------------------------------------------
_RE_CLASS = re.compile(r"^\.class\s+.*\s+(L[\w/$]+;)", re.MULTILINE)
_RE_SUPER = re.compile(r"^\.super\s+(L[\w/$]+;)", re.MULTILINE)
_RE_INTERFACE = re.compile(r"^\.implements\s+(L[\w/$]+;)", re.MULTILINE)
_RE_METHOD_START = re.compile(
    r"^\.method\s+(.*?)([\w<>$]+)\((.*?)\)(.*?)$", re.MULTILINE
)
_RE_INVOKE = re.compile(r"(L[\w/$]+;)->([\w<>$]+)\(")
_RE_FIELD = re.compile(r"^\.field\s+(.*)", re.MULTILINE)
_RE_STRING = re.compile(r'const-string(?:/jumbo)?\s+\w+,\s*"(.*?)"')


def _ensure_networkx():
    if nx is None:
        raise ImportError(
            "networkx is required for code graph features. "
            "Install it: pip install networkx"
        )


# ---------------------------------------------------------------------------
# Build graph from smali directories
# ---------------------------------------------------------------------------

def _parse_graph_chunk(tasks: list[tuple[str, str]]) -> list:
    parsed = []
    for fpath, base in tasks:
        check_cancelled()
        try:
            parsed.append(_parse_smali_to_data(Path(fpath), Path(base)))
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


def _parse_graph_pool(file_tasks: list[tuple[str, str]], progress_callback, *, kind: str):
    _ensure_networkx()
    graph = nx.DiGraph()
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
    done = 0
    failed = 0
    skipped = 0

    def _submit_more() -> None:
        while len(pending) < max_in_flight:
            try:
                chunk = next(chunk_iter)
            except StopIteration:
                return
            pending[executor.submit(_parse_graph_chunk, chunk)] = chunk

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
                    raise TypeError("graph parse result is not a picklable list")
                for item in payload:
                    done += 1
                    if item:
                        nodes, edges, class_attrs = item
                        for node_id, attrs in nodes:
                            graph.add_node(node_id, **attrs)
                        for src, dst, attrs in edges:
                            graph.add_edge(src, dst, **attrs)
                        for node_id, key, val in class_attrs:
                            if node_id in graph.nodes:
                                graph.nodes[node_id][key] = val
                if progress_callback and done % 50 == 0:
                    progress_callback(done / max(total_files, 1) * 100, f"Building graph: {done}/{total_files} files")
            _submit_more()
    except ToolCancelled:
        _shutdown_executor(executor, kill_processes=kill_processes)
        raise
    except Exception:
        _shutdown_executor(executor, kill_processes=kill_processes)
        raise
    else:
        _shutdown_executor(executor, kill_processes=bool(pending))

    graph.graph["total_files"] = total_files
    graph.graph["failed_files"] = failed
    graph.graph["skipped_files"] = skipped
    graph.graph["total_classes"] = sum(1 for _, data in graph.nodes(data=True) if data.get("type") == "class")
    graph.graph["total_methods"] = sum(1 for _, data in graph.nodes(data=True) if data.get("type") == "method")
    graph.graph["total_edges"] = graph.number_of_edges()
    graph.graph["built_at"] = time.time()
    if progress_callback:
        progress_callback(100, f"Graph built: {graph.graph['total_classes']} classes")
    return graph


def build_code_graph(
    smali_dirs: list[Path],
    progress_callback=None,
    *,
    pool: str = "process",
) -> "nx.DiGraph":
    """Parse all smali files and build a full code graph.

    Uses ThreadPoolExecutor for parallel file I/O and parsing (8 workers).
    File parsing produces node/edge lists that are merged into the graph
    under a lock to maintain thread safety.

    Args:
        smali_dirs: List of smali directories (smali/, smali_classes2/, etc.)
        progress_callback: Optional fn(percent, message) for progress updates.

    Returns:
        NetworkX DiGraph with class and method nodes + call edges.
    """
    _ensure_networkx()
    smali_dirs = [Path(sd) for sd in smali_dirs]
    file_tasks: list[tuple[str, str]] = []
    for sd in smali_dirs:
        if not sd.is_dir():
            continue
        for root, _dirs, files in os.walk(sd):
            check_cancelled()
            for fname in files:
                if fname.endswith(".smali"):
                    file_tasks.append((str(Path(root) / fname), str(sd)))

    if not file_tasks:
        return nx.DiGraph()

    if pool != "thread":
        try:
            return _parse_graph_pool(file_tasks, progress_callback, kind="process")
        except ToolCancelled:
            raise
        except Exception:
            _log.debug("process pool graph parse failed; using threads", exc_info=True)
    return _parse_graph_pool(file_tasks, progress_callback, kind="thread")


def _parse_smali_to_data(
    fpath: Path, base_dir: Path
) -> tuple[list, list, list] | None:
    """Parse a single smali file and return raw node/edge data (thread-safe).

    Returns:
        (nodes, edges, class_attrs) or None if unparseable.
        nodes: list of (node_id, attrs_dict)
        edges: list of (src, dst, attrs_dict)
        class_attrs: list of (node_id, key, value)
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

    nodes: list[tuple[str, dict]] = []
    edges: list[tuple[str, str, dict]] = []
    class_attrs: list[tuple[str, str, object]] = []

    # Class node
    nodes.append((class_name, {"type": "class", "file": rel_path}))

    # Inheritance
    super_match = _RE_SUPER.search(text)
    if super_match:
        super_class = super_match.group(1)
        edges.append((class_name, super_class, {"relation": "extends"}))

    # Interfaces
    for iface_match in _RE_INTERFACE.finditer(text):
        iface = iface_match.group(1)
        edges.append((class_name, iface, {"relation": "implements"}))

    # Parse methods and calls
    lines = text.splitlines()
    current_method = None
    current_method_full = None

    for i, line in enumerate(lines):
        stripped = line.strip()

        if stripped.startswith(".method"):
            m = re.search(r"([\w<>$]+)\(", stripped)
            if m:
                current_method = m.group(1)
                current_method_full = f"{class_name}->{current_method}"
                method_access = stripped.split(current_method)[0].replace(".method", "").strip()
                nodes.append((
                    current_method_full,
                    {
                        "type": "method",
                        "access": method_access,
                        "file": rel_path,
                        "line": i + 1,
                        "class_name": class_name,
                        "short_name": current_method,
                    },
                ))
                edges.append((class_name, current_method_full, {"relation": "contains"}))

        elif stripped == ".end method":
            current_method = None
            current_method_full = None

        elif stripped.startswith("invoke-") and current_method_full:
            m = _RE_INVOKE.search(stripped)
            if m:
                callee_class = m.group(1)
                callee_method = m.group(2)
                callee_full = f"{callee_class}->{callee_method}"
                nodes.append((callee_full, {"type": "method", "class_name": callee_class, "short_name": callee_method}))
                nodes.append((callee_class, {"type": "class"}))
                edges.append((current_method_full, callee_full, {"relation": "calls", "file": rel_path, "line": i + 1}))

    # String constants
    strings = _RE_STRING.findall(text)[:50]
    if strings:
        class_attrs.append((class_name, "strings", strings))

    # Fields
    fields = _RE_FIELD.findall(text)[:30]
    if fields:
        class_attrs.append((class_name, "fields", [f.strip()[:100] for f in fields]))

    return nodes, edges, class_attrs


# ---------------------------------------------------------------------------
# Persistence — save / load graph
# ---------------------------------------------------------------------------

def _graph_problem_count(G: "nx.DiGraph", key: str) -> int:
    meta = getattr(G, "graph", None) or {}
    try:
        return int(meta.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def save_graph(G: "nx.DiGraph", output_path: Path) -> dict:
    """Save graph to pickle file. Returns stats."""
    _ensure_networkx()
    output_path = Path(output_path)
    failed = _graph_problem_count(G, "failed_files")
    skipped = _graph_problem_count(G, "skipped_files")
    if failed > 0 or skipped > 0:
        return {
            "success": False,
            "kept_previous": output_path.is_file(),
            "path": str(output_path),
            "error": "Refusing to persist a code graph built with failed files.",
            "failed_files": failed,
            "skipped_files": skipped,
            "nodes": G.number_of_nodes(),
            "edges": G.number_of_edges(),
            "classes": G.graph.get("total_classes", 0),
            "methods": G.graph.get("total_methods", 0),
        }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "wb") as f:
            pickle.dump(G, f, protocol=pickle.HIGHEST_PROTOCOL)
        atomic_replace(tmp, output_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    size_kb = output_path.stat().st_size / 1024
    return {
        "success": True,
        "path": str(output_path),
        "size_kb": round(size_kb, 1),
        "nodes": G.number_of_nodes(),
        "edges": G.number_of_edges(),
        "classes": G.graph.get("total_classes", 0),
        "methods": G.graph.get("total_methods", 0),
    }


def load_graph(graph_path: Path) -> "nx.DiGraph | None":
    """Load graph from pickle. Returns None if missing or unreadable."""
    _ensure_networkx()
    if not graph_path.is_file():
        return None
    try:
        with open(graph_path, "rb") as f:
            loaded = pickle.load(f)
        if loaded is None or not hasattr(loaded, "number_of_nodes"):
            return None
        return loaded
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Query functions — these are what the agent tools call
# ---------------------------------------------------------------------------

def query_callers(G: "nx.DiGraph", method_name: str, depth: int = 3) -> dict:
    """Find all callers of a method (reverse call chain).

    Handles virtual dispatch: if a parent class defines the method,
    also finds callers of override methods in subclasses (and vice versa).
    """
    _ensure_networkx()

    # Find matching nodes (partial match)
    targets = [
        n for n, d in G.nodes(data=True)
        if d.get("type") == "method" and method_name in n
    ]

    if not targets:
        return {
            "success": True,
            "method": method_name,
            "found": False,
            "hint": "Method not in graph. Try a different name or rebuild the graph.",
        }

    # Virtual dispatch: expand targets to include overrides in subclasses
    # If target is Lcom/Parent;->isVip, also add Lcom/Child;->isVip
    expanded_targets = set(targets[:5])
    for target in list(expanded_targets):
        if "->" in target:
            short_name = target.split("->")[1]
            class_name = target.split("->")[0]
            # Find subclasses via "extends" edges
            for node in G.nodes():
                if G.nodes.get(node, {}).get("type") == "class":
                    for pred in G.predecessors(node):
                        edge = G.edges.get((pred, node), {})
                        if edge.get("relation") == "extends" and node == class_name:
                            # pred extends class_name — check if pred has same method
                            override_sig = f"{pred}->{short_name}"
                            if override_sig in G.nodes:
                                expanded_targets.add(override_sig)

    all_chains = []
    visited = set()

    for target in list(expanded_targets)[:10]:
        _trace_callers_recursive(G, target, depth, 0, all_chains, visited)

    return {
        "success": True,
        "method": method_name,
        "found": True,
        "matched_nodes": list(expanded_targets)[:10],
        "virtual_dispatch": len(expanded_targets) > len(targets[:5]),
        "total_callers": len(all_chains),
        "call_chains": all_chains[:100],
    }


def _trace_callers_recursive(G, node, max_depth, current_depth, results, visited):
    """Recursively find callers via incoming 'calls' edges."""
    if current_depth >= max_depth or node in visited:
        return
    visited.add(node)

    for pred in G.predecessors(node):
        edge_data = G.edges[pred, node]
        if edge_data.get("relation") == "calls":
            pred_data = G.nodes.get(pred, {})
            results.append({
                "depth": current_depth,
                "target": node,
                "caller": pred,
                "caller_file": pred_data.get("file", ""),
                "caller_line": edge_data.get("line", 0),
            })
            _trace_callers_recursive(G, pred, max_depth, current_depth + 1, results, visited)


def query_callees(G: "nx.DiGraph", method_name: str, depth: int = 2) -> dict:
    """Find all methods called BY a method (forward call chain)."""
    _ensure_networkx()

    targets = [
        n for n, d in G.nodes(data=True)
        if d.get("type") == "method" and method_name in n
    ]

    if not targets:
        return {"success": True, "method": method_name, "found": False}

    all_callees = []
    visited = set()

    for target in targets[:5]:
        _trace_callees_recursive(G, target, depth, 0, all_callees, visited)

    return {
        "success": True,
        "method": method_name,
        "found": True,
        "matched_nodes": targets[:5],
        "total_callees": len(all_callees),
        "callees": all_callees[:100],
    }


def _trace_callees_recursive(G, node, max_depth, current_depth, results, visited):
    """Recursively find callees via outgoing 'calls' edges."""
    if current_depth >= max_depth or node in visited:
        return
    visited.add(node)

    for succ in G.successors(node):
        edge_data = G.edges[node, succ]
        if edge_data.get("relation") == "calls":
            succ_data = G.nodes.get(succ, {})
            results.append({
                "depth": current_depth,
                "callee": succ,
                "callee_file": succ_data.get("file", ""),
                "callee_class": succ_data.get("class_name", ""),
            })
            _trace_callees_recursive(G, succ, max_depth, current_depth + 1, results, visited)


def query_class_info(G: "nx.DiGraph", class_name: str) -> dict:
    """Get full info about a class — methods, fields, inheritance, callers."""
    _ensure_networkx()

    # Partial match
    matches = [
        n for n, d in G.nodes(data=True)
        if d.get("type") == "class" and class_name in n
    ]

    if not matches:
        return {"success": True, "class": class_name, "found": False}

    results = []
    for cls in matches[:5]:
        data = G.nodes[cls]
        methods = []
        for succ in G.successors(cls):
            edge = G.edges[cls, succ]
            if edge.get("relation") == "contains":
                succ_data = G.nodes.get(succ, {})
                # Count how many call this method
                caller_count = sum(
                    1 for p in G.predecessors(succ)
                    if G.edges[p, succ].get("relation") == "calls"
                )
                methods.append({
                    "name": succ_data.get("short_name", succ),
                    "full_name": succ,
                    "access": succ_data.get("access", ""),
                    "file": succ_data.get("file", ""),
                    "line": succ_data.get("line", 0),
                    "caller_count": caller_count,
                })

        # Get inheritance
        extends = []
        implements = []
        for succ in G.successors(cls):
            edge = G.edges[cls, succ]
            if edge.get("relation") == "extends":
                extends.append(succ)
            elif edge.get("relation") == "implements":
                implements.append(succ)

        # Get subclasses
        subclasses = []
        for pred in G.predecessors(cls):
            edge = G.edges[pred, cls]
            if edge.get("relation") == "extends":
                subclasses.append(pred)

        results.append({
            "class": cls,
            "file": data.get("file", ""),
            "extends": extends,
            "implements": implements,
            "subclasses": subclasses,
            "strings": data.get("strings", [])[:20],
            "fields": data.get("fields", [])[:20],
            "methods": sorted(methods, key=lambda m: -m["caller_count"])[:30],
        })

    return {"success": True, "found": True, "classes": results}


def query_path(G: "nx.DiGraph", source: str, target: str) -> dict:
    """Find the shortest call path between two methods."""
    _ensure_networkx()

    # Find matching nodes
    src_nodes = [n for n in G.nodes if source in n and G.nodes[n].get("type") == "method"]
    tgt_nodes = [n for n in G.nodes if target in n and G.nodes[n].get("type") == "method"]

    if not src_nodes:
        return {"success": True, "found": False, "error": f"Source '{source}' not found"}
    if not tgt_nodes:
        return {"success": True, "found": False, "error": f"Target '{target}' not found"}

    best_path = None
    for s in src_nodes[:3]:
        for t in tgt_nodes[:3]:
            try:
                path = nx.shortest_path(G, s, t)
                if best_path is None or len(path) < len(best_path):
                    best_path = path
            except nx.NetworkXNoPath:
                continue

    if not best_path:
        return {
            "success": True,
            "found": False,
            "error": f"No call path between '{source}' and '{target}'",
        }

    # Build detailed path
    steps = []
    for i, node in enumerate(best_path):
        node_data = G.nodes.get(node, {})
        step = {
            "step": i,
            "node": node,
            "type": node_data.get("type", "unknown"),
            "file": node_data.get("file", ""),
        }
        if i > 0:
            edge = G.edges.get((best_path[i - 1], node), {})
            step["relation"] = edge.get("relation", "unknown")
        steps.append(step)

    return {
        "success": True,
        "found": True,
        "path_length": len(best_path),
        "path": steps,
    }


def get_graph_stats(G: "nx.DiGraph") -> dict:
    """Get summary statistics about the code graph."""
    _ensure_networkx()

    class_count = sum(1 for _, d in G.nodes(data=True) if d.get("type") == "class")
    method_count = sum(1 for _, d in G.nodes(data=True) if d.get("type") == "method")
    call_edges = sum(1 for _, _, d in G.edges(data=True) if d.get("relation") == "calls")
    extends_edges = sum(1 for _, _, d in G.edges(data=True) if d.get("relation") == "extends")
    implements_edges = sum(1 for _, _, d in G.edges(data=True) if d.get("relation") == "implements")

    # Find most-called methods (highest in-degree with 'calls' relation)
    call_in_degree = defaultdict(int)
    for _, target, d in G.edges(data=True):
        if d.get("relation") == "calls":
            call_in_degree[target] += 1

    hotspots = sorted(call_in_degree.items(), key=lambda x: -x[1])[:20]

    return {
        "success": True,
        "total_nodes": G.number_of_nodes(),
        "total_edges": G.number_of_edges(),
        "classes": class_count,
        "methods": method_count,
        "call_edges": call_edges,
        "inheritance_edges": extends_edges,
        "interface_edges": implements_edges,
        "most_called_methods": [
            {"method": m, "call_count": c} for m, c in hotspots
        ],
        "built_at": G.graph.get("built_at", 0),
        "files_parsed": G.graph.get("total_files", 0),
    }


def find_security_methods(G: "nx.DiGraph", progress_callback=None) -> dict:
    """Find methods related to security based on name patterns.

    Returns grouped results: ssl, root_detection, crypto, anti_debug, etc.
    """
    _ensure_networkx()

    patterns = {
        "ssl_pinning": re.compile(
            r"(checkServerTrusted|CertificatePinner|HostnameVerifier|"
            r"X509TrustManager|SSLSocketFactory|PinningTrustManager)",
            re.IGNORECASE,
        ),
        "root_detection": re.compile(
            r"(isRooted|rootCheck|RootBeer|detectRoot|suBinary|"
            r"checkForSu|SafetyNet|PlayIntegrity)",
            re.IGNORECASE,
        ),
        "crypto": re.compile(
            r"(Cipher|SecretKey|AES|encrypt|decrypt|"
            r"MessageDigest|HMAC|KeyGenerator|IvParameterSpec)",
            re.IGNORECASE,
        ),
        "anti_debug": re.compile(
            r"(isDebuggerConnected|ptrace|TracerPid|"
            r"Debug;->|isDebuggable|debugDetect)",
            re.IGNORECASE,
        ),
        "anti_tamper": re.compile(
            r"(getPackageInfo|GET_SIGNATURES|signature|checkSignature|"
            r"PackageManager|verifySignature|integrity)",
            re.IGNORECASE,
        ),
        "dynamic_loading": re.compile(
            r"(DexClassLoader|PathClassLoader|loadClass|"
            r"Class\.forName|InMemoryDex|loadLibrary)",
            re.IGNORECASE,
        ),
        "billing_purchase": re.compile(
            r"(BillingClient|queryPurchases|launchBillingFlow|"
            r"acknowledgePurchase|PurchasesUpdatedListener|"
            r"onPurchasesUpdated|SkuDetails|ProductDetails|"
            r"InAppBillingService|isPurchased|isPremium|"
            r"isSubscribed|getSubscription|verifyPurchase|"
            r"checkLicense|LicenseChecker|allowAccess)",
            re.IGNORECASE,
        ),
    }

    method_nodes = [
        (node, data)
        for node, data in G.nodes(data=True)
        if data.get("type") == "method"
    ]
    total_methods = len(method_nodes)

    if progress_callback:
        progress_callback(5, f"Preparing security scan across {total_methods} methods")

    call_in_degree = defaultdict(int)
    for source, target, edge_data in G.edges(data=True):
        if edge_data.get("relation") == "calls":
            call_in_degree[target] += 1

    if progress_callback:
        progress_callback(18, f"Computed caller counts for {len(call_in_degree)} methods")

    raw_results: dict[str, list[dict]] = defaultdict(list)
    progress_interval = max(1, total_methods // 20) if total_methods else 1

    for idx, (node, data) in enumerate(method_nodes, start=1):
        for category, pattern in patterns.items():
            if not pattern.search(node):
                continue
            raw_results[category].append({
                "method": node,
                "class": data.get("class_name", ""),
                "file": data.get("file", ""),
                "line": data.get("line", 0),
                "caller_count": call_in_degree.get(node, 0),
            })

        if progress_callback and (idx == total_methods or idx % progress_interval == 0):
            pct = 18 + (idx / total_methods * 72 if total_methods else 72)
            hit_count = sum(len(items) for items in raw_results.values())
            progress_callback(
                pct,
                f"Scanning methods: {idx}/{total_methods} | {hit_count} hits in {len(raw_results)} categories",
            )

    if progress_callback:
        progress_callback(94, f"Sorting {sum(len(items) for items in raw_results.values())} security hits")

    results = {
        category: sorted(hits, key=lambda h: -h["caller_count"])
        for category, hits in raw_results.items()
        if hits
    }

    total_hits = sum(len(items) for items in results.values())

    if progress_callback:
        progress_callback(100, f"Security scan complete: {total_hits} hits in {len(results)} categories")

    return {
        "success": True,
        "categories_found": len(results),
        "methods_scanned": total_methods,
        "total_hits": total_hits,
        "methods": results,
    }
