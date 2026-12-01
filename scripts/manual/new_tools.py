"""Quick test of the 3 new targeted analysis tools."""
from apk_agent.tools.targeted_analysis import (
    search_network_interceptors,
    search_native_bridges,
    search_dynamic_loading,
)
from pathlib import Path

jadx = Path(r"ptoject test/workspace/f6f7188f81f1/decompiled/jadx_src")
apktool = Path(r"ptoject test/workspace/f6f7188f81f1/decompiled/apktool")

# Also test interceptors on smali (apktool) side
print("=== search_network_interceptors (apktool/smali) ===")
r0 = search_network_interceptors(apktool, max_results=10)
print(f"  Files searched: {r0['files_searched']}")
print(f"  Interceptors found: {len(r0.get('interceptor_files', []))}")
print(f"  All network hits: {len(r0.get('all_network_hits', []))}")
for f in r0.get("all_network_hits", [])[:5]:
    print(f"    -> {f['file']}: {list(f['hits'].keys())}")
print()

if jadx.is_dir():
    print("=== search_network_interceptors (jadx) ===")
    r = search_network_interceptors(jadx, max_results=5)
    print(f"  Files searched: {r['files_searched']}")
    print(f"  Interceptors found: {len(r.get('interceptor_files', []))}")
    print(f"  Crypto in network: {len(r.get('crypto_in_network_layer', []))}")
    for f in r.get("interceptor_files", [])[:3]:
        print(f"    -> {f['file']}: {f['patterns_found']}")
else:
    print(f"JADX dir not found: {jadx}")

if apktool.is_dir():
    print("\n=== search_native_bridges (apktool) ===")
    r2 = search_native_bridges(apktool, max_results=5)
    print(f"  Files searched: {r2['files_searched']}")
    print(f"  Native bridges: {len(r2.get('native_bridges', []))}")
    print(f"  SO libraries: {len(r2.get('so_libraries', []))}")
    for f in r2.get("native_bridges", [])[:3]:
        print(f"    -> {f['file']}: crypto={f['has_crypto_keywords']}, json={f['has_json_keywords']}")
    for s in r2.get("so_libraries", [])[:5]:
        print(f"    .so: {s['file']} ({s['arch']}, {s['size_kb']}KB)")

    print("\n=== search_dynamic_loading (apktool) ===")
    r3 = search_dynamic_loading(apktool, max_results=5)
    print(f"  Files searched: {r3['files_searched']}")
    print(f"  Dynamic loading files: {len(r3.get('dynamic_loading', []))}")
    print(f"  Hidden DEX: {r3.get('hidden_dex_in_assets', [])}")
    for f in r3.get("dynamic_loading", [])[:3]:
        print(f"    -> {f['file']}: {f['patterns_found']}")
else:
    print(f"Apktool dir not found: {apktool}")
