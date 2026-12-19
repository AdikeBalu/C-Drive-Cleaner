"""Two-mode C: drive scanner (Quick Scan & Full C: Drive Scan),
3-tier rule-based safety classifier, snapshot growth tracking,
and Top 50 Largest Files collector.
"""

from __future__ import annotations

import heapq
import json
import os
import shutil
import threading
import time
from typing import Any, Callable

from apps import discover_all_apps_and_folders
from updates import scan_updates_and_installers


REPARSE_POINT_ATTR = 0x400


def get_disk_usage(drive: str = "C:\\") -> dict[str, Any]:
    try:
        usage = shutil.disk_usage(drive)
        used = usage.used
        total = usage.total
        free = usage.free
        pct = round((used / total) * 100, 1) if total > 0 else 0.0
        return {
            "drive": drive,
            "total_bytes": total,
            "used_bytes": used,
            "free_bytes": free,
            "used_percent": pct,
        }
    except OSError:
        return {
            "drive": drive,
            "total_bytes": 0,
            "used_bytes": 0,
            "free_bytes": 0,
            "used_percent": 0.0,
        }


def _expand_norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expandvars(path)))


def classify_path(path: str, rules: dict[str, Any], is_orphan: bool = False) -> tuple[str, str, bool]:
    """Classify a path into ('safe' | 'caution' | 'red', reason, is_dev_cache).
    Unknown / unmatched paths ALWAYS default to 'caution', never 'safe'.
    """
    norm = _expand_norm(path)
    low = norm.lower()
    base = os.path.basename(norm).lower()

    # 1. Protected (Red) check — highest precedence
    for p in rules.get("protected_paths", []):
        prot = _expand_norm(p)
        if norm == prot or norm.startswith(prot.rstrip("\\") + "\\"):
            return ("red", "Protected Windows system or personal folder.", False)

    for kw in rules.get("protected_keywords", []):
        if kw.lower() in low:
            return ("red", f"Matches protected path rule ({kw}).", False)

    # Check if developer cache
    dev_keys = [k.lower() for k in rules.get("dev_cache_keys", [])]
    is_dev_cache = any(k in low for k in dev_keys)

    # 2. Explicit Caution check (overrides generic 'cache' matches for things like Ollama/Playwright/cookies)
    for frag in rules.get("caution_path_fragments", []):
        if frag.lower() in low:
            if "ollama" in frag.lower():
                return (
                    "caution",
                    "LLM model weights (re-downloading takes bandwidth). Move off C: via OLLAMA_MODELS.",
                    is_dev_cache,
                )
            if "playwright" in frag.lower() or "puppeteer" in frag.lower():
                return ("caution", "Downloaded browser drivers; deleting requires re-download.", is_dev_cache)
            if "cookies" in frag.lower() or "sessions" in frag.lower() or "local storage" in frag.lower():
                return ("caution", "Browser cookies or session data (may log you out).", is_dev_cache)
            if "opencode" in frag.lower():
                return ("caution", "Account or configuration files for OpenCode.", is_dev_cache)
            return ("caution", f"Trade-off data ({frag.strip(chr(92))}). Review before cleaning.", is_dev_cache)

    # 3. Explicit Safe path fragments
    for frag in rules.get("safe_path_fragments", []):
        if frag.lower() in low:
            return ("safe", f"Regenerable cache ({frag.strip(chr(92))}).", is_dev_cache)

    # 4. Safe folder names (leaf folder)
    safe_names = {s.lower() for s in rules.get("safe_folder_names", [])}
    if base in safe_names:
        return ("safe", f"Regenerable '{os.path.basename(path)}' folder.", is_dev_cache)

    # 5. Tracked AI/Core apps default rules if not already matched above
    for app in rules.get("tracked_apps", []):
        for ap in app.get("paths", []):
            exp_ap = _expand_norm(ap)
            if norm == exp_ap:
                tier = app.get("default_tier", "caution").lower()
                if tier not in ("safe", "caution", "red"):
                    tier = "caution"
                return (tier, app.get("note", f"Tracked {app.get('name')} folder."), is_dev_cache)

    # 6. Orphaned app folder
    if is_orphan:
        return ("caution", "Possible Leftover (Uninstalled App) — verify before removing.", is_dev_cache)

    # 7. Default: NEVER Safe for unknown folders
    return ("caution", "Unknown folder — defaults to Caution until reviewed.", is_dev_cache)


def _is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & REPARSE_POINT_ATTR)
    except OSError:
        return True


def _measure_dir(
    root: str,
    file_heap: list[tuple[int, str, str]] | None = None,
    heap_limit: int = 50,
    max_entries: int = 120000,
    progress_cb: Callable[[int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[int, int, float, bool]:
    """Safely measure directory size iteratively using os.scandir().
    Returns (total_bytes, file_count, latest_mtime, truncated).
    """
    total = 0
    file_count = 0
    latest_mtime = 0.0
    scanned = 0
    truncated = False
    stack = [root]

    while stack:
        if cancel_event and cancel_event.is_set():
            break
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    scanned += 1
                    if scanned > max_entries:
                        truncated = True
                        return total, file_count, latest_mtime, truncated
                    if progress_cb and scanned % 600 == 0:
                        progress_cb(scanned, curr)
                    try:
                        if _is_reparse_or_symlink(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            sz = st.st_size
                            total += sz
                            file_count += 1
                            if st.st_mtime > latest_mtime:
                                latest_mtime = st.st_mtime
                            if file_heap is not None and sz > 0:
                                if len(file_heap) < heap_limit:
                                    heapq.heappush(file_heap, (sz, entry.path, time.strftime("%Y-%m-%d", time.localtime(st.st_mtime))))
                                elif sz > file_heap[0][0]:
                                    heapq.heapreplace(file_heap, (sz, entry.path, time.strftime("%Y-%m-%d", time.localtime(st.st_mtime))))
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            continue

    return total, file_count, latest_mtime, truncated


def _discover_hot_cache_targets(rules: dict[str, Any], folder_to_app: dict[str, dict[str, Any]]) -> list[tuple[str, str, str]]:
    """Return deduplicated list of (path, category, app_hint) for Quick Scan."""
    env = os.environ
    user = env.get("USERPROFILE", "")
    local_app = env.get("LOCALAPPDATA", "")
    roam_app = env.get("APPDATA", "")
    temp_dir = env.get("TEMP", "")

    targets: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    def _add(p: str, category: str, app_hint: str = "") -> None:
        if not p:
            return
        exp = os.path.expandvars(p)
        if not os.path.isdir(exp):
            return
        norm = os.path.normcase(os.path.abspath(exp))
        if norm in seen:
            return
        seen.add(norm)
        targets.append((os.path.abspath(exp), category, app_hint))

    # 1. Core hot zones
    _add(temp_dir, "System Temp", "Windows Temp")
    if local_app:
        _add(os.path.join(local_app, "Temp"), "System Temp", "Local Temp")
        _add(os.path.join(local_app, "CrashDumps"), "Crash Dumps", "Windows")
    if user:
        _add(os.path.join(user, ".cache"), "User Cache", "User .cache")
        _add(os.path.join(user, ".ollama", "models"), "AI & Core Apps", "Ollama")

    # 2. Tracked AI & Core Apps (plus inspect common cache subfolders inside them)
    common_subcaches = [
        "Cache", "Code Cache", "GPUCache", "DawnCache", "CachedData",
        "logs", "Crashpad", "ShaderCache", "GrShaderCache",
        os.path.join("User Data", "Default", "Cache"),
        os.path.join("User Data", "Default", "Code Cache"),
        os.path.join("User Data", "Default", "GPUCache"),
        os.path.join("User Data", "Default", "Service Worker", "CacheStorage"),
        os.path.join("User Data", "Default", "Cookies"),
    ]
    for app in rules.get("tracked_apps", []):
        aname = app.get("name", "AI App")
        for ap in app.get("paths", []):
            exp = os.path.expandvars(ap)
            if not os.path.isdir(exp):
                continue
            found_sub = False
            for sub in common_subcaches:
                sub_path = os.path.join(exp, sub)
                if os.path.isdir(sub_path):
                    _add(sub_path, "AI & Core Apps", aname)
                    found_sub = True
            if not found_sub:
                _add(exp, "AI & Core Apps", aname)

    # 3. Scan top-level folders in LocalAppData / RoamingAppData for cache subfolders or big folders
    for root_label, root_path in [("LocalAppData", local_app), ("RoamingAppData", roam_app)]:
        if not root_path or not os.path.isdir(root_path):
            continue
        try:
            with os.scandir(root_path) as it:
                for entry in it:
                    try:
                        if not entry.is_dir(follow_symlinks=False) or _is_reparse_or_symlink(entry):
                            continue
                    except OSError:
                        continue
                    low_name = entry.name.lower()
                    if low_name in {"temp", "crashdumps", "packages", "microsoft"}:
                        continue
                    app_info = folder_to_app.get(entry.path.lower(), {})
                    app_name = app_info.get("app_name", entry.name)

                    # Look for known cache subfolders one level down
                    sub_added = False
                    for sub in ("Cache", "Code Cache", "GPUCache", "DawnCache", "CachedData", "logs", "Crashpad", "ShaderCache"):
                        sp = os.path.join(entry.path, sub)
                        if os.path.isdir(sp):
                            _add(sp, root_label, app_name)
                            sub_added = True

                    # Always include top-level folder if orphan or dev cache or not yet covered
                    dev_keys = [k.lower() for k in rules.get("dev_cache_keys", [])]
                    if app_info.get("is_orphan") or any(k in low_name for k in dev_keys) or not sub_added:
                        _add(entry.path, root_label, app_name)
        except OSError:
            continue

    # 4. Protected anchor rows (displayed so Red lock tier is visible & verifiable)
    if user:
        _add(os.path.join(user, ".ssh"), "Protected", "SSH Keys")

    return targets


def _format_top_files(file_heap: list[tuple[int, str, str]], rules: dict[str, Any]) -> list[dict[str, Any]]:
    items = sorted(file_heap, key=lambda x: x[0], reverse=True)
    result: list[dict[str, Any]] = []
    for sz, path, mtime in items:
        tier, reason, is_dev = classify_path(path, rules)
        _, ext = os.path.splitext(path.lower())
        result.append({
            "name": os.path.basename(path),
            "path": path,
            "ext": ext or "(none)",
            "size_bytes": sz,
            "modified": mtime,
            "tier": tier,
            "reason": reason,
            "is_dev_cache": is_dev,
        })
    return result


def compute_growth_deltas(
    entries: list[dict[str, Any]],
    prev_snapshot: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], int, str | None]:
    """Attach delta_bytes vs previous snapshot and compute overall total delta."""
    if not prev_snapshot:
        for e in entries:
            e["delta_bytes"] = 0
            e["is_new"] = False
        return entries, 0, None

    prev_map: dict[str, int] = prev_snapshot.get("path_sizes", {})
    prev_ts = prev_snapshot.get("timestamp")
    total_delta = 0

    for e in entries:
        key = _expand_norm(e["path"])
        if key in prev_map:
            delta = e["size_bytes"] - prev_map[key]
            e["delta_bytes"] = delta
            e["is_new"] = False
            total_delta += delta
        else:
            e["delta_bytes"] = e["size_bytes"]
            e["is_new"] = True
            total_delta += e["size_bytes"]

    return entries, total_delta, prev_ts


def load_json_file(path: str) -> dict[str, Any] | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_json_file(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def run_quick_scan(
    rules: dict[str, Any],
    snapshot_path: str,
    progress_cb: Callable[[int, str, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Fast 2–5 second scan of hot cache zones, AI/core apps, updaters & orphans."""
    t0 = time.time()
    prev_snap = load_json_file(snapshot_path)

    if progress_cb:
        progress_cb(5, "Discovering installed apps (Win32 + Store)...", "")
    app_data = discover_all_apps_and_folders(rules)
    folder_to_app = app_data["folder_to_app"]

    if progress_cb:
        progress_cb(20, "Mapping cache hot zones...", "")
    targets = _discover_hot_cache_targets(rules, folder_to_app)
    total_targets = max(1, len(targets))

    entries: list[dict[str, Any]] = []
    file_heap: list[tuple[int, str, str]] = []
    orphan_min_bytes = int(rules.get("orphan_min_size_mb", 25)) * 1024 * 1024

    ignored_set = {_expand_norm(p) for p in rules.get("ignored_paths", []) if p}
    for idx, (path, category, app_hint) in enumerate(targets):
        if cancel_event and cancel_event.is_set():
            break
        if _expand_norm(path) in ignored_set:
            continue
        pct = 20 + int((idx / total_targets) * 60)
        if progress_cb:
            progress_cb(pct, f"Scanning {app_hint or os.path.basename(path)}...", path)

        size_bytes, file_count, latest_mtime, truncated = _measure_dir(
            path,
            file_heap=file_heap,
            heap_limit=50,
            max_entries=25000,
            cancel_event=cancel_event,
        )

        info = folder_to_app.get(path.lower(), {})
        is_orphan = bool(info.get("is_orphan", False))
        # Skip tiny non-tracked, non-protected empty folders
        tier, reason, is_dev_cache = classify_path(path, rules, is_orphan=is_orphan)
        if size_bytes < 1024 * 512 and tier != "red" and category != "AI & Core Apps":
            continue
        if is_orphan and size_bytes < orphan_min_bytes:
            continue

        entries.append({
            "name": os.path.basename(path) or path,
            "path": path,
            "category": category,
            "app_name": app_hint or info.get("app_name", os.path.basename(path)),
            "tier": tier,
            "reason": reason,
            "size_bytes": size_bytes,
            "file_count": file_count,
            "modified": time.strftime("%Y-%m-%d", time.localtime(latest_mtime)) if latest_mtime else "",
            "is_orphan": is_orphan,
            "is_dev_cache": is_dev_cache,
            "is_ai_core": category == "AI & Core Apps",
            "truncated": truncated,
        })

    entries.sort(key=lambda x: x["size_bytes"], reverse=True)
    entries, total_delta, prev_ts = compute_growth_deltas(entries, prev_snap)

    if progress_cb:
        progress_cb(85, "Checking leftover updaters & stale installers...", "")
    stale_days = int(rules.get("installer_stale_days", 14))
    updates_data = scan_updates_and_installers(stale_days=stale_days)

    elapsed = round(time.time() - t0, 2)
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    disk = get_disk_usage("C:\\")

    safe_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "safe")
    caution_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "caution")
    red_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "red")

    result = {
        "mode": "quick",
        "timestamp": timestamp,
        "elapsed_seconds": elapsed,
        "disk": disk,
        "totals": {
            "entry_count": len(entries),
            "safe_bytes": safe_bytes,
            "caution_bytes": caution_bytes,
            "red_bytes": red_bytes,
            "total_bytes": safe_bytes + caution_bytes + red_bytes,
            "delta_bytes": total_delta,
            "prev_timestamp": prev_ts,
            "orphan_count": sum(1 for e in entries if e["is_orphan"]),
            "dev_cache_bytes": sum(e["size_bytes"] for e in entries if e["is_dev_cache"] and e["tier"] != "red"),
        },
        "entries": entries,
        "updates": updates_data,
        "top_files": _format_top_files(file_heap, rules),
        "apps_summary": {
            "win32_count": app_data["win32_count"],
            "uwp_count": app_data["uwp_count"],
            "total_count": app_data["total_count"],
            "apps": app_data["apps"][:250],
            "orphan_candidates": [
                {**o, "size_bytes": next((e["size_bytes"] for e in entries if _expand_norm(e["path"]) == _expand_norm(o["path"])), 0)}
                for o in app_data["orphan_candidates"]
            ],
        },
    }

    # Save snapshot for growth tracking
    snap = {
        "timestamp": timestamp,
        "mode": "quick",
        "path_sizes": {_expand_norm(e["path"]): e["size_bytes"] for e in entries},
    }
    save_json_file(snapshot_path, snap)

    if progress_cb:
        progress_cb(100, f"Quick Scan complete in {elapsed}s", "")
    return result


def run_full_scan(
    rules: dict[str, Any],
    snapshot_path: str,
    progress_cb: Callable[[int, str, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """On-demand Full C: Drive Scan using os.scandir() + bounded Top 50 file heap."""
    t0 = time.time()
    prev_snap = load_json_file(snapshot_path)

    if progress_cb:
        progress_cb(3, "Discovering installed apps...", "")
    app_data = discover_all_apps_and_folders(rules)
    folder_to_app = app_data["folder_to_app"]

    # Walk top-level C:\ folders and hot user folders so the results table is actionable
    drive_root = "C:\\"
    scan_roots: list[tuple[str, str]] = []
    if os.path.isdir(drive_root):
        try:
            with os.scandir(drive_root) as it:
                for entry in it:
                    try:
                        if not entry.is_dir(follow_symlinks=False) or _is_reparse_or_symlink(entry):
                            continue
                    except OSError:
                        continue
                    low = entry.name.lower()
                    if low in {"$recycle.bin", "system volume information", "recovery"}:
                        continue
                    scan_roots.append((entry.path, "C:\\ Top-Level"))
        except OSError:
            pass

    # Also include granular Quick Scan hot targets so user caches stay itemized
    hot_targets = _discover_hot_cache_targets(rules, folder_to_app)
    hot_map = {_expand_norm(p): (cat, hint) for p, cat, hint in hot_targets}

    file_heap: list[tuple[int, str, str]] = []
    entries: list[dict[str, Any]] = []
    total_roots = max(1, len(scan_roots) + len(hot_targets))
    done = 0

    ignored_set = {_expand_norm(p) for p in rules.get("ignored_paths", []) if p}
    # Measure hot targets first (with file heap)
    for path, category, app_hint in hot_targets:
        if cancel_event and cancel_event.is_set():
            break
        done += 1
        if _expand_norm(path) in ignored_set:
            continue
        pct = min(65, 5 + int((done / total_roots) * 60))
        if progress_cb:
            progress_cb(pct, f"Scanning {app_hint or os.path.basename(path)}...", path)

        sz, fc, mtime, trunc = _measure_dir(
            path,
            file_heap=file_heap,
            heap_limit=50,
            max_entries=80000,
            cancel_event=cancel_event,
        )
        info = folder_to_app.get(path.lower(), {})
        is_orphan = bool(info.get("is_orphan", False))
        tier, reason, is_dev = classify_path(path, rules, is_orphan=is_orphan)
        if sz < 1024 * 512 and tier != "red":
            continue
        entries.append({
            "name": os.path.basename(path) or path,
            "path": path,
            "category": category,
            "app_name": app_hint or info.get("app_name", os.path.basename(path)),
            "tier": tier,
            "reason": reason,
            "size_bytes": sz,
            "file_count": fc,
            "modified": time.strftime("%Y-%m-%d", time.localtime(mtime)) if mtime else "",
            "is_orphan": is_orphan,
            "is_dev_cache": is_dev,
            "is_ai_core": category == "AI & Core Apps",
            "truncated": trunc,
        })

    # Measure C:\ top-level folders (captures large non-AppData folders & populates Top 50 files)
    for path, category in scan_roots:
        if cancel_event and cancel_event.is_set():
            break
        done += 1
        pct = min(90, 5 + int((done / total_roots) * 85))
        if progress_cb:
            progress_cb(pct, f"Walking {path}...", path)

        sz, fc, mtime, trunc = _measure_dir(
            path,
            file_heap=file_heap,
            heap_limit=50,
            max_entries=180000,
            progress_cb=lambda n, cp: progress_cb(pct, f"Walking {os.path.basename(path)} ({n:,} items)...", cp) if progress_cb else None,
            cancel_event=cancel_event,
        )
        norm = _expand_norm(path)
        if norm in hot_map:
            continue
        tier, reason, is_dev = classify_path(path, rules)
        entries.append({
            "name": os.path.basename(path) or path,
            "path": path,
            "category": category,
            "app_name": os.path.basename(path),
            "tier": tier,
            "reason": reason,
            "size_bytes": sz,
            "file_count": fc,
            "modified": time.strftime("%Y-%m-%d", time.localtime(mtime)) if mtime else "",
            "is_orphan": False,
            "is_dev_cache": is_dev,
            "is_ai_core": False,
            "truncated": trunc,
        })

    entries.sort(key=lambda x: x["size_bytes"], reverse=True)
    entries, total_delta, prev_ts = compute_growth_deltas(entries, prev_snap)

    if progress_cb:
        progress_cb(93, "Checking leftover updaters & stale installers...", "")
    stale_days = int(rules.get("installer_stale_days", 14))
    updates_data = scan_updates_and_installers(stale_days=stale_days)

    elapsed = round(time.time() - t0, 2)
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    disk = get_disk_usage("C:\\")

    # Avoid double-counting C:\ top-level folders in reclaimable KPI totals
    safe_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "safe" and e["category"] != "C:\\ Top-Level")
    caution_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "caution" and e["category"] != "C:\\ Top-Level")
    red_bytes = sum(e["size_bytes"] for e in entries if e["tier"] == "red")

    result = {
        "mode": "full",
        "timestamp": timestamp,
        "elapsed_seconds": elapsed,
        "disk": disk,
        "totals": {
            "entry_count": len(entries),
            "safe_bytes": safe_bytes,
            "caution_bytes": caution_bytes,
            "red_bytes": red_bytes,
            "total_bytes": safe_bytes + caution_bytes,
            "delta_bytes": total_delta,
            "prev_timestamp": prev_ts,
            "orphan_count": sum(1 for e in entries if e["is_orphan"]),
            "dev_cache_bytes": sum(e["size_bytes"] for e in entries if e["is_dev_cache"] and e["tier"] != "red"),
        },
        "entries": entries,
        "updates": updates_data,
        "top_files": _format_top_files(file_heap, rules),
        "apps_summary": {
            "win32_count": app_data["win32_count"],
            "uwp_count": app_data["uwp_count"],
            "total_count": app_data["total_count"],
            "apps": app_data["apps"][:250],
            "orphan_candidates": [
                {**o, "size_bytes": next((e["size_bytes"] for e in entries if _expand_norm(e["path"]) == _expand_norm(o["path"])), 0)}
                for o in app_data["orphan_candidates"]
            ],
        },
    }

    snap = {
        "timestamp": timestamp,
        "mode": "full",
        "path_sizes": {_expand_norm(e["path"]): e["size_bytes"] for e in entries if e["category"] != "C:\\ Top-Level"},
    }
    save_json_file(snapshot_path, snap)

    if progress_cb:
        progress_cb(100, f"Full Scan complete in {elapsed}s", "")
    return result
