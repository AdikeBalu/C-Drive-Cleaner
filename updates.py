"""Leftover update, superseded Electron/Squirrel version, stale installer,
and developer package cache detection.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any


_SEMVER_DIR_RE = re.compile(r"^app-(\d+(?:\.\d+){1,3})(?:[-+].*)?$", re.IGNORECASE)
_INSTALLER_EXTS = {".exe", ".msi", ".msix", ".nupkg", ".appx", ".appxbundle"}
_INSTALLER_NAME_CLEAN = re.compile(
    r"[\s_\-]*(setup|installer|install|win64|win32|x64|x86|amd64|arm64|"
    r"full|online|offline|v?\d+(?:\.\d+)+[a-z0-9\-\.]*)+$",
    re.IGNORECASE,
)


def _parse_semver(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)]
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums[:4])


def _dir_size_fast(path: str, max_entries: int = 8000) -> int:
    """Compute directory size safely, skipping symlinks/reparse points."""
    total = 0
    seen = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen += 1
                    if seen > max_entries:
                        return total
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            # Skip Windows junctions/reparse points (0x400)
                            if getattr(st, "st_file_attributes", 0) & 0x400:
                                continue
                            stack.append(entry.path)
                        else:
                            total += st.st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _group_app_name(filename: str) -> str:
    stem, _ = os.path.splitext(filename)
    cleaned = _INSTALLER_NAME_CLEAN.sub("", stem).strip(" _-.")
    cleaned = re.sub(r"[_\-\.]+", " ", cleaned).strip()
    if len(cleaned) < 2:
        cleaned = stem
    return cleaned.title() if cleaned.islower() else cleaned


def _iso_date(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def detect_squirrel_and_updaters() -> list[dict[str, Any]]:
    """Detect side-by-side Squirrel/Electron app-x.y.z folders and *-updater/pending."""
    results: list[dict[str, Any]] = []
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if not local_app_data or not os.path.isdir(local_app_data):
        return results

    try:
        entries = list(os.scandir(local_app_data))
    except OSError:
        return results

    for entry in entries:
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue

        # 1. Check *-updater\pending\
        if entry.name.lower().endswith("-updater") or entry.name.lower().endswith("updater"):
            pending_dir = os.path.join(entry.path, "pending")
            if os.path.isdir(pending_dir):
                size = _dir_size_fast(pending_dir)
                if size > 0:
                    try:
                        mtime = os.path.getmtime(pending_dir)
                    except OSError:
                        mtime = 0
                    app_label = re.sub(r"[\-_]?updater$", "", entry.name, flags=re.IGNORECASE).strip() or entry.name
                    results.append({
                        "kind": "Pending Updater Payload",
                        "app": app_label,
                        "current_version": "Installed",
                        "stale_item": pending_dir,
                        "stale_label": f"{entry.name}\\pending",
                        "size_bytes": size,
                        "modified": _iso_date(mtime) if mtime else "",
                        "tier": "safe",
                        "reason": "Downloaded updater payload left behind in pending cache.",
                    })

        # 2. Check side-by-side app-x.y.z directories (Squirrel apps)
        app_vers: list[tuple[tuple[int, ...], str, str, float]] = []
        has_update_exe = os.path.isfile(os.path.join(entry.path, "Update.exe"))
        try:
            with os.scandir(entry.path) as sub_it:
                for sub in sub_it:
                    try:
                        if not sub.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    m = _SEMVER_DIR_RE.match(sub.name)
                    if m:
                        ver_str = m.group(1)
                        try:
                            mtime = os.path.getmtime(sub.path)
                        except OSError:
                            mtime = 0
                        app_vers.append((_parse_semver(ver_str), ver_str, sub.path, mtime))
        except OSError:
            continue

        if len(app_vers) >= 2:
            app_vers.sort(key=lambda x: x[0], reverse=True)
            newest_ver = app_vers[0][1]
            for _, ver_str, old_path, mtime in app_vers[1:]:
                size = _dir_size_fast(old_path)
                results.append({
                    "kind": "Superseded Squirrel Version",
                    "app": entry.name,
                    "current_version": f"app-{newest_ver}",
                    "stale_item": old_path,
                    "stale_label": f"app-{ver_str}" + (" (Update.exe present)" if has_update_exe else ""),
                    "size_bytes": size,
                    "modified": _iso_date(mtime) if mtime else "",
                    "tier": "safe",
                    "reason": f"Older version superseded by app-{newest_ver}.",
                })

    return results


def detect_stale_installers(stale_days: int = 14) -> list[dict[str, Any]]:
    """Scan Temp, updater folders, and Downloads for old installer payloads."""
    results: list[dict[str, Any]] = []
    now = time.time()
    cutoff = now - (max(1, stale_days) * 86400)

    env = os.environ
    user = env.get("USERPROFILE", "")
    local_app_data = env.get("LOCALAPPDATA", "")

    scan_dirs: list[tuple[str, str]] = [
        ("Downloads", os.path.join(user, "Downloads") if user else ""),
        ("Temp", env.get("TEMP", "")),
        ("LocalAppData\\Temp", os.path.join(local_app_data, "Temp") if local_app_data else ""),
    ]

    # Also check one level deep inside %LOCALAPPDATA%\*\updater
    if local_app_data and os.path.isdir(local_app_data):
        try:
            with os.scandir(local_app_data) as it:
                for entry in it:
                    upd = os.path.join(entry.path, "updater")
                    if os.path.isdir(upd):
                        scan_dirs.append((f"{entry.name}\\updater", upd))
        except OSError:
            pass

    seen_paths: set[str] = set()
    for location_label, folder in scan_dirs:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            with os.scandir(folder) as it:
                for entry in it:
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        norm_p = os.path.normcase(os.path.abspath(entry.path))
                        if norm_p in seen_paths:
                            continue
                        _, ext = os.path.splitext(entry.name.lower())
                        if ext not in _INSTALLER_EXTS:
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_size < 1024 * 512:  # skip tiny stubs < 512 KB
                            continue
                        # In Temp/updater always flag; in Downloads flag if older than stale_days
                        is_downloads = location_label == "Downloads"
                        if is_downloads and st.st_mtime > cutoff:
                            continue
                        seen_paths.add(norm_p)
                        age_days = int((now - st.st_mtime) / 86400)
                        results.append({
                            "kind": "Stale Installer",
                            "app": _group_app_name(entry.name),
                            "current_version": location_label,
                            "stale_item": entry.path,
                            "stale_label": f"{entry.name} ({age_days}d old)",
                            "size_bytes": st.st_size,
                            "modified": _iso_date(st.st_mtime),
                            "age_days": age_days,
                            "tier": "caution" if is_downloads else "safe",
                            "reason": (
                                f"Installer file in Downloads is {age_days} days old (threshold: {stale_days}d)."
                                if is_downloads
                                else f"Installer payload left in {location_label}."
                            ),
                        })
                    except OSError:
                        continue
        except OSError:
            continue

    results.sort(key=lambda x: x["size_bytes"], reverse=True)
    return results


def detect_dev_package_caches() -> list[dict[str, Any]]:
    """Detect common developer package manager caches on C:."""
    env = os.environ
    user = env.get("USERPROFILE", "")
    local_app_data = env.get("LOCALAPPDATA", "")

    candidates = [
        ("pip cache", os.path.join(local_app_data, "pip", "cache"), "safe", "Regenerable Python wheel & HTTP cache."),
        ("npm cache", os.path.join(local_app_data, "npm-cache"), "safe", "Regenerable Node/npm download cache."),
        ("npm cache (Roaming)", os.path.join(env.get("APPDATA", ""), "npm-cache"), "safe", "Regenerable Node/npm download cache."),
        ("pnpm cache", os.path.join(local_app_data, "pnpm-cache"), "safe", "Regenerable pnpm metadata/cache."),
        ("pnpm store", os.path.join(local_app_data, "pnpm", "store"), "caution", "Shared pnpm content store; deleting triggers re-download on install."),
        ("uv cache", os.path.join(local_app_data, "uv", "cache"), "safe", "Regenerable uv Python package cache."),
        ("winget cache", os.path.join(local_app_data, "Packages", "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe", "LocalState", "cache"), "safe", "Regenerable WinGet package download cache."),
        ("Hugging Face cache", os.path.join(user, ".cache", "huggingface"), "caution", "Downloaded ML models/tokenizers; re-downloading takes bandwidth."),
        ("Playwright browsers", os.path.join(local_app_data, "ms-playwright"), "caution", "Downloaded headless browser binaries for automation/testing."),
        ("Yarn cache", os.path.join(local_app_data, "Yarn", "Cache"), "safe", "Regenerable Yarn download cache."),
        ("Go build cache", os.path.join(local_app_data, "go-build"), "safe", "Regenerable Go compiler build cache."),
        ("NuGet cache", os.path.join(user, ".nuget", "packages"), "caution", "NuGet package cache; re-restores on build."),
    ]

    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for label, path, tier, reason in candidates:
        if not path or not os.path.isdir(path):
            continue
        norm = os.path.normcase(os.path.abspath(path))
        if norm in seen:
            continue
        seen.add(norm)
        size = _dir_size_fast(path, max_entries=15000)
        if size <= 0:
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = 0
        results.append({
            "kind": "Dev Package Cache",
            "app": label,
            "current_version": "Active Cache",
            "stale_item": path,
            "stale_label": os.path.basename(path),
            "size_bytes": size,
            "modified": _iso_date(mtime) if mtime else "",
            "tier": tier,
            "reason": reason,
        })

    results.sort(key=lambda x: x["size_bytes"], reverse=True)
    return results


def scan_updates_and_installers(stale_days: int = 14) -> dict[str, Any]:
    """Run all update, stale installer, and dev package cache checks."""
    squirrel = detect_squirrel_and_updaters()
    installers = detect_stale_installers(stale_days=stale_days)
    dev_caches = detect_dev_package_caches()

    all_items = squirrel + installers + dev_caches
    total_bytes = sum(i["size_bytes"] for i in all_items)
    safe_bytes = sum(i["size_bytes"] for i in all_items if i["tier"] == "safe")

    return {
        "items": all_items,
        "squirrel_count": len(squirrel),
        "installer_count": len(installers),
        "dev_cache_count": len(dev_caches),
        "total_bytes": total_bytes,
        "safe_bytes": safe_bytes,
        "stale_days": stale_days,
    }
