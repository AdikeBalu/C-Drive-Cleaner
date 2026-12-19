"""Installed Windows application discovery (Win32 Registry + UWP/Store)
and fuzzy mapping to disk cache/data folders, plus orphan detection.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

try:
    import winreg  # type: ignore
except ImportError:
    winreg = None


_NOISE_WORDS = re.compile(
    r"\b(inc|llc|ltd|corp|corporation|company|software|technologies|tech|"
    r"windows|win64|win32|x64|x86|64-bit|32-bit|desktop|app|application|"
    r"setup|installer|edition|pro|plus|community|preview|beta|alpha|canary)\b",
    re.IGNORECASE,
)


def normalize_name(name: str) -> str:
    """Lowercase and strip version numbers, punctuation, and noise words."""
    if not name:
        return ""
    s = name.lower()
    s = re.sub(r"\bv?\d+(\.\d+)+[a-z0-9\-]*\b", " ", s)
    s = _NOISE_WORDS.sub(" ", s)
    s = re.sub(r"[^a-z0-9]+", "", s)
    return s.strip()


def tokenize_name(name: str) -> set[str]:
    """Extract meaningful alphanumeric tokens for fuzzy overlap matching."""
    if not name:
        return set()
    s = name.lower()
    s = re.sub(r"\bv?\d+(\.\d+)+[a-z0-9\-]*\b", " ", s)
    s = _NOISE_WORDS.sub(" ", s)
    tokens = {t for t in re.split(r"[^a-z0-9]+", s) if len(t) >= 3}
    return tokens


def discover_win32_apps() -> list[dict[str, Any]]:
    """Read DisplayName, Publisher, InstallLocation from HKLM/HKCU Uninstall keys."""
    apps: list[dict[str, Any]] = []
    if winreg is None:
        return apps

    seen: set[str] = set()
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    for hive, subkey_path in roots:
        try:
            key = winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ)
        except OSError:
            continue

        try:
            count, _, _ = winreg.QueryInfoKey(key)
        except OSError:
            winreg.CloseKey(key)
            continue

        for i in range(count):
            try:
                child_name = winreg.EnumKey(key, i)
                child = winreg.OpenKey(key, child_name)
            except OSError:
                continue

            try:
                def _val(vname: str) -> str:
                    try:
                        val, _ = winreg.QueryValueEx(child, vname)
                        return str(val).strip()
                    except OSError:
                        return ""

                display_name = _val("DisplayName")
                if not display_name:
                    continue

                norm = normalize_name(display_name)
                if not norm or norm in seen:
                    continue
                seen.add(norm)

                publisher = _val("Publisher")
                install_loc = _val("InstallLocation").strip('"')
                version = _val("DisplayVersion")

                apps.append({
                    "name": display_name,
                    "publisher": publisher,
                    "version": version,
                    "install_location": install_loc,
                    "source": "Win32",
                    "normalized": norm,
                    "tokens": sorted(tokenize_name(f"{display_name} {publisher}")),
                    "folders": [],
                })
            finally:
                winreg.CloseKey(child)

        winreg.CloseKey(key)

    return apps


def discover_uwp_apps() -> list[dict[str, Any]]:
    """Query installed Microsoft Store / UWP apps via read-only PowerShell."""
    apps: list[dict[str, Any]] = []
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    packages_dir = os.path.join(local_app_data, "Packages") if local_app_data else ""

    ps_cmd = (
        "Get-AppxPackage | Select-Object Name, PackageFamilyName, Version, Publisher, InstallLocation "
        "| ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return apps

        raw = json.loads(proc.stdout)
        if isinstance(raw, dict):
            raw = [raw]

        for pkg in raw:
            name = str(pkg.get("Name") or "").strip()
            pfm = str(pkg.get("PackageFamilyName") or "").strip()
            if not name:
                continue
            pkg_folder = os.path.join(packages_dir, pfm) if (packages_dir and pfm) else ""
            folders = [pkg_folder] if (pkg_folder and os.path.isdir(pkg_folder)) else []
            apps.append({
                "name": name,
                "publisher": str(pkg.get("Publisher") or "").strip(),
                "version": str(pkg.get("Version") or "").strip(),
                "install_location": str(pkg.get("InstallLocation") or "").strip(),
                "source": "Store/UWP",
                "normalized": normalize_name(name),
                "tokens": sorted(tokenize_name(name)),
                "folders": folders,
            })
    except (OSError, subprocess.SubprocessError, ValueError):
        return apps

    return apps


def get_candidate_app_roots() -> list[tuple[str, str]]:
    """Return (label, path) tuples for directories where apps store data/caches."""
    env = os.environ
    user = env.get("USERPROFILE", "")
    candidates = [
        ("LocalAppData", env.get("LOCALAPPDATA", "")),
        ("RoamingAppData", env.get("APPDATA", "")),
        ("ProgramData", env.get("PROGRAMDATA", "")),
        ("UserDotFolders", user),
    ]
    return [(label, path) for label, path in candidates if path and os.path.isdir(path)]


def _match_folder_to_app(folder_name: str, apps: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Fuzzy match a folder name against discovered apps."""
    norm_folder = normalize_name(folder_name)
    if not norm_folder or len(norm_folder) < 3:
        return None

    # Exact normalized match first
    for app in apps:
        if app["normalized"] == norm_folder:
            return app

    # Substring match (either direction, min 4 chars to reduce false positives)
    if len(norm_folder) >= 4:
        best_app = None
        best_len = 0
        for app in apps:
            anorm = app["normalized"]
            if len(anorm) >= 4 and (norm_folder in anorm or anorm in norm_folder):
                overlap = min(len(norm_folder), len(anorm))
                if overlap > best_len:
                    best_len = overlap
                    best_app = app
        if best_app is not None:
            return best_app

    # Token overlap fallback
    folder_tokens = tokenize_name(folder_name)
    if not folder_tokens:
        return None
    for app in apps:
        app_tokens = set(app.get("tokens", []))
        if app_tokens and len(folder_tokens & app_tokens) >= 1:
            common = folder_tokens & app_tokens
            if any(len(t) >= 5 for t in common) or len(common) >= 2:
                return app

    return None


def discover_all_apps_and_folders(rules: dict[str, Any]) -> dict[str, Any]:
    """Discover Win32 + UWP apps, map data folders, and flag likely orphans."""
    win32_apps = discover_win32_apps()
    uwp_apps = discover_uwp_apps()
    all_apps = win32_apps + uwp_apps

    known_sys = {k.lower() for k in rules.get("known_system_folders", [])}
    tracked_names = {
        normalize_name(t.get("name", "")) for t in rules.get("tracked_apps", [])
    }
    tracked_ids = {t.get("id", "").lower() for t in rules.get("tracked_apps", [])}

    folder_to_app: dict[str, dict[str, Any]] = {}
    orphan_candidates: list[dict[str, Any]] = []

    for root_label, root_path in get_candidate_app_roots():
        try:
            with os.scandir(root_path) as it:
                for entry in it:
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue

                    name = entry.name
                    if root_label == "UserDotFolders":
                        if not name.startswith(".") or name in {".", ".."}:
                            continue
                        clean_name = name.lstrip(".")
                    else:
                        clean_name = name

                    if clean_name.lower() in {"microsoft", "packages", "temp", "programs"} and root_label != "UserDotFolders":
                        continue

                    matched = _match_folder_to_app(clean_name, all_apps)
                    if matched is not None:
                        if entry.path not in matched["folders"]:
                            matched["folders"].append(entry.path)
                        folder_to_app[entry.path.lower()] = {
                            "app_name": matched["name"],
                            "source": matched["source"],
                            "version": matched.get("version", ""),
                            "is_orphan": False,
                        }
                    else:
                        is_known_sys = clean_name.lower() in known_sys
                        norm_clean = normalize_name(clean_name)
                        is_tracked = (
                            norm_clean in tracked_names
                            or clean_name.lower() in tracked_ids
                            or any(tid and tid in clean_name.lower() for tid in tracked_ids)
                        )
                        is_dot_config = root_label == "UserDotFolders" and clean_name.lower() in {
                            "ssh", "gnupg", "aws", "config", "cache", "local", "ollama",
                            "vscode", "claude", "gemini", "gitconfig", "conda", "npm",
                            "cargo", "rustup", "dotnet", "nuget", "docker", "kube",
                        }
                        if not is_known_sys and not is_tracked and not is_dot_config and root_label in {"LocalAppData", "RoamingAppData", "ProgramData"}:
                            orphan_candidates.append({
                                "name": name,
                                "path": entry.path,
                                "root": root_label,
                                "reason": "Possible Leftover (Uninstalled App)",
                            })
                            folder_to_app[entry.path.lower()] = {
                                "app_name": f"{name} (Unmatched)",
                                "source": "Orphan?",
                                "version": "",
                                "is_orphan": True,
                            }
        except OSError:
            continue

    # Sort apps by number of mapped folders then name
    all_apps.sort(key=lambda a: (-len(a["folders"]), a["name"].lower()))

    return {
        "win32_count": len(win32_apps),
        "uwp_count": len(uwp_apps),
        "total_count": len(all_apps),
        "apps": all_apps,
        "folder_to_app": folder_to_app,
        "orphan_candidates": orphan_candidates,
    }
