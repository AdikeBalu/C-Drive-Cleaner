"""Phase 2 cleanup engine: strict Red lock enforcement, dry-run preview,
running-process lock checks (psutil or built-in tasklist), Open in Explorer,
and reversible Recycle Bin deletion (send2trash or native Windows SHFileOperationW).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
import os
import shutil
import stat
import subprocess
import time
from typing import Any

try:
    import send2trash as _send2trash  # type: ignore
    HAS_SEND2TRASH = True
except ImportError:
    _send2trash = None
    HAS_SEND2TRASH = False

try:
    import psutil as _psutil  # type: ignore
    HAS_PSUTIL = True
except ImportError:
    _psutil = None
    HAS_PSUTIL = False


# Native Windows SHFileOperationW constants for Recycle Bin fallback
_FO_DELETE = 0x0003
_FOF_SILENT = 0x0004
_FOF_NOCONFIRMATION = 0x0010
_FOF_ALLOWUNDO = 0x0040
_FOF_NOERRORUI = 0x0400


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.wintypes.HWND),
        ("wFunc", ctypes.wintypes.UINT),
        ("pFrom", ctypes.wintypes.LPCWSTR),
        ("pTo", ctypes.wintypes.LPCWSTR),
        ("fFlags", ctypes.c_ushort),
        ("fAnyOperationsAborted", ctypes.wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", ctypes.wintypes.LPCWSTR),
    ]


def _move_to_recycle_bin_win32(path: str) -> None:
    """Move a file or directory to the Windows Recycle Bin using Shell32."""
    abs_path = os.path.abspath(path)
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = _FO_DELETE
    op.pFrom = abs_path + "\0\0"
    op.pTo = None
    op.fFlags = _FOF_ALLOWUNDO | _FOF_NOCONFIRMATION | _FOF_SILENT | _FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if res != 0:
        raise OSError(f"Windows Shell Recycle Bin returned error code {res} for {abs_path}")
    if op.fAnyOperationsAborted:
        raise OSError(f"Recycle Bin move was aborted for {abs_path}")


def move_to_recycle_bin(path: str) -> str:
    """Move a path reversibly to the Recycle Bin. Returns method name used."""
    if HAS_SEND2TRASH and _send2trash is not None:
        _send2trash.send2trash(path)
        return "recycle_bin"
    if os.name == "nt":
        _move_to_recycle_bin_win32(path)
        return "recycle_bin"
    raise RuntimeError("Recycle Bin deletion requires Windows or send2trash.")


def delete_permanently(path: str) -> tuple[str, int, int]:
    """Permanently delete a Safe file or folder, freeing space immediately.
    For folders, walks bottom-up so one locked file (e.g. in Windows Temp)
    doesn't abort deletion of all other unlocked files.
    Returns (method, freed_bytes, locked_skipped_count).
    """
    abs_path = os.path.abspath(path)
    if os.path.isfile(abs_path) or os.path.islink(abs_path):
        try:
            sz = os.path.getsize(abs_path) if not os.path.islink(abs_path) else 0
        except OSError:
            sz = 0
        try:
            os.chmod(abs_path, stat.S_IWRITE)
        except OSError:
            pass
        os.remove(abs_path)
        return ("permanent_delete", sz, 0)

    if os.path.isdir(abs_path):
        freed = 0
        locked = 0
        for root, dirs, files in os.walk(abs_path, topdown=False, followlinks=False):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    sz = os.path.getsize(fpath) if not os.path.islink(fpath) else 0
                except OSError:
                    sz = 0
                try:
                    os.chmod(fpath, stat.S_IWRITE)
                except OSError:
                    pass
                try:
                    os.remove(fpath)
                    freed += sz
                except OSError:
                    locked += 1
            for dname in dirs:
                dpath = os.path.join(root, dname)
                try:
                    os.rmdir(dpath)
                except OSError:
                    pass
        try:
            os.rmdir(abs_path)
        except OSError:
            pass
        if freed == 0 and locked > 0:
            raise PermissionError(f"All {locked} file(s) in {abs_path} are currently in use.")
        return ("permanent_delete", freed, locked)

    raise FileNotFoundError(f"Path not found: {abs_path}")


def get_running_processes() -> set[str]:
    """Return lowercase executable names currently running."""
    procs: set[str] = set()
    if HAS_PSUTIL and _psutil is not None:
        try:
            for p in _psutil.process_iter(["name"]):
                name = (p.info.get("name") or "").strip().lower()
                if name:
                    procs.add(name)
            return procs
        except Exception:
            pass

    if os.name == "nt":
        try:
            res = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if not line.startswith('"'):
                        continue
                    end = line.find('"', 1)
                    if end > 1:
                        procs.add(line[1:end].lower())
        except (OSError, subprocess.SubprocessError):
            pass

    return procs


def _expand_rules_paths(paths: list[str]) -> list[str]:
    expanded = []
    for p in paths:
        exp = os.path.expandvars(p)
        if exp:
            expanded.append(os.path.normcase(os.path.abspath(exp)))
    return expanded


def is_path_protected(path: str, rules: dict[str, Any]) -> bool:
    """Hard safety check preventing deletion of any Red / protected path."""
    if not path:
        return True
    norm = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    # Refuse drive roots like C:\
    drive, rest = os.path.splitdrive(norm)
    if rest in ("", "\\", "/"):
        return True

    for prot in _expand_rules_paths(rules.get("protected_paths", [])):
        if norm == prot or norm.startswith(prot.rstrip("\\") + "\\"):
            # Allow explicitly safe subfolders only if inside ProgramData or not Windows/System32
            return True

    low = norm.lower()
    for kw in rules.get("protected_keywords", []):
        if kw.lower() in low:
            return True

    return False


def check_locks_for_paths(paths: list[str], rules: dict[str, Any]) -> dict[str, list[str]]:
    """Map any path to matching running processes that may lock files inside it."""
    running = get_running_processes()
    proc_map: dict[str, list[str]] = rules.get("process_map", {})
    warnings: dict[str, list[str]] = {}

    for p in paths:
        low = p.lower()
        hits: list[str] = []
        for keyword, exe_list in proc_map.items():
            if keyword.lower() in low:
                for exe in exe_list:
                    if exe.lower() in running and exe not in hits:
                        hits.append(exe)
        if hits:
            warnings[p] = hits
    return warnings


def _entry_size(path: str, max_entries: int = 20000) -> int:
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    total = 0
    seen = 0
    stack = [path]
    while stack:
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    seen += 1
                    if seen > max_entries:
                        return total
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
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


def build_dry_run_summary(
    selected_items: list[dict[str, Any]],
    rules: dict[str, Any],
) -> dict[str, Any]:
    """Validate selected items, check running-process locks, and total reclaimable bytes."""
    valid_items: list[dict[str, Any]] = []
    blocked_items: list[dict[str, Any]] = []
    missing_items: list[str] = []

    seen_norm: set[str] = set()
    for item in selected_items:
        raw_path = str(item.get("path") or "").strip()
        if not raw_path:
            continue
        abs_path = os.path.abspath(os.path.expandvars(raw_path))
        norm = os.path.normcase(abs_path)
        if norm in seen_norm:
            continue
        seen_norm.add(norm)

        tier = str(item.get("tier") or "caution").lower()
        if tier == "red" or is_path_protected(abs_path, rules):
            blocked_items.append({
                "path": abs_path,
                "reason": "Protected (Do Not Delete) path.",
            })
            continue

        if not os.path.exists(abs_path):
            missing_items.append(abs_path)
            continue

        size_bytes = item.get("size_bytes")
        if not isinstance(size_bytes, int) or size_bytes < 0:
            size_bytes = _entry_size(abs_path)

        valid_items.append({
            "path": abs_path,
            "name": item.get("name") or os.path.basename(abs_path) or abs_path,
            "tier": "safe" if tier == "safe" else "caution",
            "size_bytes": size_bytes,
            "app_name": item.get("app_name") or "",
        })

    locks = check_locks_for_paths([i["path"] for i in valid_items], rules)
    for item in valid_items:
        item["running_processes"] = locks.get(item["path"], [])

    safe_bytes = sum(i["size_bytes"] for i in valid_items if i["tier"] == "safe")
    caution_bytes = sum(i["size_bytes"] for i in valid_items if i["tier"] == "caution")
    caution_count = sum(1 for i in valid_items if i["tier"] == "caution")

    return {
        "items": valid_items,
        "blocked": blocked_items,
        "missing": missing_items,
        "item_count": len(valid_items),
        "safe_count": len(valid_items) - caution_count,
        "caution_count": caution_count,
        "safe_bytes": safe_bytes,
        "caution_bytes": caution_bytes,
        "total_bytes": safe_bytes + caution_bytes,
        "has_locks": any(bool(i["running_processes"]) for i in valid_items),
        "method": "send2trash" if HAS_SEND2TRASH else "windows_recycle_bin",
    }


def append_cleanup_log(log_path: str, record: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_cleanup_log(log_path: str, limit: int = 100) -> list[dict[str, Any]]:
    if not os.path.isfile(log_path):
        return []
    rows: list[dict[str, Any]] = []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return []
    rows.reverse()
    return rows[:limit]


def execute_cleanup(
    selected_items: list[dict[str, Any]],
    rules: dict[str, Any],
    confirm_caution: bool,
    log_path: str,
) -> dict[str, Any]:
    """Permanently delete Safe items; move confirmed Review First items to Recycle Bin."""
    summary = build_dry_run_summary(selected_items, rules)

    if summary["caution_count"] > 0 and not confirm_caution:
        return {
            "ok": False,
            "error": "Extra confirmation is required before moving Review First items to the Recycle Bin.",
            "requires_caution_confirm": True,
        }

    succeeded: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    reclaimed_bytes = 0
    perm_count = 0
    bin_count = 0

    for item in summary["items"]:
        p = item["path"]
        # Final belt-and-suspenders check
        if is_path_protected(p, rules):
            failed.append({"path": p, "error": "Blocked by protected path rule."})
            continue
        try:
            if item["tier"] == "safe":
                method, freed, locked_skipped = delete_permanently(p)
                perm_count += 1
                actual_size = freed if freed > 0 else item["size_bytes"]
                reclaimed_bytes += actual_size
                entry = {
                    "path": p,
                    "name": item["name"],
                    "tier": item["tier"],
                    "size_bytes": actual_size,
                    "method": method,
                    "locked_skipped": locked_skipped,
                    "still_exists": os.path.exists(p),
                }
                succeeded.append(entry)
                if locked_skipped > 0:
                    failed.append({"path": p, "error": f"{locked_skipped} locked file(s) skipped while cleaning folder."})
            else:
                method = move_to_recycle_bin(p)
                bin_count += 1
                reclaimed_bytes += item["size_bytes"]
                entry = {
                    "path": p,
                    "name": item["name"],
                    "tier": item["tier"],
                    "size_bytes": item["size_bytes"],
                    "method": method,
                    "still_exists": False,
                }
                succeeded.append(entry)
        except Exception as exc:
            failed.append({"path": p, "error": str(exc)})

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    if succeeded or failed:
        append_cleanup_log(log_path, {
            "timestamp": timestamp,
            "reclaimed_bytes": reclaimed_bytes,
            "succeeded_count": len(succeeded),
            "perm_count": perm_count,
            "bin_count": bin_count,
            "failed_count": len(failed),
            "items": succeeded[:50],
            "errors": failed[:20],
        })

    return {
        "ok": True,
        "timestamp": timestamp,
        "reclaimed_bytes": reclaimed_bytes,
        "perm_count": perm_count,
        "bin_count": bin_count,
        "succeeded": succeeded,
        "failed": failed,
        "blocked": summary["blocked"],
    }


def _bring_explorer_to_foreground(target_name: str, existing_hwnds: set[int]) -> None:
    """Best-effort bring newly opened (or matching) File Explorer window to front."""
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        user32.GetForegroundWindow.restype = ctypes.wintypes.HWND
        user32.IsWindowVisible.argtypes = [ctypes.wintypes.HWND]
        user32.IsIconic.argtypes = [ctypes.wintypes.HWND]
        user32.ShowWindow.argtypes = [ctypes.wintypes.HWND, ctypes.c_int]
        user32.BringWindowToTop.argtypes = [ctypes.wintypes.HWND]
        user32.SetForegroundWindow.argtypes = [ctypes.wintypes.HWND]
        user32.GetWindowThreadProcessId.argtypes = [ctypes.wintypes.HWND, ctypes.c_void_p]
        user32.GetClassNameW.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.LPWSTR, ctypes.c_int]
        user32.AllowSetForegroundWindow(-1)  # ASFW_ANY

        # Give Explorer a moment to create/update the window
        target_low = target_name.lower()
        found_hwnd = 0

        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)

        for _ in range(12):
            time.sleep(0.12)
            new_match = 0
            title_match = 0

            def _enum_cb(hwnd: int, _lparam: int) -> bool:
                nonlocal new_match, title_match
                if not user32.IsWindowVisible(hwnd):
                    return True
                cls_buf = ctypes.create_unicode_buffer(256)
                user32.GetClassNameW(hwnd, cls_buf, 256)
                if cls_buf.value != "CabinetWClass":
                    return True
                if hwnd not in existing_hwnds:
                    new_match = hwnd
                    return False
                title_buf = ctypes.create_unicode_buffer(512)
                user32.GetWindowTextW(hwnd, title_buf, 512)
                if target_low and target_low in title_buf.value.lower():
                    title_match = hwnd
                return True

            user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
            found_hwnd = new_match or title_match
            if found_hwnd:
                break

        if found_hwnd:
            SW_RESTORE = 9
            fg_hwnd = user32.GetForegroundWindow()
            cur_tid = kernel32.GetCurrentThreadId()
            fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
            if fg_tid and fg_tid != cur_tid:
                user32.AttachThreadInput(cur_tid, fg_tid, True)
            if user32.IsIconic(found_hwnd):
                user32.ShowWindow(found_hwnd, SW_RESTORE)
            else:
                user32.ShowWindow(found_hwnd, 5)  # SW_SHOW
            user32.BringWindowToTop(found_hwnd)
            user32.SetForegroundWindow(found_hwnd)
            if fg_tid and fg_tid != cur_tid:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
    except Exception:
        pass


def _list_explorer_hwnds() -> set[int]:
    hwnds: set[int] = set()
    if os.name != "nt":
        return hwnds
    try:
        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            cls_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls_buf, 256)
            if cls_buf.value == "CabinetWClass":
                hwnds.add(hwnd)
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
    except Exception:
        pass
    return hwnds


def open_in_explorer(path: str) -> dict[str, Any]:
    """Open the given file or folder in Windows Explorer in the foreground."""
    abs_path = os.path.abspath(os.path.expandvars(path))
    if not os.path.exists(abs_path):
        return {"ok": False, "error": f"Path does not exist: {abs_path}"}

    if os.name == "nt":
        existing = _list_explorer_hwnds()
        if os.path.isfile(abs_path):
            target_name = os.path.basename(os.path.dirname(abs_path))
            subprocess.Popen(["explorer.exe", f"/select,{abs_path}"])
        else:
            target_name = os.path.basename(abs_path) or abs_path
            subprocess.Popen(["explorer.exe", abs_path])
        _bring_explorer_to_foreground(target_name, existing)
        return {"ok": True, "path": abs_path}

    return {"ok": False, "error": "Open in Explorer is supported on Windows only."}


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.wintypes.DWORD),
        ("i64Size", ctypes.c_longlong),
        ("i64NumItems", ctypes.c_longlong),
    ]


def get_recycle_bin_info(root_path: str = "C:\\") -> dict[str, Any]:
    """Query Windows Recycle Bin size and item count (zero external deps)."""
    if os.name != "nt":
        return {"size_bytes": 0, "item_count": 0}
    try:
        shell32 = ctypes.windll.shell32
        shell32.SHQueryRecycleBinW.argtypes = [ctypes.wintypes.LPCWSTR, ctypes.POINTER(_SHQUERYRBINFO)]
        shell32.SHQueryRecycleBinW.restype = ctypes.c_long
        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        res = shell32.SHQueryRecycleBinW(root_path, ctypes.byref(info))
        if res != 0:
            return {"size_bytes": 0, "item_count": 0}
        return {
            "size_bytes": max(0, int(info.i64Size)),
            "item_count": max(0, int(info.i64NumItems)),
        }
    except Exception:
        return {"size_bytes": 0, "item_count": 0}


def empty_recycle_bin(root_path: str = "C:\\") -> dict[str, Any]:
    """Empty the Windows Recycle Bin without native confirmation popup."""
    if os.name != "nt":
        return {"ok": False, "error": "Supported on Windows only."}
    before = get_recycle_bin_info(root_path)
    # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
    flags = 0x0001 | 0x0002 | 0x0004
    try:
        shell32 = ctypes.windll.shell32
        shell32.SHEmptyRecycleBinW.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.LPCWSTR, ctypes.wintypes.DWORD]
        shell32.SHEmptyRecycleBinW.restype = ctypes.c_long
        res = shell32.SHEmptyRecycleBinW(None, root_path, flags)
        # S_OK (0) or E_UNEXPECTED (-2147418113) when already empty
        if res not in (0, -2147418113, 0x8000FFFF):
            return {"ok": False, "error": f"Windows returned code {res}."}
        after = get_recycle_bin_info(root_path)
        return {
            "ok": True,
            "freed_bytes": max(0, before["size_bytes"] - after["size_bytes"]),
            "recycle_bin": after,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def remeasure_path(path: str, max_entries: int = 80000) -> dict[str, Any]:
    """Re-measure a single file or folder size & modified date on demand."""
    abs_path = os.path.abspath(os.path.expandvars(path))
    if not os.path.exists(abs_path):
        return {"ok": True, "exists": False, "path": abs_path, "size_bytes": 0, "file_count": 0, "modified": ""}
    if os.path.isfile(abs_path):
        try:
            st = os.stat(abs_path)
            return {
                "ok": True,
                "exists": True,
                "path": abs_path,
                "size_bytes": st.st_size,
                "file_count": 1,
                "modified": time.strftime("%Y-%m-%d", time.localtime(st.st_mtime)),
            }
        except OSError as exc:
            return {"ok": False, "error": str(exc)}

    total = 0
    file_count = 0
    latest_mtime = 0.0
    seen = 0
    truncated = False
    stack = [abs_path]
    while stack:
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    seen += 1
                    if seen > max_entries:
                        truncated = True
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            if getattr(st, "st_file_attributes", 0) & 0x400:
                                continue
                            stack.append(entry.path)
                        else:
                            total += st.st_size
                            file_count += 1
                            if st.st_mtime > latest_mtime:
                                latest_mtime = st.st_mtime
                    except OSError:
                        continue
        except OSError:
            continue
        if truncated:
            break

    return {
        "ok": True,
        "exists": True,
        "path": abs_path,
        "size_bytes": total,
        "file_count": file_count,
        "modified": time.strftime("%Y-%m-%d", time.localtime(latest_mtime)) if latest_mtime else "",
        "truncated": truncated,
    }
