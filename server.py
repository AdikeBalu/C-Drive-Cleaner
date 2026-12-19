"""Lightweight local HTTP server for C: Drive Cache Scanner & Cleaner.
Zero external dependencies (Python 3 standard library only).
Binds strictly to localhost and auto-launches Edge/Chrome app mode.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from cleaner import (
    HAS_PSUTIL,
    HAS_SEND2TRASH,
    build_dry_run_summary,
    empty_recycle_bin,
    execute_cleanup,
    get_recycle_bin_info,
    open_in_explorer,
    read_cleanup_log,
    remeasure_path,
)
from scanner import get_disk_usage, load_json_file, run_full_scan, run_quick_scan, save_json_file


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(BASE_DIR, "rules.json")
STATE_DIR = os.path.join(BASE_DIR, ".cache_cleaner")
SNAPSHOT_PATH = os.path.join(STATE_DIR, "last_snapshot.json")
RESULTS_CACHE_PATH = os.path.join(STATE_DIR, "last_results.json")
CLEANUP_LOG_PATH = os.path.join(STATE_DIR, "cleanup_log.jsonl")
INDEX_HTML_PATH = os.path.join(BASE_DIR, "index.html")
LOCAL_HOST = "127.0.0.1"


def _recompute_totals(results: dict[str, Any]) -> None:
    """Keep Overview KPI totals in sync after clean, ignore, or remeasure."""
    entries = results.get("entries", [])
    safe_b = sum(e["size_bytes"] for e in entries if e["tier"] == "safe" and e.get("category") != "C:\\ Top-Level")
    caut_b = sum(e["size_bytes"] for e in entries if e["tier"] == "caution" and e.get("category") != "C:\\ Top-Level")
    red_b = sum(e["size_bytes"] for e in entries if e["tier"] == "red")
    totals = results.setdefault("totals", {})
    totals["entry_count"] = len(entries)
    totals["safe_bytes"] = safe_b
    totals["caution_bytes"] = caut_b
    totals["red_bytes"] = red_b
    totals["total_bytes"] = safe_b + caut_b
    totals["orphan_count"] = sum(1 for e in entries if e.get("is_orphan"))
    totals["dev_cache_bytes"] = sum(e["size_bytes"] for e in entries if e.get("is_dev_cache") and e["tier"] != "red")


class AppState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.scanning = False
        self.scan_mode = ""
        self.progress = 0
        self.message = "Ready"
        self.current_path = ""
        self.error = ""
        self.cancel_event = threading.Event()
        self.results: dict[str, Any] | None = load_json_file(RESULTS_CACHE_PATH)

    def load_rules(self) -> dict[str, Any]:
        data = load_json_file(RULES_PATH)
        return data if isinstance(data, dict) else {}

    def start_scan(self, mode: str) -> tuple[bool, str]:
        with self.lock:
            if self.scanning:
                return False, "A scan is already running."
            self.scanning = True
            self.scan_mode = mode
            self.progress = 1
            self.message = f"Starting {'Full' if mode == 'full' else 'Quick'} Scan..."
            self.current_path = ""
            self.error = ""
            self.cancel_event = threading.Event()

        def _worker() -> None:
            try:
                rules = self.load_rules()

                def _cb(pct: int, msg: str, path: str) -> None:
                    with self.lock:
                        self.progress = pct
                        self.message = msg
                        self.current_path = path

                if mode == "full":
                    res = run_full_scan(rules, SNAPSHOT_PATH, progress_cb=_cb, cancel_event=self.cancel_event)
                else:
                    res = run_quick_scan(rules, SNAPSHOT_PATH, progress_cb=_cb, cancel_event=self.cancel_event)

                save_json_file(RESULTS_CACHE_PATH, res)
                with self.lock:
                    self.results = res
                    self.progress = 100
                    self.message = f"Scan complete in {res.get('elapsed_seconds', 0)}s"
                    self.current_path = ""
            except Exception as exc:
                with self.lock:
                    self.error = str(exc)
                    self.message = f"Scan error: {exc}"
            finally:
                with self.lock:
                    self.scanning = False

        threading.Thread(target=_worker, daemon=True).start()
        return True, "Scan started."


STATE = AppState()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep console clean

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            try:
                with open(INDEX_HTML_PATH, "rb") as f:
                    data = f.read()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
            except OSError as exc:
                self._send_json({"error": f"Failed to load index.html: {exc}"}, status=500)
            return

        if path == "/api/status":
            with STATE.lock:
                snap = load_json_file(SNAPSHOT_PATH)
                self._send_json({
                    "scanning": STATE.scanning,
                    "scan_mode": STATE.scan_mode,
                    "progress": STATE.progress,
                    "message": STATE.message,
                    "current_path": STATE.current_path,
                    "error": STATE.error,
                    "has_results": STATE.results is not None,
                    "last_scan_timestamp": STATE.results.get("timestamp") if STATE.results else None,
                    "last_snapshot_timestamp": snap.get("timestamp") if snap else None,
                    "disk": get_disk_usage("C:\\"),
                    "recycle_bin": get_recycle_bin_info("C:\\"),
                    "capabilities": {
                        "send2trash": HAS_SEND2TRASH,
                        "psutil": HAS_PSUTIL,
                        "recycle_method": "send2trash" if HAS_SEND2TRASH else "Windows Shell Recycle Bin",
                        "lock_method": "psutil" if HAS_PSUTIL else "Windows tasklist",
                    },
                })
            return

        if path == "/api/results":
            with STATE.lock:
                res = STATE.results
            if res is None:
                self._send_json({
                    "empty": True,
                    "disk": get_disk_usage("C:\\"),
                })
                return
            self._send_json(res)
            return

        if path == "/api/rules":
            self._send_json(STATE.load_rules())
            return

        if path == "/api/history":
            self._send_json({"items": read_cleanup_log(CLEANUP_LOG_PATH)})
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        if path == "/api/scan/quick":
            ok, msg = STATE.start_scan("quick")
            self._send_json({"ok": ok, "message": msg}, status=200 if ok else 409)
            return

        if path == "/api/scan/full":
            ok, msg = STATE.start_scan("full")
            self._send_json({"ok": ok, "message": msg}, status=200 if ok else 409)
            return

        if path == "/api/scan/cancel":
            with STATE.lock:
                STATE.cancel_event.set()
            self._send_json({"ok": True})
            return

        if path == "/api/open-explorer":
            try:
                body = self._read_json()
                target = str(body.get("path") or "")
                res = open_in_explorer(target)
                self._send_json(res, status=200 if res.get("ok") else 400)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/clean/dry-run":
            try:
                body = self._read_json()
                items = body.get("items") or []
                rules = STATE.load_rules()
                summary = build_dry_run_summary(items, rules)
                self._send_json({"ok": True, "summary": summary})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/clean/execute":
            try:
                body = self._read_json()
                items = body.get("items") or []
                confirm_caution = bool(body.get("confirm_caution", False))
                rules = STATE.load_rules()
                result = execute_cleanup(items, rules, confirm_caution, CLEANUP_LOG_PATH)
                if result.get("ok"):
                    fully_removed = {
                        os.path.normcase(os.path.abspath(x["path"]))
                        for x in result.get("succeeded", [])
                        if not x.get("still_exists")
                    }
                    partial_paths = {
                        os.path.normcase(os.path.abspath(x["path"])): x["path"]
                        for x in result.get("succeeded", [])
                        if x.get("still_exists")
                    }
                    with STATE.lock:
                        if STATE.results:
                            STATE.results["disk"] = get_disk_usage("C:\\")
                            new_entries = []
                            for e in STATE.results.get("entries", []):
                                np = os.path.normcase(os.path.abspath(e["path"]))
                                if np in fully_removed:
                                    continue
                                if np in partial_paths:
                                    rm = remeasure_path(partial_paths[np])
                                    if rm.get("ok") and rm.get("exists"):
                                        e["size_bytes"] = rm["size_bytes"]
                                        e["file_count"] = rm["file_count"]
                                        e["modified"] = rm["modified"]
                                new_entries.append(e)
                            STATE.results["entries"] = new_entries
                            if "updates" in STATE.results:
                                STATE.results["updates"]["items"] = [
                                    u for u in STATE.results["updates"].get("items", [])
                                    if os.path.normcase(os.path.abspath(u["stale_item"])) not in fully_removed
                                ]
                            if "top_files" in STATE.results:
                                STATE.results["top_files"] = [
                                    f for f in STATE.results.get("top_files", [])
                                    if os.path.normcase(os.path.abspath(f["path"])) not in fully_removed
                                ]
                            _recompute_totals(STATE.results)
                            save_json_file(RESULTS_CACHE_PATH, STATE.results)
                    result["recycle_bin"] = get_recycle_bin_info("C:\\")
                self._send_json(result, status=200 if result.get("ok") else 400)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/rules":
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    self._send_json({"ok": False, "error": "Rules must be a JSON object."}, status=400)
                    return
                if os.path.isfile(RULES_PATH):
                    shutil.copy2(RULES_PATH, RULES_PATH + ".bak")
                save_json_file(RULES_PATH, body)
                self._send_json({"ok": True})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/recycle-bin/empty":
            res = empty_recycle_bin("C:\\")
            res["disk"] = get_disk_usage("C:\\")
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/ignore":
            try:
                body = self._read_json()
                target = str(body.get("path") or "").strip()
                action = str(body.get("action") or "add").lower()
                if not target:
                    self._send_json({"ok": False, "error": "Missing path."}, status=400)
                    return
                rules = STATE.load_rules()
                ignored = list(rules.get("ignored_paths") or [])
                norm_target = os.path.normcase(os.path.abspath(os.path.expandvars(target)))
                if action == "remove":
                    ignored = [p for p in ignored if os.path.normcase(os.path.abspath(os.path.expandvars(p))) != norm_target]
                else:
                    if not any(os.path.normcase(os.path.abspath(os.path.expandvars(p))) == norm_target for p in ignored):
                        ignored.append(target)
                rules["ignored_paths"] = ignored
                if os.path.isfile(RULES_PATH):
                    shutil.copy2(RULES_PATH, RULES_PATH + ".bak")
                save_json_file(RULES_PATH, rules)

                # Remove from live cached results if hiding
                if action != "remove":
                    with STATE.lock:
                        if STATE.results:
                            STATE.results["entries"] = [
                                e for e in STATE.results.get("entries", [])
                                if os.path.normcase(os.path.abspath(e["path"])) != norm_target
                            ]
                            STATE.results["top_files"] = [
                                f for f in STATE.results.get("top_files", [])
                                if os.path.normcase(os.path.abspath(f["path"])) != norm_target
                            ]
                            _recompute_totals(STATE.results)
                            save_json_file(RESULTS_CACHE_PATH, STATE.results)
                self._send_json({"ok": True, "ignored_paths": ignored})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/remeasure":
            try:
                body = self._read_json()
                target = str(body.get("path") or "").strip()
                if not target:
                    self._send_json({"ok": False, "error": "Missing path."}, status=400)
                    return
                res = remeasure_path(target)
                if res.get("ok"):
                    norm_t = os.path.normcase(os.path.abspath(target))
                    with STATE.lock:
                        if STATE.results:
                            if not res.get("exists"):
                                STATE.results["entries"] = [
                                    e for e in STATE.results.get("entries", [])
                                    if os.path.normcase(os.path.abspath(e["path"])) != norm_t
                                ]
                            else:
                                for e in STATE.results.get("entries", []):
                                    if os.path.normcase(os.path.abspath(e["path"])) == norm_t:
                                        e["size_bytes"] = res["size_bytes"]
                                        e["file_count"] = res["file_count"]
                                        e["modified"] = res["modified"]
                                        e["truncated"] = res.get("truncated", False)
                                        break
                            # Refresh totals
                            entries = STATE.results.get("entries", [])
                            safe_b = sum(e["size_bytes"] for e in entries if e["tier"] == "safe" and e.get("category") != "C:\\ Top-Level")
                            caut_b = sum(e["size_bytes"] for e in entries if e["tier"] == "caution" and e.get("category") != "C:\\ Top-Level")
                            STATE.results.setdefault("totals", {})["safe_bytes"] = safe_b
                            STATE.results["totals"]["caution_bytes"] = caut_b
                            STATE.results["disk"] = get_disk_usage("C:\\")
                            save_json_file(RESULTS_CACHE_PATH, STATE.results)
                self._send_json(res, status=200 if res.get("ok") else 400)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/history/clear":
            try:
                if os.path.isfile(CLEANUP_LOG_PATH):
                    os.remove(CLEANUP_LOG_PATH)
                self._send_json({"ok": True})
            except OSError as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/shutdown":
            self._send_json({"ok": True})
            threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start()
            return

        self._send_json({"error": "Not found"}, status=404)


def _find_free_port(preferred: int = 8765) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((LOCAL_HOST, preferred))
            return preferred
        except OSError:
            s.bind((LOCAL_HOST, 0))
            return int(s.getsockname()[1])


def _launch_app_window(url: str) -> None:
    """Open as a clean app-mode window in Edge/Chrome if available, else default browser."""
    if os.name == "nt":
        browser_candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ]
        for exe in browser_candidates:
            if os.path.isfile(exe):
                try:
                    subprocess.Popen([exe, f"--app={url}", "--window-size=1280,820"])
                    return
                except OSError:
                    continue
    webbrowser.open(url)


def main() -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    port = _find_free_port(8765)
    url = "http://" + LOCAL_HOST + ":" + str(port) + "/"
    server = ThreadingHTTPServer((LOCAL_HOST, port), Handler)

    print(f"C: Drive Cache Scanner & Cleaner running at {url}")
    print("Press Ctrl+C to stop.")

    no_browser = os.environ.get("CLEANER_NO_BROWSER") == "1"
    if not no_browser:
        threading.Timer(0.45, lambda: _launch_app_window(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
