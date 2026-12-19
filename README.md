<p align="center">
  <img src="logo.svg" width="84" height="84" alt="C: Drive Cache Cleaner logo" />
</p>

# C: Drive Cache Cleaner

A lightweight, local-first, on-demand Windows desktop utility for reclaiming C: drive space safely on constrained-storage machines. Built with the **Python 3 standard library** and a responsive **dark-mode HTML/CSS/JS UI** that auto-launches in Edge or Chrome app mode—with **zero background daemons** and **zero required dependencies**.

---

## Quick Start

1. Double-click **`launch.bat`** (or run `python server.py` in this folder).
2. Click **Quick Scan** (2–5s) to inspect hot cache zones, AI/browser caches, leftover updaters, and developer package caches—or click **Full C: Scan** for drive-wide folder totals and **Top 50 Largest Files**.
3. Check the items you want (or click **Select All** / **Dev Caches**), then click **Review & Clean** to preview exact reclaimable space and running-app lock warnings before anything is removed.

> **Admin permissions?** Not required. Normal user permissions cover `%LOCALAPPDATA%`, `%APPDATA%`, `%TEMP%`, `.cache`, `.ollama`, Uninstall Registry reads, `Get-AppxPackage`, File Explorer, permanent cache deletion, and Recycle Bin actions. Protected system folders are skipped automatically.

---

## Safety Tiers & How Cleaning Works

Classification is strictly rule-based via `rules.json` (unknown folders always default to **Review First**, never **Safe**):

| Tier | What's Included | What Happens on Clean |
| :--- | :--- | :--- |
| **Safe** (Green) | Regenerable caches: `Temp`, `Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `logs`, `Crashpad`, `npm-cache`, `pip\cache`, `uv\cache`, `winget`, superseded Squirrel `app-x.y.z` folders, pending updater payloads | **Deleted permanently** to free C: space immediately. Walks folders bottom-up so a single locked file (e.g., in `Windows Temp`) won't abort cleaning the rest of the folder. |
| **Review First** (Amber) | Trade-off items: Ollama LLM weights, browser cookies/sessions, Playwright drivers, Downloads installers older than 14 days, unmatched/leftover app folders | **Moved to the Windows Recycle Bin** only after an extra confirmation checkbox. Use the **Empty** button in the sidebar footer to empty the Recycle Bin and reclaim space. |
| **Protected** (Red) | `C:\Windows`, `System32`, `WinSxS`, `Program Files`, `Documents`, `Desktop`, `.ssh`, password vaults | **Strictly locked** (checkboxes disabled in UI and hard-blocked in `cleaner.py`). |

---

## Features & Shortcuts

- **Two Scan Modes:**
  - **Quick Scan:** Targets user cache hot zones, tracked AI/browser apps (Ollama, OpenCode, Antigravity, Comet, BrowserOS Neo, ChatGPT, Claude, Gemini, OpenBot), leftover updaters, and dev caches.
  - **Full C: Scan:** Walks `C:\` safely (skipping symlinks/junctions and `PermissionError`) and populates **Top 50 Largest Files**.
- **Top 5 Space Hogs:** Proportional mini-bar on **Overview** highlighting your five biggest reclaimable folders—click any bar to filter straight to it.
- **Growth Since Last Scan:** Saves a lightweight snapshot after each scan and displays `+` / `-` deltas per folder.
- **Per-Row Actions:**
  - **Open:** Launches File Explorer directly in the foreground at that folder or file.
  - **Re-measure (`↻`):** Re-checks a single folder's size after you close an app, without re-running a full scan.
  - **Hide / Ignore Forever (eye-off):** Adds the path to `ignored_paths` in `rules.json` so future scans skip it. Restore anytime under **History → Hidden / Ignored Folders**.
  - **Copy Path:** One-click clipboard copy next to every path.
- **Expandable History:** Click any past cleanup run in **History** to inspect exact cleaned paths and any skipped/locked file errors.
- **Responsive & Collapsible Sidebar:** Collapses to a `64px` icon rail (saved in `localStorage`) and adapts cleanly down to narrow windows.
- **Keyboard Shortcuts:**
  - `Ctrl+K` — focus the search box on the active tab
  - `Esc` — close any open modal (clicking outside a modal also closes it)

---

## Project File Map

| File / Folder | Required? | Purpose |
| :--- | :--- | :--- |
| `launch.bat` | Yes | One-click Windows launcher (`py -3 server.py` / `python server.py`) |
| `server.py` | Yes | Local `127.0.0.1` HTTP server, REST API, and Edge/Chrome app-mode launcher |
| `apps.py` | Yes | Win32 Registry + Microsoft Store (`Get-AppxPackage`) discovery & leftover detection |
| `scanner.py` | Yes | Quick Scan, Full C: Scan, 3-tier classifier, growth deltas & Top 50 Largest Files |
| `updates.py` | Yes | Superseded Squirrel/Electron versions, stale installers & dev package caches |
| `cleaner.py` | Yes | Red-tier lock, preview & process lock checks, permanent delete, Recycle Bin API, foreground Explorer & re-measure |
| `rules.json` | Yes | Editable 3-tier safety rules, tracked apps, process map, and `ignored_paths` |
| `index.html` | Yes | Single-file dark-mode UI (vanilla HTML/CSS/JS) |
| `README.md` | Optional | Documentation (this file) |

---

## Optional Packages

The app runs out of the box using only Python 3's standard library and native Windows Shell APIs (`SHFileOperationW`, `SHQueryRecycleBinW`, `SHEmptyRecycleBinW`, `tasklist`). Installing these optional packages is supported automatically if present:

```bat
pip install send2trash psutil
```

---

## Customizing Rules (`rules.json`)

Open **History → Advanced: Edit Safety Rules (rules.json)** inside the app (or edit `rules.json` directly). Saving automatically writes a `rules.json.bak` backup first. Key fields:

- `installer_stale_days`: Age threshold (default `14` days) for flagging installers in `Downloads`.
- `orphan_min_size_mb`: Minimum folder size (default `25` MB) before flagging unmatched AppData folders as possible leftovers.
- `ignored_paths`: Paths hidden via the row eye-off button.
- `protected_paths` / `safe_path_fragments` / `caution_path_fragments`: Path-matching rules for the 3 safety tiers.

---

## Privacy & Security

- Binds strictly to `127.0.0.1` (localhost only—not reachable from your network).
- Zero telemetry, zero background services, and zero external API calls (only Google Fonts CSS is optionally loaded for `Inter` / `JetBrains Mono`, with local `Segoe UI` / `Consolas` fallbacks offline).
- Every deletion path is validated server-side against `protected_paths` and drive-root guards before any file operation runs.
