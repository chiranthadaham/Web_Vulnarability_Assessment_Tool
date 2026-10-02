# Native desktop application source

The current WVA desktop app is built from this repository. To develop or run it,
install `requirements-native.txt` and run `python native_app.py`. No compilation
step is needed. The native app uses Tk and CustomTkinter with a background scan
thread and a main-thread UI update queue.

| Source | Responsibility |
| --- | --- |
| `native_app.py` | Rounded desktop interface, worker settings, scan/stop controls, charts, grouped findings, evidence, coverage, history, exports and WVA window icon |
| `native_rating.py` | Score/grade calculations, severity counts and incomplete-scan handling |
| `main.py` | Shared discovery, detection, verification, storage and reporting workflow; desktop entry point by default; `--web` opens the optional browser UI |
| `*_detector.py`, `detector_registry.py` | Separate vulnerability detection modules and registration |
| `http_engine.py`, `web_crawler.py`, `parallel_analysis.py` | Scoped requests, parallel crawling and independent evidence checks |
| `scan_control.py` | Cooperative cancellation |
| `config_manager.py`, `config/scanner.json` | Validated defaults and user settings |
| `database_manager.py` | SQLite scan history and finding records |
| `finding_normalizer.py`, `finding_manager.py`, `risk_manager.py`, `verifier.py` | Finding format, deduplication, prioritization and supported evidence rechecks |
| `report_generator.py`, `export_manager.py` | HTML/PDF reports and JSON/CSV exports |
| `assets/wva.svg`, `assets/wva.png`, `assets/wva.ico` | Editable WVA artwork, desktop logo and multi-resolution Windows icon |
| `tools/create_wva_icon.py` | Recreate raster/ICO assets from the code-drawn WVA design on Windows |
| `requirements-native.txt` | Native UI and scanner dependencies |
| `tests/` | Offline regression suite |

The original web interface and WebView launcher are retained as optional source
alternatives. The native UI does not use them. The optional
`build_native_windows.ps1` creates a distributable EXE only when explicitly run;
build folders, virtual environments, bytecode and scan output are ignored by Git.

## Verification

```powershell
python -m unittest discover -s tests -q
python native_app.py --smoke-test native-check.json
```

The smoke test opens a hidden native window and checks charts, scores, finding
details, history, PDF and all 27 detector modules using simulated HTTP responses.
It does not scan an external website. Remove `native-check.json` after reviewing
it; this is test output rather than application source.

User data stays under `%LOCALAPPDATA%\WebVulnerabilityAnalyzer`. The native UI
stores settings in `scanner.json`, results in `results/`, and logs under
`results/logs`. Source defaults are loaded from `config/scanner.json` when the
user profile has no settings yet.

Earlier application settings and scan history are copied to the Analyzer profile
on first launch when that profile does not yet exist. The old data is preserved.

Run `python main.py` to open the current desktop interface. Use
`python main.py --web` only for the optional browser interface.

## Discovery performance

Page and external JavaScript downloads share the configured concurrency ceiling.
Scripts on a single page can download together without waiting for each other.
Every HTML page is parsed once for comments, forms, links and script references.
No payloads, requests, pages or evidence checks are omitted by this optimization.
Active probes, SQL injection timing comparisons and verification remain sequential.
An offline eight-script fixture measured 0.330 s with one worker and 0.084 s with
four workers (3.93x for that fixture). Full scan speed depends on the website.

## Dual interfaces
Use Start-WVA.cmd for the native app and Start-Web.cmd for the browser dashboard.
Stop-Service.cmd cancels active web scans, saves results, then stops the managed web service.
Both use scan_profiles.py, native_rating.py and the same scanner/report modules.
The compiled folder includes matching editable source/support files and its additional EXE/runtime.

