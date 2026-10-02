# Web Vulnerability Analyzer

A native Windows application for website security assessments. The editable
Python source in this repository powers the standalone Windows EXE.

## Run from source

Install Python 3.12 with Tcl/Tk, then run these commands in this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-native.txt
.\.venv\Scripts\python.exe main.py
```

After setup, double-click `Start-WVA.cmd`. The desktop interface opens directly. `Start-Web.cmd` opens the browser dashboard, and
`Stop-Service.cmd` stops its local service and saves collected scan results.
You can also use `python main.py --web` or `python main.py --stop-service`.
Source execution needs Python and the listed dependencies; the compiled package
bundles its own runtime. Keep the EXE and its entire `_internal` folder together.

## Scan intensity

| Level | Discovery | Probes |
| --- | --- | --- |
| Quick | Up to 20 pages, depth 2 | Basic XSS probes; SQL timing tests omitted |
| Balanced | Up to 75 pages, depth 4 | Expanded XSS probes; SQL timing tests omitted |
| Deep | Up to 250 pages, depth 8 | All enabled probes, including SQL timing tests |
| Maximum (default) | Unlimited pages and depth | All enabled probes |

One **Test Website** button starts the assessment. Every level runs all 27
detector modules; lower intensity reduces discovery and/or probe coverage.
Reduced-intensity results are provisional. Some detectors need additional
application-specific configuration to test their full workflow.

**Settings** controls 1–32 concurrent discovery requests. Page and script
downloads share that ceiling. Active probes and timing comparisons remain
sequential to preserve session behavior and timing evidence. **Stop Scan** saves
collected results after requests already in flight finish or time out.

Right-click input fields for cut, copy, paste and select all. Filter findings by
risk and category, open prior scans from **History**, and export JSON, CSV, HTML
or PDF reports. The **Coverage** tab explains incomplete or unsupported checks.

## Scoring

Scores start at 100. Subtract the severity weight multiplied by the square root
of the finding count at that severity: critical 20, high 12, medium 4, low 1.
Informational findings have no penalty. Critical findings cap the score at 59;
high findings cap it at 79. Grades: A ≥90, B ≥80, C ≥70, D ≥60, F <60.

Incomplete and reduced-intensity assessments are provisional. Failed and
cancelled scans are ungraded. Scores are heuristics, not CVSS or a guarantee that
a website is secure. Reproduced evidence still needs application-specific impact
assessment. Static discovery can miss browser-generated pages and endpoints.

## Source layout

- `main.py`: shared scan workflow and desktop entry point.
- `native_app.py`, `native_rating.py`, `scan_profiles.py`: interface, scoring and intensity.
- `*_detector.py`, `detector_registry.py`, `detector_common.py`: modular checks.
- Discovery, transport, scope and session modules: crawl and request handling.
- Analysis, verification, storage and export modules: results and reports.
- `assets/`, `config/`, `data/`: required icons, report fonts, defaults and advisory data.
- `requirements*.txt`: dependencies needed for source setup.

Settings and saved scans live under `%LOCALAPPDATA%\WebVulnerabilityAnalyzer`.
Earlier application data is preserved and copied into that profile on first
launch when needed. The repository contains no EXE, bundled Python runtime or
generated reports. Both interfaces share the scanner, intensity levels, scoring
and report exports. The compiled folder also carries matching editable source and
support files, plus its bundled EXE/runtime. Only assess websites you are authorized to test; active probes
can submit forms and change application data.
