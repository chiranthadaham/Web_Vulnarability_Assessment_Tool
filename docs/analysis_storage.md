# Analysis, storage and supporting programs

The single **Test Website** button runs discovery and detection, normalizes and
merges findings, rechecks supported evidence, scores risk, stores the result and
generates reports. Install dependencies with `python -m pip install -r requirements.txt`.

| Program | Purpose |
| --- | --- |
| finding_normalizer.py | Consistent finding fields and stable per-scan identifiers |
| finding_manager.py | Merge duplicate findings while preserving evidence and sources |
| verifier.py | Recheck supported GET evidence; distinguish reproduced, not reproduced and unverified findings |
| risk_manager.py | Transparent severity/confidence prioritization and summary counts |
| database_manager.py | Transactional SQLite scans, URLs, parameters, technologies, findings and CVEs; review status and filters |
| report_generator.py | Escaped standalone HTML and PDF reports |
| export_manager.py | Atomic JSON and formula-safe CSV exports, coordinated reports |
| config_manager.py | Validate and save configuration |
| logger.py | Rotating logs with basic credential redaction |
| rate_limiter.py | Shared request pacing without a default request-count cap |
| plugin_manager.py | Register explicitly configured trusted local detector plugins |
| notification_manager.py | Local completion events, with no external messaging |
| session_manager.py | Shared sessions, credentials, headers and cookies |

## Results and history

`results/scanner.db` stores new scans. Each scan folder contains `scan_results.json`,
`findings.csv`, `report.html`, optional `report.pdf`, and crawl exports. Dashboard
history and downloads are restricted to the owning browser session. The persistent
`results/dashboard_session.key` lets session cookies survive server restarts.
Deleting cookies removes dashboard access to that history; local files remain.
Older file-only scans are not automatically imported. Reports can contain sensitive
URLs and evidence: basic logging redaction does not sanitize every saved artifact.

`results/completion_events.jsonl` contains local completion events. Logs are rotated
in `results/logs`. No email, chat or webhook notification is sent.

## Interpretation and configuration

Risk scores use severity multiplied by confidence; they are heuristic priorities,
not CVSS scores. Reproduced evidence does not confirm application-specific impact.
Follow-up verification supports open redirects, command injection, template injection,
CORS, HTTP methods and configured SSRF, XXE, authorization and authentication checks.
POST forms are not replayed by the verifier. Unsupported checks, including XSS
execution and SQL injection impact, require independent assessment.

`config/scanner.json` controls timeouts, request delay, optional crawl/request caps,
verification, PDF generation and explicitly trusted plugin files. Defaults leave
page, depth and request caps unset. ReportLab supplies PDF export; when it is missing,
the other exports remain available with a warning. Plugins execute local Python code
and must expose `DETECTOR_CLASS`; they are loaded only when explicitly configured.

Run offline verification with `python -m unittest discover -s tests -v`.
