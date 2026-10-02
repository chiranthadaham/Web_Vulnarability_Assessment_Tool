@echo off
setlocal
cd /d "%~dp0"
if exist "WebVulnerabilityAnalyzer\WebVulnerabilityAnalyzer.exe" (
    "WebVulnerabilityAnalyzer\WebVulnerabilityAnalyzer.exe" --stop-service --open-browser %*
) else if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" main.py --stop-service %*
) else (
    python main.py --stop-service %*
)
if errorlevel 1 pause
