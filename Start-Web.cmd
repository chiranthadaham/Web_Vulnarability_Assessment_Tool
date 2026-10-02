@echo off
setlocal
cd /d "%~dp0"
if exist "WebVulnerabilityAnalyzer\WebVulnerabilityAnalyzer.exe" (
    "WebVulnerabilityAnalyzer\WebVulnerabilityAnalyzer.exe" --web --open-browser %*
) else if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" main.py --web --open-browser %*
) else (
    python main.py --web --open-browser %*
)
if errorlevel 1 pause
