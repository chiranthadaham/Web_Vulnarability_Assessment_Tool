param([string]$Python='python')
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
& $Python -m pip install -r requirements-native.txt 'pyinstaller>=6,<7'
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
& $Python -m PyInstaller --noconfirm --clean --onedir --windowed --name WebVulnerabilityAnalyzer --icon 'assets/wva.ico' --add-data 'assets;assets' --add-data 'web/templates;web/templates' --add-data 'web/static;web/static' --add-data 'data;data' --add-data 'config;config' --collect-data customtkinter --collect-all certifi --collect-submodules packaging --exclude-module webview --exclude-module pythonnet --exclude-module clr_loader --exclude-module lxml --exclude-module numpy --exclude-module cryptography --exclude-module matplotlib --exclude-module pandas native_app.py
if ($LASTEXITCODE -ne 0) { throw 'Native Windows build failed.' }
Write-Output 'Native app ready in dist\WebVulnerabilityAnalyzer. Copy the entire folder.'
