"""Application profile location, preserving data from earlier releases."""
import os
from pathlib import Path
import shutil


def user_directory():
    base = Path(os.environ.get('LOCALAPPDATA', Path.home() / 'AppData' / 'Local'))
    current = base / 'WebVulnerabilityAnalyzer'
    legacy = base / 'WebVulnerabilityDetector'
    if not current.exists() and legacy.is_dir():
        shutil.copytree(legacy, current)
    return current