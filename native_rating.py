"""A transparent, severity-led rating with diminishing duplicate penalties."""
from collections import Counter
from math import sqrt

LEVELS = ('Critical', 'High', 'Medium', 'Low', 'Informational')
WEIGHTS = {'Critical': 20, 'High': 12, 'Medium': 4, 'Low': 1, 'Informational': 0}

def assessment(scan):
    findings = scan.get('findings', [])
    counts = Counter(f.get('severity') if f.get('severity') in LEVELS else 'Informational' for f in findings)
    catalog = scan.get('detector_catalog', scan.get('detectors', {}))
    completed = sum(scan.get('detectors', {}).get(key, {}).get('coverage') == 'completed'
                    and not scan.get('errors', {}).get(key) for key in catalog)
    provisional = (scan.get('status') != 'completed' or completed < len(catalog) or not catalog
                   or scan.get('intensity', {}).get('level', 4) < 4)
    available = scan.get('status') in ('completed', 'partial') and scan.get('crawl') is not None
    score = max(0, round(100 - sum(WEIGHTS[level] * sqrt(counts[level]) for level in LEVELS)))
    if counts['Critical']: score = min(score, 59)
    elif counts['High']: score = min(score, 79)
    grade = 'A' if score >= 90 else 'B' if score >= 80 else 'C' if score >= 70 else 'D' if score >= 60 else 'F'
    risk = next((level for level in LEVELS[:4] if counts[level]), 'No issues detected')
    return {'score': score if available else None, 'grade': grade if available else '—',
            'provisional': provisional, 'counts': {level: counts[level] for level in LEVELS},
            'completed': completed, 'total': len(catalog), 'risk': risk}
