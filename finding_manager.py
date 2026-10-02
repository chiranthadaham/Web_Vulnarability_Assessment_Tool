"""Merge repeated records while preserving evidence, sources and techniques."""
from finding_normalizer import FindingNormalizer


class FindingManager:
    def __init__(self, scan_id):
        self.scan_id = scan_id
        self.normalizer = FindingNormalizer()

    def collect(self, detectors):
        merged = {}
        for detector, result in detectors.items():
            for raw in result.get('findings', []):
                finding = self.normalizer.normalize(raw, detector, self.scan_id)
                key = finding['finding_id']
                if key not in merged:
                    finding['techniques'] = [raw['technique']] if raw.get('technique') else []
                    merged[key] = finding
                    continue
                existing = merged[key]
                for name in ('evidence_items','sources','references'):
                    for value in finding[name]:
                        if value not in existing[name]:
                            existing[name].append(value)
                if raw.get('technique') and raw['technique'] not in existing['techniques']:
                    existing['techniques'].append(raw['technique'])
                # Keep the highest reported severity, never manufacture a higher one.
                order = ['Informational','Low','Medium','High','Critical']
                if order.index(finding['severity']) > order.index(existing['severity']):
                    existing['severity'] = finding['severity']
        return list(merged.values())
