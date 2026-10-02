"""Transparent prioritization scores; deliberately not labeled CVSS."""
from collections import Counter


class RiskManager:
    weights = {'Informational':0.0,'Low':2.5,'Medium':5.0,'High':7.5,'Critical':10.0}
    confidence = {'Low':0.5,'Medium':0.75,'High':1.0}

    def assess(self, findings):
        for finding in findings:
            base = self.weights.get(finding['severity'],0)
            factor = self.confidence.get(finding.get('confidence'),0.5)
            finding['risk_score'] = round(base * factor, 2)
            finding['risk_method'] = 'Heuristic priority = reported severity weight × evidence confidence; not CVSS'
            finding['risk_basis'] = {'severity_weight':base,'confidence_factor':factor,
                                     'verification_status':finding.get('verification_status','Not verified')}
        findings.sort(key=lambda item: (-item['risk_score'],item['title'],item['url']))
        counts = Counter(finding['severity'] for finding in findings)
        verification = Counter(finding.get('verification_status','Not verified') for finding in findings)
        return {'total_findings':len(findings), 'by_severity':{key:counts[key] for key in reversed(tuple(self.weights))},
                'by_verification':dict(verification), 'highest_priority_score':max((f['risk_score'] for f in findings), default=0),
                'method':'Heuristic prioritization, not CVSS or proof of exploitability'}
