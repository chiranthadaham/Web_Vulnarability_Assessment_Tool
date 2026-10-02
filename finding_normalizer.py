"""Normalize detector records without upgrading their confidence or status."""
import hashlib
import json
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SEVERITIES = {'critical':'Critical','high':'High','medium':'Medium','low':'Low','informational':'Informational','info':'Informational'}


def canonical_url(url, parameter=None):
    try:
        parts = urlsplit(url)
        pairs = [(key, '<tested>' if parameter == key else value) for key, value in parse_qsl(parts.query, keep_blank_values=True)]
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or '/', urlencode(sorted(pairs)), ''))
    except ValueError:
        return url


class FindingNormalizer:
    def normalize(self, finding, detector, scan_id):
        record = dict(finding)
        title = str(record.get('title') or record.get('vulnerability_type') or 'Potential issue')
        url = str(record.get('url') or '')
        parameter = record.get('parameter') or None
        method = str(record.get('method') or 'GET').upper()
        signature = json.dumps([canonical_url(url, parameter), method, parameter, title.lower()], ensure_ascii=False)
        evidence = record.get('evidence', '')
        if not isinstance(evidence, str):
            evidence = json.dumps(evidence, ensure_ascii=False, default=str)
        record.update(finding_id=hashlib.sha256((scan_id + signature).encode()).hexdigest()[:24],
            scan_id=scan_id, title=title, vulnerability_type=title, url=url, method=method,
            parameter=parameter, category=str(record.get('category') or detector), detector=detector,
            severity=SEVERITIES.get(str(record.get('severity','Informational')).lower(),'Informational'),
            confidence=str(record.get('confidence') or 'Low').title(),
            status='Potential', verification_status='Not verified', evidence=evidence,
            evidence_items=[evidence] if evidence else [], sources=[detector],
            description=str(record.get('description') or ''),
            impact=str(record.get('impact') or 'Assess application-specific impact before treating this as confirmed.'),
            recommendation=str(record.get('recommendation') or 'Review and independently verify this finding.'),
            references=record.get('references') or [])
        record.pop('_dedup_key', None)
        if isinstance(record['references'],str):
            record['references'] = [record['references']]
        if record['confidence'] not in ('Low','Medium','High'):
            record['confidence'] = 'Low'
        record['review_status'] = 'Unreviewed'
        return record
