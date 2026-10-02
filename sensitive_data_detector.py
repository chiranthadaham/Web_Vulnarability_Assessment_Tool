"""Sensitive-data pattern checks with redacted evidence only."""
import re
from detector_common import BaseDetector, evidence_digest


class SensitiveDataDetector(BaseDetector):
    key, name = "sensitive_data", "Sensitive data exposure"
    patterns = {
        "Private key": (r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", "High"),
        "AWS access key identifier": (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "Medium"),
        "GitHub token-like value": (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "High"),
        "Assigned credential-like value": (r"(?i)(?:api[_-]?key|client[_-]?secret|password|access[_-]?token)['\"]?\s*[=:]\s*['\"]([^'\"\s<>]{12,})['\"]", "Medium"),
        "Database URL with credentials": (r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s:/]+:[^\s@]+@[^\s'\"<>]+", "High"),
    }

    def analyze(self, ctx, result):
        for url, response in ctx.pages():
            result.checks_performed += 1
            for label, (pattern, severity) in self.patterns.items():
                matches = list(re.finditer(pattern, response.text))
                real = [match for match in matches if not re.search(r"example|placeholder|your[_-]|changeme|dummy|test[_-]|\*{3}", match.group(0), re.I)]
                if real:
                    result.add(url, "Possible " + label.lower() + " exposure", f"{len(real)} pattern match(es); values redacted. " + evidence_digest(real[0].group(0)),
                        "Verify the value, remove public exposure, and rotate credentials if they are real.", severity=severity, confidence="Medium")
            addresses = re.findall(r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", response.text)
            if addresses:
                result.add(url, "Internal address information exposed", f"Found {len(set(addresses))} private-address strings; addresses withheld.",
                    "Review whether internal infrastructure details should be public.", severity="Informational", confidence="Low")
        result.notes.append("Patterns do not validate live credentials. Public email addresses are not automatically classified as vulnerabilities.")
