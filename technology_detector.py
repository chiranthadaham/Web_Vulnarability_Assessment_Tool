"""Evidence-based passive technology fingerprints; no CVE claims."""
import re
from bs4 import BeautifulSoup

class TechnologyDetector:
    def detect(self, responses):
        findings = {}
        def record(name, version, confidence, source, evidence):
            key = (name.lower(), version, source)
            findings[key] = {"name": name, "version": version, "confidence": confidence,
                             "source": source, "evidence": evidence[:200]}
        for url, response in responses.items():
            for match in re.finditer(r"(?:jQuery(?: JavaScript Library)?\s+v?)(\d+\.\d+(?:\.\d+)?)", response.text, re.I):
                record("jQuery", match.group(1), "Medium", url, "Library version banner")
            for header in ("Server", "X-Powered-By"):
                value = response.headers.get(header, "")
                for name, version in re.findall(r"([A-Za-z][A-Za-z0-9_.-]*)(?:/([0-9][A-Za-z0-9_.-]*))?", value):
                    record(name, version or None, "Medium", url + " header " + header, value)
            if "html" not in response.headers.get("Content-Type", "").lower():
                continue
            soup = BeautifulSoup(response.text, "html.parser")
            for script in soup.find_all("script", src=True):
                match = re.search(r"jquery[-/](\d+\.\d+(?:\.\d+)?)(?:[/.]|$)", script["src"], re.I)
                if match:
                    record("jQuery", match.group(1), "Low", url, script["src"])
            for meta in soup.find_all("meta"):
                if str(meta.get("name", "")).lower() == "generator":
                    value = meta.get("content", "")
                    match = re.match(r"(.+?)(?:\s+([0-9][\w.-]*))?$", value)
                    if match:
                        record(match.group(1), match.group(2), "Medium", url + " generator", value)
            markers = {"WordPress": ("/wp-content/", "/wp-includes/"), "Drupal": ("drupal-settings-json",),
                       "Next.js": ("/_next/",), "Angular": ("ng-version=",)}
            for name, indicators in markers.items():
                for indicator in indicators:
                    if indicator in response.text:
                        record(name, None, "Low", url, indicator)
        return list(findings.values())
