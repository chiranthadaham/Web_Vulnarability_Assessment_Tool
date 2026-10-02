"""Shared evidence models and scoped helpers for vulnerability detectors.

Discovery inputs are a snapshot taken BEFORE active probes, so a detector does
not mistake another detector's injected text for pre-existing target evidence.
"""
import hashlib
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
import requests
from bs4 import BeautifulSoup


@dataclass
class DetectionResult:
    target: str
    detector: str
    findings: list = field(default_factory=list)
    errors: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    candidates: list = field(default_factory=list)
    checks_performed: int = 0
    coverage: str = "completed"

    def to_dict(self):
        return asdict(self)

    def add(self, url, title, evidence, recommendation, *, severity="Low",
            confidence="Medium", status="Potential", parameter=None, method="GET", description=""):
        signature = (url, title, parameter, evidence)
        if any((f["url"], f["vulnerability_type"], f["parameter"], f["evidence"]) == signature for f in self.findings):
            return
        self.findings.append({"finding_id": uuid.uuid4().hex, "url": url,
            "method": method, "parameter": parameter, "vulnerability_type": title,
            "severity": severity, "confidence": confidence, "status": status,
            "description": description, "evidence": evidence,
            "recommendation": recommendation, "detector": self.detector,
            "timestamp": datetime.now(timezone.utc).isoformat()})


@dataclass
class ScanContext:
    crawl: object
    engine: object
    responses: dict
    technologies: list = field(default_factory=list)
    javascript: dict = field(default_factory=dict)
    active: bool = False
    options: dict = field(default_factory=dict)
    extra_requests: int = 0

    @property
    def target(self):
        return self.crawl.target

    def pages(self):
        for url, response in self.responses.items():
            if self.engine.scope.allows(url):
                yield url, response

    def html(self):
        for url, response in self.pages():
            if "html" in response.headers.get("Content-Type", "").lower():
                yield url, response, BeautifulSoup(response.text, "html.parser")

    def parameters(self, names):
        """Return GET candidates once per URL/name; POST forms stay passive."""
        seen = set()
        for url in sorted(set(self.crawl.urls_with_params) | set(self.crawl.parameters)):
            for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
                if name.lower() in names and (url, name) not in seen and self.engine.scope.allows(url):
                    seen.add((url, name))
                    yield url, name, value

    def request(self, result, method, url, **kwargs):
        if not self.engine.scope.allows(url):
            result.notes.append("Out-of-scope candidate was not requested.")
            return None
        result.checks_performed += 1
        try:
            return self.engine.request(method, url, **kwargs)
        except requests.exceptions.RequestException as error:
            result.errors[f"{method} {url}"] = str(error)
            result.coverage = "partial"
            return None


def replace_parameter(url, name, value):
    parsed = urlsplit(url)
    values = [(key, value if key == name else item) for key, item in parse_qsl(parsed.query, keep_blank_values=True)]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(values), ""))


def evidence_digest(value):
    return "Content fingerprint SHA-256: " + hashlib.sha256(value.encode()).hexdigest()


def root_url(target, path):
    return urljoin(target, path)


def has_json(response):
    try:
        return response.json()
    except (ValueError, requests.exceptions.JSONDecodeError):
        return None


class BaseDetector:
    key = "base"
    name = "Base detector"

    def scan(self, context):
        result = DetectionResult(context.target, self.key)
        self.analyze(context, result)
        if result.errors:
            result.coverage = "partial"
        return result

    def analyze(self, context, result):
        raise NotImplementedError


def passive_candidates(context, result, names, explanation):
    result.candidates.extend({"url": url, "parameter": name, "method": "GET"}
                             for url, name, _ in context.parameters(names))
    for form in context.crawl.forms:
        for item in form.inputs:
            if (item.get("name") or "").lower() in names:
                result.candidates.append({"url": form.action, "parameter": item["name"], "method": form.method})
    result.checks_performed += len(result.candidates)
    result.coverage = "indicator_only" if result.candidates else "not_applicable"
    result.notes.append(explanation)


def request_identity(context, result, url, identity):
    """Isolate test-user cookies so they cannot leak into other detector probes."""
    from session_manager import SessionManager
    from http_engine import HTTPEngine
    remaining = None if context.engine.max_requests is None else context.engine.max_requests - context.engine.requests_sent - context.extra_requests
    if remaining is not None and remaining < 1:
        result.errors["Identity comparison"] = "Scan request budget exhausted"
        return None
    manager = SessionManager(headers=identity.get("headers"), cookies=identity.get("cookies"), auth=identity.get("auth"))
    engine = HTTPEngine(context.engine.scope, manager.session, timeout=context.engine.timeout,
                        delay=context.engine.delay, max_requests=remaining, cancel_event=getattr(context.engine,'cancel_event',None))
    try:
        result.checks_performed += 1
        return engine.get(url, allow_redirects=False)
    except requests.exceptions.RequestException as error:
        result.errors["Identity comparison"] = str(error)
        return None
    finally:
        context.extra_requests += engine.requests_sent
        manager.close()
