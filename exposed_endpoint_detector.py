"""Discover admin interfaces and recognize exposed diagnostic content."""
import re
from urllib.parse import urlsplit
from detector_common import BaseDetector, root_url, has_json


class ExposedEndpointDetector(BaseDetector):
    key, name = "exposed_endpoint", "Exposed endpoints"

    def analyze(self, ctx, result):
        urls = set(ctx.crawl.urls) | set(ctx.crawl.js_endpoints)
        if ctx.active:
            urls.update(root_url(ctx.target, path) for path in ("/admin", "/debug", "/metrics", "/actuator/env", "/swagger.json", "/openapi.json"))
        for url in sorted(urls):
            if not ctx.engine.scope.allows(url) or not re.search(r"/(?:admin|debug|metrics|actuator|swagger|openapi)(?:[/.]|$)", urlsplit(url).path):
                continue
            baseline = ctx.responses.get(url)
            response = baseline if baseline is not None else ctx.request(result, "GET", url, allow_redirects=False) if ctx.active else None
            if response is None or response.status_code != 200:
                continue
            result.candidates.append({"url": url, "status_code": response.status_code})
            result.checks_performed += 1
            if re.search(r"(?m)^# (?:HELP|TYPE) [a-zA-Z_:][\w:]* ", response.text):
                result.add(url, "Public operational metrics", "Response contains Prometheus metric declarations, not merely an HTTP 200 page.",
                    "Restrict diagnostic metrics to authorized monitoring clients.", severity="Low", confidence="High")
            document = has_json(response)
            if isinstance(document, dict) and document.get("propertySources") and ("/actuator" in urlsplit(url).path):
                result.add(url, "Public application environment endpoint", "Actuator response exposes propertySources; values withheld.",
                    "Restrict environment endpoints and redact configuration values.", severity="Medium", confidence="High")
        result.notes.append("Accessible login pages, health endpoints and public API documentation are candidates, not automatically vulnerabilities.")
