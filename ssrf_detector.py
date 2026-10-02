"""SSRF candidates and optional controlled callback correlation."""
import uuid
from urllib.parse import urlsplit
from detector_common import BaseDetector, replace_parameter, passive_candidates


class SSRFDetector(BaseDetector):
    key, name = "ssrf", "Server-side request forgery"
    names = {"url", "uri", "endpoint", "callback", "webhook", "image_url", "feed", "proxy", "destination"}

    def analyze(self, ctx, result):
        passive_candidates(ctx, result, self.names, "A URL parameter alone does not prove SSRF. Internal hosts and cloud metadata are never probed.")
        callback = ctx.options.get("ssrf_callback_url")
        verifier = ctx.options.get("ssrf_callback_verifier")
        if not result.candidates:
            return
        if not ctx.active or not callback or not callable(verifier):
            result.coverage = "requires_configuration"
            result.notes.append("Provide ssrf_callback_url and a callback verifier function through detector_options for server-side correlation.")
            return
        if urlsplit(callback).scheme not in ("http", "https") or not urlsplit(callback).hostname:
            raise ValueError("SSRF callback must be a controlled HTTP(S) URL")
        attempted = False
        for url, parameter, _ in ctx.parameters(self.names):
            attempted = True
            token = uuid.uuid4().hex
            probe = ctx.request(result, "GET", replace_parameter(url, parameter, callback.rstrip("/") + "/" + token))
            if probe is not None and verifier(token):
                result.add(url, "Server-side request reached controlled callback", "Callback verifier correlated a unique request token; response reflection alone was not used as evidence.",
                    "Allowlist remote destinations and enforce address validation after DNS resolution.", severity="High", confidence="High", parameter=parameter)
        if not result.errors:
            result.coverage = "completed" if attempted else "indicator_only"
        result.notes.append("POST-only URL parameters are collected as candidates; this detector actively verifies GET candidates only.")
