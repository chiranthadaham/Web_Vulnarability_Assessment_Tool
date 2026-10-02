"""Authentication transport and session exposure without password guessing."""
from urllib.parse import parse_qsl, urlsplit
from detector_common import BaseDetector, request_identity


class AuthenticationDetector(BaseDetector):
    key, name = "authentication", "Authentication security"

    def analyze(self, ctx, result):
        result.notes.append("No password guessing or lockout testing. Logout invalidation requires an explicit authenticated workflow.")
        for form in ctx.crawl.forms:
            if any(item.get("type", "").lower() == "password" for item in form.inputs):
                result.checks_performed += 1
                if urlsplit(form.action).scheme == "http":
                    result.add(form.action, "Password form submits over HTTP", "Password input is sent to an HTTP form action.",
                        "Serve login pages and submit credentials only over HTTPS.", severity="High", confidence="High", method=form.method)
                elif urlsplit(form.source_url).scheme == "http":
                    result.add(form.source_url, "Password form served over HTTP", "Login form is delivered over plaintext HTTP even though its action uses HTTPS.",
                        "Serve the whole authentication workflow over HTTPS.", severity="Medium", confidence="High")
        for url, _ in ctx.pages():
            result.checks_performed += 1
            for name, value in parse_qsl(urlsplit(url).query):
                if name.lower() in ("phpsessid", "jsessionid", "sessionid", "session_id", "sid") and value:
                    result.add(url.split("?")[0], "Session-like identifier in URL", f"Query parameter {name} contains a session-like value; value withheld.",
                        "Use secure session cookies and avoid identifiers in URLs.", severity="Medium", parameter=name)
        cases = ctx.options.get("authentication_cases", [])
        for case in cases:
            url, marker = case.get("url"), case.get("protected_marker")
            if not ctx.active or not url or not marker or not ctx.engine.scope.allows(url):
                continue
            anonymous = request_identity(ctx, result, url, {})
            if anonymous is not None and anonymous.status_code == 200 and marker in anonymous.text:
                result.add(url, "Protected content available without authentication", "Configured protected-content marker returned in a fresh session with no credentials; content withheld.",
                    "Require authentication before returning protected resources.", severity="High", confidence="High")
        if not cases:
            result.coverage = "indicator_only"
            result.notes.append("Configure authentication_cases with protected URLs and markers to verify missing authentication.")
