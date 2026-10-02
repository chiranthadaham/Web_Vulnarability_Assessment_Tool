"""Observe OPTIONS and harmless TRACE; never issue PUT/PATCH/DELETE writes."""
from detector_common import BaseDetector


class HTTPMethodDetector(BaseDetector):
    key, name = "http_method", "HTTP method configuration"

    def analyze(self, ctx, result):
        if not ctx.active:
            result.coverage = "indicator_only"
            result.notes.append("Active method checks were not requested.")
            return
        for url, _ in ctx.pages():
            options = ctx.request(result, "OPTIONS", url, allow_redirects=False)
            if options is not None:
                methods = {name.strip().upper() for name in options.headers.get("Allow", "").split(",")}
                unusual = methods & {"PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}
                if unusual:
                    result.candidates.append({"url": url, "advertised_methods": sorted(unusual)})
            trace = ctx.request(result, "TRACE", url, headers={"X-Scanner-Method-Check": "scanner-method-canary"}, allow_redirects=False)
            if trace is not None and trace.status_code == 200 and "scanner-method-canary" in trace.text and "TRACE " in trace.text:
                result.add(url, "HTTP TRACE echoes request headers", "TRACE returned a request-line and the harmless canary header.",
                    "Disable TRACE when it is not explicitly required.", severity="Low", confidence="High", method="TRACE")
        result.notes.append("An advertised method is not a vulnerability. State-changing methods are not exercised.")
