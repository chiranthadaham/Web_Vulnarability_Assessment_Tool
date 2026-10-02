"""Production debugger and unsafe browser-content configuration analysis."""
import re
from detector_common import BaseDetector


class MisconfigurationDetector(BaseDetector):
    key, name = "misconfiguration", "Application misconfiguration"

    def analyze(self, ctx, result):
        for url, response in ctx.pages():
            result.checks_performed += 1
            if re.search(r"Werkzeug Debugger|Django Version:.*?Exception Type:|Laravel.*?Ignition", response.text, re.I | re.S):
                result.add(url, "Development debugger exposed", "Response contains a framework-specific interactive/debug error interface signature.",
                    "Disable development/debug mode and restrict diagnostic interfaces in production.", severity="Medium", confidence="High")
            if response.headers.get("X-Debug-Token-Link") or response.headers.get("X-Debug-Token"):
                result.add(url, "Profiler/debug metadata exposed", "Response includes X-Debug-Token or X-Debug-Token-Link; token is withheld.",
                    "Disable production profiler headers and protect profiler routes.", severity="Low", confidence="High")
            content_type = response.headers.get("Content-Type", "").lower()
            if "application/json" in content_type and response.headers.get("X-Content-Type-Options", "").lower() != "nosniff":
                result.add(url, "JSON endpoint lacks MIME-sniffing protection", "JSON response has no X-Content-Type-Options: nosniff header.",
                    "Serve accurate content types and set X-Content-Type-Options: nosniff.", severity="Low", confidence="High")
