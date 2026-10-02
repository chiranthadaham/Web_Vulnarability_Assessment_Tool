"""Verify off-site redirect destinations without following them."""
import uuid
from urllib.parse import urljoin
from detector_common import BaseDetector, replace_parameter


class OpenRedirectDetector(BaseDetector):
    key, name = "open_redirect", "Open redirects"
    names = {"next", "url", "redirect", "return", "return_url", "redirect_url", "destination", "continue", "redirect_to"}

    def analyze(self, ctx, result):
        candidates = list(ctx.parameters(self.names))
        if not candidates:
            result.coverage = "not_applicable"
        elif not ctx.active:
            result.coverage = "indicator_only"
        for url, parameter, _ in candidates:
            result.candidates.append({"url": url, "parameter": parameter})
            if not ctx.active:
                continue
            destination = "https://scanner-check.invalid/" + uuid.uuid4().hex
            baseline = ctx.request(result, "GET", url, allow_redirects=False)
            probe = ctx.request(result, "GET", replace_parameter(url, parameter, destination), allow_redirects=False)
            if baseline is None or probe is None:
                continue
            location = urljoin(probe.url, probe.headers.get("Location", ""))
            if probe.status_code in (301, 302, 303, 307, 308) and location == destination:
                result.add(url, "User-controlled external redirect", f"Changing {parameter} produced HTTP {probe.status_code} with Location pointing to a unique scanner canary host; redirect was not followed.",
                    "Allow only approved relative destinations or validate redirect origins.", severity="Medium", confidence="High", parameter=parameter)
        result.notes.append("GET redirect parameters only; JavaScript redirects and POST-only flows are not executed.")
