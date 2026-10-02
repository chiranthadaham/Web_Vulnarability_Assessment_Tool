"""Path-handling errors and optional lab canary verification."""
import re
import uuid
from detector_common import BaseDetector, replace_parameter, passive_candidates


class PathTraversalDetector(BaseDetector):
    key, name = "path_traversal", "Path traversal"
    names = {"file", "filename", "path", "page", "template", "document", "download", "folder"}

    def analyze(self, ctx, result):
        passive_candidates(ctx, result, self.names, "No operating-system files are read. Verification needs a lab file with a known non-sensitive canary.")
        canary = ctx.options.get("traversal_canary", {})
        for url, parameter, _ in ctx.parameters(self.names):
            if not ctx.active:
                continue
            configured = bool(canary.get("payload") and canary.get("expected"))
            payload = canary["payload"] if configured else "../scanner-missing-" + uuid.uuid4().hex + ".txt"
            baseline = ctx.request(result, "GET", url)
            probe = ctx.request(result, "GET", replace_parameter(url, parameter, payload))
            if baseline is None or probe is None:
                continue
            if configured and not result.errors:
                result.coverage = "completed"
            if configured and canary["expected"] in probe.text and canary["expected"] not in baseline.text and canary["expected"] not in payload:
                result.add(url, "Path traversal returned a lab canary", "Traversal input returned the configured lab marker absent from the baseline; marker content is withheld.",
                    "Resolve paths against an allowed base directory and reject paths escaping it.", severity="High", confidence="High", parameter=parameter)
            elif re.search(r"(?:failed to open stream|FileNotFoundError|No such file or directory)", probe.text, re.I) and not re.search(r"(?:failed to open stream|FileNotFoundError|No such file or directory)", baseline.text, re.I):
                result.add(url, "File-path error exposed by traversal input", "A nonexistent relative path triggered a file-system error absent from the baseline; traversal exploitability is unverified.",
                    "Validate paths and replace detailed file-system errors with generic messages.", parameter=parameter)
