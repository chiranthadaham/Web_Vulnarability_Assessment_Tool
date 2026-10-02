"""Recognize inclusion errors and verify only configured non-sensitive lab files."""
import re
import uuid
from detector_common import BaseDetector, replace_parameter, passive_candidates


class FileInclusionDetector(BaseDetector):
    key, name = "file_inclusion", "File inclusion"
    names = {"include", "inc", "page", "template", "view", "module", "file"}

    def analyze(self, ctx, result):
        passive_candidates(ctx, result, self.names, "LFI/RFI execution is not assumed from parameter names. Optional inclusion_canary requires a controlled lab file.")
        canary = ctx.options.get("inclusion_canary", {})
        pattern = r"(?:include|require)(?:_once)?\([^\n]*?(?:failed|warning)|TemplateNotFound|template (?:not found|does not exist)"
        for url, parameter, _ in ctx.parameters(self.names):
            if not ctx.active:
                continue
            payload = canary.get("payload") or "scanner-missing-" + uuid.uuid4().hex + ".txt"
            baseline = ctx.request(result, "GET", url)
            probe = ctx.request(result, "GET", replace_parameter(url, parameter, payload))
            if baseline is None or probe is None:
                continue
            expected = canary.get("expected")
            if expected and not result.errors:
                result.coverage = "completed"
            if expected and expected not in payload and expected in probe.text and expected not in baseline.text:
                result.add(url, "File inclusion returned a lab canary", "Configured lab inclusion marker appeared only in the test response; content is withheld.",
                    "Use fixed template identifiers and disable user-controlled remote includes.", severity="High", confidence="High", parameter=parameter)
            elif re.search(pattern, probe.text, re.I) and not re.search(pattern, baseline.text, re.I):
                result.add(url, "User-controlled include/template error", "A nonexistent file identifier produced an inclusion-specific error absent from the baseline.",
                    "Use an allowlist of templates and suppress implementation details in errors.", parameter=parameter)
