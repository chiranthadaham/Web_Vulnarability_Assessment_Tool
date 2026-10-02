"""Repeatable arithmetic-only template evaluation checks."""
import secrets
from urllib.parse import parse_qsl, urlsplit
from detector_common import BaseDetector, replace_parameter


class SSTIDetector(BaseDetector):
    key, name = "ssti", "Server-side template injection"

    def analyze(self, ctx, result):
        candidates = {(url, name) for url in ctx.crawl.urls_with_params for name, _ in parse_qsl(urlsplit(url).query)}
        result.coverage = "not_applicable" if not candidates else "completed" if ctx.active else "indicator_only"
        for url, name in sorted(candidates):
            result.candidates.append({"url": url, "parameter": name})
            if not ctx.active:
                continue
            baseline = ctx.request(result, "GET", url)
            if baseline is None:
                continue
            for syntax in ("{{%s}}", "${%s}", "<%%=%s%%>"):
                matches = 0
                for _ in range(2):
                    left, right = secrets.randbelow(80000) + 10000, secrets.randbelow(80000) + 10000
                    payload = syntax % f"{left}*{right}"
                    expected = str(left * right)
                    probe = ctx.request(result, "GET", replace_parameter(url, name, payload))
                    if probe is not None and expected in probe.text and expected not in baseline.text and expected not in payload:
                        matches += 1
                if matches == 2:
                    result.add(url, "Repeatable server-side arithmetic evaluation", "Two independent arithmetic expressions returned their computed products, absent from the input and baseline. No template objects or commands were accessed.",
                        "Keep user input as template data rather than template source.", severity="High", confidence="High", parameter=name)
        result.notes.append("GET parameters and three common expression syntaxes only; arithmetic evidence does not establish code-execution impact.")
