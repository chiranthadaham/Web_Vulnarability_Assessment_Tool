"""Non-destructive POSIX output-marker checks; no file access or persistence."""
import uuid
from detector_common import BaseDetector, replace_parameter, passive_candidates


class CommandInjectionDetector(BaseDetector):
    key, name = "command_injection", "Command injection"
    names = {"host", "ping", "ip", "command", "exec", "cmd", "process"}

    def analyze(self, ctx, result):
        passive_candidates(ctx, result, self.names, "Checks only GET parameters with POSIX printf markers. No OS files, credentials, or network callbacks are accessed.")
        for url, parameter, original in ctx.parameters(self.names):
            if not ctx.active:
                continue
            baseline = ctx.request(result, "GET", url)
            if baseline is None:
                continue
            matches = 0
            for _ in range(2):
                left, right = uuid.uuid4().hex, uuid.uuid4().hex
                expected = left + right
                payload = original + ";printf '%s%s' '" + left + "' '" + right + "'"
                probe = ctx.request(result, "GET", replace_parameter(url, parameter, payload))
                if probe is not None and expected in probe.text and expected not in baseline.text:
                    matches += 1
            if matches == 2:
                result.add(url, "Command output markers returned in two tests", "Two independently generated concatenated printf markers appeared in responses; neither complete marker was present in the input or baseline.",
                    "Avoid shell invocation and pass validated arguments directly to subprocess APIs.", severity="High", confidence="High", parameter=parameter)
        if result.candidates and ctx.active and not result.errors:
            result.coverage = "completed"
