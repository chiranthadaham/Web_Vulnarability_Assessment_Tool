"""Access-control comparisons between explicitly configured lab identities."""
import re
from detector_common import BaseDetector, request_identity


class AuthorizationDetector(BaseDetector):
    key, name = "authorization", "Authorization and access control"

    def analyze(self, ctx, result):
        for url, _ in ctx.pages():
            if re.search(r"/(?:admin|account|profile|users?)(?:/|$)", url) or re.search(r"/(?:api/)?\w+/\d+(?:[/?]|$)", url):
                result.candidates.append({"url": url})
        cases = ctx.options.get("authorization_cases", [])
        if not ctx.active or not cases:
            result.coverage = "requires_configuration"
            result.notes.append("IDOR/BOLA verification requires authorization_cases: URL, protected_marker, allowed_identity and denied_identity. A public admin page or HTTP 200 alone is not broken access control.")
            return
        for case in cases:
            url, marker = case.get("url"), case.get("protected_marker")
            if not url or not marker or not ctx.engine.scope.allows(url) or "allowed_identity" not in case or "denied_identity" not in case:
                result.notes.append("An incomplete or out-of-scope access-control case was skipped.")
                result.coverage = "requires_configuration"
                continue
            allowed = request_identity(ctx, result, url, case["allowed_identity"])
            denied = request_identity(ctx, result, url, case["denied_identity"])
            if allowed is None or denied is None:
                continue
            if allowed.status_code == 200 and denied.status_code == 200 and marker in allowed.text and marker in denied.text:
                result.add(url, "Protected resource returned to unauthorized test identity", "Both allowed and denied identities received the configured protected-content marker; credentials and content withheld.",
                    "Enforce server-side role and object ownership checks for every request.", severity="High", confidence="High")
