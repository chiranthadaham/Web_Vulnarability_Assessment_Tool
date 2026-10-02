"""CSRF form and cookie analysis; missing tokens are not proof of CSRF."""
from detector_common import BaseDetector


class CSRFDetector(BaseDetector):
    key, name = "csrf", "Cross-site request forgery"

    def analyze(self, ctx, result):
        result.notes.append("Origin/Referer enforcement and token binding need an authorized cross-origin workflow; forms are not submitted by this detector.")
        state_forms = [form for form in ctx.crawl.forms if form.state_changing]
        result.coverage = "indicator_only" if state_forms else "not_applicable"
        for form in state_forms:
            result.checks_performed += 1
            tokens = [item for item in form.inputs if any(word in (item.get("name") or "").lower() for word in ("csrf", "authenticity", "nonce", "_token"))]
            if not tokens:
                result.add(form.action, "State-changing form has no visible CSRF token",
                    "No CSRF-specific input was found in the form; other protections have not been verified.",
                    "Use session-bound CSRF tokens and validate request origins; review SameSite cookies.",
                    method=form.method, description="This is an indicator, not confirmed CSRF.")
            for token in tokens:
                value = token.get("value") or ""
                if value and (len(value) < 8 or value.lower() in ("token", "csrf", "12345678")):
                    result.add(form.action, "Weak-looking CSRF token", "Token has a short or placeholder-like value; value is withheld.",
                        "Generate unpredictable tokens and bind them to the session.", parameter=token.get("name"), method=form.method)
