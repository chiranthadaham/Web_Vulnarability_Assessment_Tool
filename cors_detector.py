"""Compare CORS policy with a controlled foreign Origin header."""
import uuid
from detector_common import BaseDetector


class CORSDetector(BaseDetector):
    key, name = "cors", "Cross-origin resource sharing"

    def analyze(self, ctx, result):
        for url, baseline in ctx.pages():
            result.checks_performed += 1
            origin = baseline.headers.get("Access-Control-Allow-Origin", "")
            credentials = baseline.headers.get("Access-Control-Allow-Credentials", "").lower()
            if origin == "*" and credentials == "true":
                result.add(url, "Invalid wildcard credentialed CORS policy", "Access-Control-Allow-Origin is * with Access-Control-Allow-Credentials: true. Browsers reject this combination; it is not proof of credential exposure.",
                    "Use explicit approved origins with credentials, or disable credentials for public resources.", severity="Informational", confidence="High")
            if not ctx.active:
                continue
            canary = "https://" + uuid.uuid4().hex + ".scanner-check.invalid"
            probe = ctx.request(result, "GET", url, headers={"Origin": canary}, allow_redirects=False)
            if probe is not None and probe.headers.get("Access-Control-Allow-Origin") == canary and probe.headers.get("Access-Control-Allow-Credentials", "").lower() == "true":
                result.add(url, "Foreign origin accepted with credentials", "A unique untrusted Origin was reflected in Access-Control-Allow-Origin with credentials enabled.",
                    "Validate origins against an explicit allowlist; verify impact using authorized authenticated content.", severity="Medium", confidence="High")
        result.notes.append("Credentialed origin reflection is a policy finding; sensitive-data impact requires an authenticated browser test.")
