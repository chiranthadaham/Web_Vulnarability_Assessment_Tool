"""Upload form analysis and optional harmless policy-verification cases."""
import uuid
from urllib.parse import urlsplit
from detector_common import BaseDetector


class FileUploadDetector(BaseDetector):
    key, name = "file_upload", "File upload security"

    def analyze(self, ctx, result):
        forms = [form for form in ctx.crawl.forms if any(item.get("type", "").lower() == "file" for item in form.inputs)]
        for form in forms:
            result.checks_performed += 1
            result.candidates.append({"url": form.action, "method": form.method, "fields": [item.get("name") for item in form.inputs if item.get("type") == "file"]})
            if urlsplit(form.action).scheme == "http":
                result.add(form.action, "Upload form uses plaintext transport", "File input form posts to an HTTP action.",
                    "Protect uploaded data with HTTPS.", severity="Medium", confidence="High", method=form.method)
        result.coverage = "indicator_only" if forms else "not_applicable"
        result.notes.append("HTML accept/size attributes cannot prove server-side enforcement. No files are uploaded unless explicit lab upload cases are configured.")
        for case in ctx.options.get("file_upload_cases", []):
            url, verifier = case.get("url"), case.get("acceptance_verifier")
            extension = case.get("forbidden_extension", "").lower().lstrip(".")
            if not ctx.active or not url or not callable(verifier) or extension not in {"txt", "html", "svg", "bin"} or not ctx.engine.scope.allows(url):
                result.notes.append("Upload case skipped: specify an in-scope URL, a non-executable test extension, and an acceptance verifier.")
                continue
            marker = "scanner-upload-" + uuid.uuid4().hex
            response = ctx.request(result, "POST", url, files={case.get("field", "file"): ("scanner-canary." + extension, marker.encode(), "text/plain")}, data=case.get("data", {}), allow_redirects=False)
            if response is not None and verifier(response, marker):
                result.add(url, "Configured upload restriction bypass", "Acceptance verifier confirmed a harmless file with an explicitly prohibited extension was stored; no executable content was used.",
                    "Enforce the documented file policy server-side and store uploads outside executable paths.", severity="Medium", confidence="High", method="POST", parameter=case.get("field", "file"))
            if not result.errors:
                result.coverage = "completed"
