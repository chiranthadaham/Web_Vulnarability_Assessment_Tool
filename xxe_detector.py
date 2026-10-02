"""Passive XML-processing and entity-handling indicators; no external entity reads."""
import re
import uuid
from xml.sax.saxutils import quoteattr
from urllib.parse import urlsplit
from detector_common import BaseDetector


class XXEDetector(BaseDetector):
    key, name = "xxe", "XML external entity risks"

    def analyze(self, ctx, result):
        for url, response in ctx.pages():
            content_type = response.headers.get("Content-Type", "").lower()
            if "xml" in content_type or re.search(r"/(?:soap|xml|wsdl)(?:[/.]|$)", urlsplit(url).path, re.I):
                result.candidates.append({"url": url, "content_type": content_type})
                result.checks_performed += 1
            if re.search(r"(?:external entity|entity expansion|DOCTYPE).{0,80}(?:disabled|forbidden|not allowed)", response.text, re.I):
                result.notes.append("Response at an XML candidate mentions rejected entity processing; this is not proof all XML inputs are protected.")
            elif re.search(r"(?:failed to load external entity|EntityRef: expecting|ExternalSubset)", response.text, re.I):
                result.add(url, "XML parser implementation details exposed", "Baseline response contains an entity/parser error signature; no file or network entity was requested.",
                    "Disable DTDs and external entity resolution, and suppress parser internals in responses.", severity="Low", confidence="Medium")
        result.coverage = "indicator_only" if result.candidates or result.findings else "not_applicable"
        result.notes.append("XXE exploitability requires xxe_cases and a controlled entity callback; passive parser errors cannot confirm XXE. OS files and metadata endpoints are never used.")
        callback = ctx.options.get("xxe_callback_url")
        verifier = ctx.options.get("xxe_callback_verifier")
        for case in ctx.options.get("xxe_cases", []):
            url, template = case.get("url"), case.get("body_template", "")
            if not ctx.active or not url or not callback or not callable(verifier) or urlsplit(callback).scheme not in ("http", "https") or not ctx.engine.scope.allows(url):
                continue
            if "SCANNER_ENTITY_DECLARATION" not in template or "SCANNER_ENTITY_REFERENCE" not in template:
                result.notes.append("XML case skipped: both entity declaration and reference placeholders are required.")
                continue
            token = uuid.uuid4().hex
            declaration = '<!ENTITY scanner SYSTEM ' + quoteattr(callback.rstrip("/") + "/" + token) + '>'
            body = template.replace("SCANNER_ENTITY_DECLARATION", declaration).replace("SCANNER_ENTITY_REFERENCE", "&scanner;")
            response = ctx.request(result, "POST", url, data=body.encode(), headers={"Content-Type": case.get("content_type", "application/xml")}, allow_redirects=False)
            if response is not None and verifier(token):
                result.add(url, "XML entity processing reached controlled callback", "Callback verifier correlated a unique external-entity token; no OS file or internal service was referenced.",
                    "Disable DTDs and external entity resolution in XML parsers.", severity="High", confidence="High", method="POST")
            if not result.errors:
                result.coverage = "completed"
