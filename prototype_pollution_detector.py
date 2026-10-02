"""Static prototype/object-merge indicators; no persistent object mutations."""
import re
from bs4 import BeautifulSoup
from detector_common import BaseDetector


class PrototypePollutionDetector(BaseDetector):
    key, name = "prototype_pollution", "Prototype pollution risks"

    def analyze(self, ctx, result):
        for url, response in ctx.pages():
            content_type = response.headers.get("Content-Type", "").lower()
            is_html = "html" in content_type
            if not is_html and "javascript" not in content_type and not url.split("?")[0].endswith(".js"):
                continue
            result.checks_performed += 1
            text = "\n".join(script.get_text() for script in BeautifulSoup(response.text, "html.parser").find_all("script") if not script.get("src")) if is_html else response.text
            merge = re.search(r"(?:\$|jQuery)\.extend\(\s*true\s*,|\b(?:deepmerge|mergeDeep|lodash\.merge|_\.merge)\s*\(", text)
            source = re.search(r"JSON\.parse\s*\(|location\.(?:search|hash)|URLSearchParams", text)
            if merge and source:
                result.add(url, "Untrusted-input and deep-merge indicators in JavaScript", "The same script contains parsing/URL-input and deep-merge calls; data flow has not been established.",
                    "Validate object keys, reject prototype-related keys, and use patched merge libraries.", severity="Informational", confidence="Low")
            if re.search(r"__proto__|constructor\s*\.\s*prototype", text):
                result.candidates.append({"url": url, "indicator": "prototype-related property operations"})
        result.coverage = "indicator_only"
        result.notes.append("Static co-occurrence is not confirmed prototype pollution. Browser data-flow and mutation verification are not performed.")
