"""Recognize serialized data without executing any deserializer."""
import base64
import re
from urllib.parse import parse_qsl, unquote, urlsplit
from detector_common import BaseDetector


class DeserializationDetector(BaseDetector):
    key, name = "deserialization", "Deserialization risks"

    def classify(self, value):
        decoded = unquote(value)
        if re.search(r'(?:^|[;{])O:\d+:"[^"\n]+":\d+:\{', decoded):
            return "PHP serialized object"
        try:
            raw = base64.b64decode(decoded + "=" * (-len(decoded) % 4), validate=True)
        except (ValueError, base64.binascii.Error):
            raw = b""
        if raw.startswith(b"\xac\xed\x00\x05"):
            return "Java serialization stream"
        if raw.startswith((b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")):
            return "Python pickle-like stream"
        return None

    def analyze(self, ctx, result):
        for url, _ in ctx.pages():
            for name, value in parse_qsl(urlsplit(url).query):
                result.checks_performed += 1
                kind = self.classify(value)
                if kind:
                    result.candidates.append({"url": url.split("?")[0], "parameter": name, "format": kind})
        for cookie in ctx.engine.cookies:
            result.checks_performed += 1
            kind = self.classify(cookie.value)
            if kind:
                result.candidates.append({"url": ctx.target, "parameter": cookie.name, "location": "cookie", "format": kind})
        if result.candidates:
            for candidate in result.candidates:
                result.add(candidate["url"], "Serialized object input indicator", "Recognized " + candidate["format"] + "; serialized content withheld and never deserialized.",
                    "Avoid deserializing untrusted objects; use safe structured formats and integrity checks.", severity="Informational", confidence="Medium", parameter=candidate["parameter"])
        result.coverage = "indicator_only"
        result.notes.append("Serialization format detection does not prove unsafe deserialization. No gadget chains, executable objects or deserialization calls are used.")
