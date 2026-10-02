"""
XSS Detector
============

Part of the Web Vulnerability Detection and Risk Assessment Scanner.

Purpose:
    Detects potential REFLECTED Cross-Site Scripting (XSS) vulnerabilities
    in GET parameters and HTML form fields discovered by the Web Crawler.

Design goal (see README, Phase 6):

    Discover Parameter
           |
           v
    Send Controlled Test
           |
           v
    Analyze Response
           |
           v
    Check Reflection Context
           |
           v
    Potential XSS Finding
           |
           v
    Verification  (verifier.py â€” NOT this module)

Important honesty note
-----------------------
No dynamic scanner â€” this one included â€” can be "100% accurate". This
module cannot execute JavaScript in a real browser, so it can never
*prove* a payload actually ran; it can only show that attacker-controlled
markup was reflected unescaped in a context where a browser plausibly
would execute it. That is why every result produced here has status
"Potential" and a confidence level, never "Confirmed" â€” Phase 8
(verifier.py) is what turns a potential finding into a confirmed one
(e.g. with a headless browser or manual review). Reporting this module's
output as ground truth would misrepresent what black-box reflection
testing can actually establish.

What this module does NOT do:
    * It does not attempt stored, DOM-based, or blind XSS.
    * It does not exploit anything (no cookie theft, no redirection,
      no attacker-controlled callback URLs).
    * It only ever sends the payloads defined below, against targets the
      operator has already run through target_validator.py.
"""

from __future__ import annotations

import html as html_lib
import json
import re
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlencode, parse_qsl

import requests


# ----------------------------------------------------------------------
# Context labels
# ----------------------------------------------------------------------

CONTEXT_SCRIPT = "script"
CONTEXT_HTML_COMMENT = "html_comment"
CONTEXT_ATTRIBUTE = "html_attribute"
CONTEXT_HTML_BODY = "html_body"
CONTEXT_UNKNOWN = "unknown"

REFLECTION_RAW = "raw"          # payload appears byte-for-byte, unescaped
REFLECTION_ENCODED = "encoded"  # payload appears but HTML/attr-encoded
REFLECTION_FILTERED = "filtered"  # marker reflected but payload altered/stripped
REFLECTION_NONE = "none"        # marker not found at all

STATUS_POTENTIAL = "Potential"  # this module never assigns "Confirmed"/"Rejected"


# ----------------------------------------------------------------------
# Payload templates
#
# Every payload embeds a short, high-entropy token (see _new_token) so
# a hit can only mean "this specific test was reflected", never "the
# target happened to already contain the string <script>" or similar
# coincidental matches.
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class PayloadTemplate:
    name: str
    template: str            # use {t} as the token placeholder
    breakout_chars: str      # characters that MUST survive raw for this to matter
    likely_context: str      # context this payload is designed to break out of
    severity_if_raw: str     # High / Medium


PAYLOAD_TEMPLATES = [
    # Baseline: no special characters at all. Used only to check whether
    # the parameter is reflected in the response in the first place,
    # before spending extra requests on the "real" payloads below.
    PayloadTemplate(
        name="baseline",
        template="xssbaseline{t}",
        breakout_chars="",
        likely_context=CONTEXT_UNKNOWN,
        severity_if_raw="Low",
    ),

    # Plain HTML-body tag injection.
    PayloadTemplate(
        name="html_tag_breakout",
        template="<xsstag{t}>probe</xsstag{t}>",
        breakout_chars="<>",
        likely_context=CONTEXT_HTML_BODY,
        severity_if_raw="High",
    ),

    # <script>...</script> injection, for parameters reflected inside an
    # existing <script> block or directly into the page body.
    PayloadTemplate(
        name="script_tag_breakout",
        template="<script>/*xssjs{t}*/</script>",
        breakout_chars="<>/",
        likely_context=CONTEXT_SCRIPT,
        severity_if_raw="High",
    ),

    # Double-quoted HTML attribute breakout with an event handler â€”
    # the classic case where input lands inside value="...".
    PayloadTemplate(
        name="dquote_attr_breakout",
        template='"><img src=x onerror=alert(/xssattr{t}/)>',
        breakout_chars="\"><",
        likely_context=CONTEXT_ATTRIBUTE,
        severity_if_raw="High",
    ),

    # Single-quoted attribute breakout, for value='...' style markup.
    PayloadTemplate(
        name="squote_attr_breakout",
        template="'><img src=x onerror=alert(/xssattr{t}/)>",
        breakout_chars="'><",
        likely_context=CONTEXT_ATTRIBUTE,
        severity_if_raw="High",
    ),

    # JS-string breakout for values reflected inside an existing
    # <script>var x = "...";</script> assignment.
    PayloadTemplate(
        name="js_string_breakout",
        template="';/*xssjs{t}*/;'",
        breakout_chars="';",
        likely_context=CONTEXT_SCRIPT,
        severity_if_raw="High",
    ),
]


def _new_token() -> str:
    """Short unique per-request token so hits can be attributed unambiguously."""
    return uuid.uuid4().hex[:10]


# ----------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------

@dataclass
class XSSFinding:
    url: str
    method: str
    parameter: str
    payload_name: str
    payload: str
    context: str
    reflection: str
    severity: str
    confidence: str
    evidence: str
    status: str = STATUS_POTENTIAL
    vulnerability_type: str = "Reflected XSS"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))


@dataclass
class XSSScanResult:
    target: str
    findings: list = field(default_factory=list)   # list[XSSFinding]
    parameters_tested: int = 0
    requests_sent: int = 0
    errors: dict = field(default_factory=dict)      # "url::param" -> error message

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "parameters_tested": self.parameters_tested,
            "requests_sent": self.requests_sent,
            "findings": [asdict(f) for f in self.findings],
            "errors": self.errors,
        }

    def export_json(self, path) -> str:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return str(out_path)


# ----------------------------------------------------------------------
# Context analysis
#
# The README is explicit that this detector "should analyze how
# user-controlled input is reflected rather than simply searching for
# the input string in the response". These helpers do that: given the
# full response body and the index a token was found at, they work out
# what kind of markup surrounds the reflection point.
# ----------------------------------------------------------------------

_SCRIPT_OPEN_RE = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script\s*>", re.IGNORECASE)
_LAST_TAG_RE = re.compile(r"<[^>]*$")


def _inside_script(text: str, idx: int) -> bool:
    opens = len(_SCRIPT_OPEN_RE.findall(text[:idx]))
    closes = len(_SCRIPT_CLOSE_RE.findall(text[:idx]))
    return opens > closes


def _inside_html_comment(text: str, idx: int) -> bool:
    last_open = text.rfind("<!--", 0, idx)
    last_close = text.rfind("-->", 0, idx)
    return last_open != -1 and last_open > last_close


def _inside_attribute(text: str, idx: int) -> bool:
    """
    Heuristic: look at everything since the last '>' before idx. If, in
    that stretch, there is an unmatched quote following an '=' the
    reflection point is inside an unterminated attribute value.
    """
    since_last_tag_close = text.rfind(">", 0, idx)
    segment = text[since_last_tag_close + 1: idx]

    # Are we even inside an open tag ("<... segment with no closing '>')?
    if not _LAST_TAG_RE.search("<" + segment):
        return False

    dquotes = segment.count('"')
    squotes = segment.count("'")
    return (dquotes % 2 == 1) or (squotes % 2 == 1)


def determine_context(response_text: str, marker_index: int) -> str:
    if marker_index < 0:
        return CONTEXT_UNKNOWN
    if _inside_html_comment(response_text, marker_index):
        return CONTEXT_HTML_COMMENT
    if _inside_script(response_text, marker_index):
        return CONTEXT_SCRIPT
    if _inside_attribute(response_text, marker_index):
        return CONTEXT_ATTRIBUTE
    return CONTEXT_HTML_BODY


def _evidence_snippet(text: str, idx: int, length: int, radius: int = 60) -> str:
    start = max(0, idx - radius)
    end = min(len(text), idx + length + radius)
    snippet = text[start:end].replace("\n", " ").replace("\r", " ")
    return snippet.strip()


def classify_reflection(response_text: str, payload: str, token: str) -> tuple[str, int, int]:
    """
    Decide whether `payload` shows up in `response_text` raw, encoded,
    filtered/altered, or not at all.

    Returns (reflection_kind, index_of_marker, marker_length) so the
    caller can pull an evidence snippet and work out context around the
    *actual* reflection point rather than the start of the payload.
    """
    # 1. Exact, unescaped reflection â€” the strongest possible signal.
    idx = response_text.find(payload)
    if idx != -1:
        return REFLECTION_RAW, idx, len(payload)

    # 2. Fully HTML-entity-encoded reflection (safe: browser will not
    #    execute this, but it's still a genuine reflection worth logging
    #    at low severity in case a different encoding context bites).
    escaped = html_lib.escape(payload, quote=True)
    idx = response_text.find(escaped)
    if idx != -1:
        return REFLECTION_ENCODED, idx, len(escaped)

    # 3. The token survived but the payload around it was stripped or
    #    otherwise modified (e.g. a filter removed "<script>" but left
    #    the rest of the string, or backslash-escaped quotes). Locate
    #    the bare token and report that a filter is likely in play.
    idx = response_text.find(token)
    if idx != -1:
        return REFLECTION_FILTERED, idx, len(token)

    return REFLECTION_NONE, -1, 0


# ----------------------------------------------------------------------
# Detector
# ----------------------------------------------------------------------

class XSSDetector:
    def __init__(
        self,
        session: "requests.Session | None" = None,
        timeout: int = 10,
        user_agent: str = "University-Web-Vulnerability-Scanner/1.0",
        thorough: bool = False,
        max_findings_per_parameter: int | None = None,
    ):
        """
        Parameters
        ----------
        session : requests.Session, optional
            Reuse the crawler's session (cookies, auth) if one is passed.
        thorough : bool
            If False (default), a parameter only gets the full payload
            set if the cheap baseline probe comes back reflected at all.
            This mirrors the README workflow and keeps request volume
            reasonable. If True, every payload is tried against every
            parameter regardless of the baseline result (slower, but
            catches cases where plain text is filtered yet markup is not).
        max_findings_per_parameter : int
            Stop testing a parameter's remaining payloads once this many
            findings have been recorded for it, to avoid flooding the
            report with near-duplicate results for one broken parameter.
        """
        self.session = session or requests.Session()
        if "User-Agent" not in self.session.headers:
            self.session.headers.update({"User-Agent": user_agent})
        self.timeout = timeout
        self.thorough = thorough
        self.max_findings_per_parameter = max_findings_per_parameter

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------

    def scan_crawl_result(self, crawl_result) -> XSSScanResult:
        """
        Test every GET parameter and form field discovered by the
        crawler. `crawl_result` is expected to expose `.target`,
        `.parameters` (url -> set of names) and `.forms` (list of
        objects with .action, .method, .inputs), matching the
        CrawlResult produced by web_crawler.py â€” but any object with
        that shape will work.
        """
        result = XSSScanResult(target=getattr(crawl_result, "target", ""))

        for url, names in getattr(crawl_result, "parameters", {}).items():
            for name in sorted(names):
                self._test_get_parameter(url, name, result)

        for form in getattr(crawl_result, "forms", []):
            field_names = [i["name"] for i in form.inputs if i.get("name")]
            for name in field_names:
                self._test_form_field(form, name, field_names, result)

        return result

    def test_url_parameter(self, url: str, parameter: str) -> XSSScanResult:
        """Convenience entry point for testing a single GET parameter directly."""
        result = XSSScanResult(target=url)
        self._test_get_parameter(url, parameter, result)
        return result

    # ------------------------------------------------------------------
    # GET parameter testing
    # ------------------------------------------------------------------

    def _test_get_parameter(self, url: str, parameter: str, result: XSSScanResult) -> None:
        parsed = urlparse(url)
        base_params = dict(parse_qsl(parsed.query))
        result.parameters_tested += 1

        templates = PAYLOAD_TEMPLATES
        if not self.thorough:
            baseline_ok = self._probe_get(parsed, base_params, parameter, PAYLOAD_TEMPLATES[0], result)
            if not baseline_ok:
                return
            templates = PAYLOAD_TEMPLATES[1:]  # skip re-sending the baseline

        findings_here = 0
        for template in templates:
            if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                break
            finding = self._probe_get(parsed, base_params, parameter, template, result, return_finding=True)
            if finding is not None:
                result.findings.append(finding)
                findings_here += 1

    def _probe_get(self, parsed, base_params: dict, parameter: str,
                    template: PayloadTemplate, result: XSSScanResult, return_finding: bool = False):
        token = _new_token()
        payload = template.template.format(t=token)

        test_params = dict(base_params)
        test_params[parameter] = payload
        test_url = parsed._replace(query=urlencode(test_params)).geturl()

        error_key = f"{parsed.geturl()}::{parameter}::{template.name}"
        try:
            response = self.session.get(test_url, timeout=self.timeout)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[error_key] = str(error)
            return False if not return_finding else None

        if not self._looks_like_html(response):
            return False if not return_finding else None

        reflection, idx, marker_len = classify_reflection(response.text, payload, token)

        if not return_finding:
            # Baseline call: caller only cares whether it reflected at all.
            return reflection != REFLECTION_NONE

        if reflection in (REFLECTION_NONE, REFLECTION_ENCODED):
            # Encoded reflection means the browser will not execute this
            # particular payload; not worth reporting as a finding here.
            return None

        context = determine_context(response.text, idx)
        severity, confidence = self._score(template, reflection, context)
        evidence = _evidence_snippet(response.text, idx, marker_len)

        return XSSFinding(
            url=parsed.geturl(),
            method="GET",
            parameter=parameter,
            payload_name=template.name,
            payload=payload,
            context=context,
            reflection=reflection,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
        )

    # ------------------------------------------------------------------
    # Form field testing
    # ------------------------------------------------------------------

    def _test_form_field(self, form, parameter: str, all_field_names: list, result: XSSScanResult) -> None:
        result.parameters_tested += 1

        templates = PAYLOAD_TEMPLATES
        if not self.thorough:
            baseline_ok = self._probe_form(form, parameter, all_field_names, PAYLOAD_TEMPLATES[0], result)
            if not baseline_ok:
                return
            templates = PAYLOAD_TEMPLATES[1:]

        findings_here = 0
        for template in templates:
            if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                break
            finding = self._probe_form(form, parameter, all_field_names, template, result, return_finding=True)
            if finding is not None:
                result.findings.append(finding)
                findings_here += 1

    def _probe_form(self, form, parameter: str, all_field_names: list,
                     template: PayloadTemplate, result: XSSScanResult, return_finding: bool = False):
        token = _new_token()
        payload = template.template.format(t=token)

        # Fill every other field with an inoffensive placeholder so the
        # submission is well-formed (some apps reject requests with
        # missing required fields before ever touching our target field).
        data = {name: ("test" if name != parameter else payload) for name in all_field_names}

        error_key = f"{form.action}::{parameter}::{template.name}"
        try:
            if form.method.upper() == "POST":
                response = self.session.post(form.action, data=data, timeout=self.timeout)
            else:
                response = self.session.get(form.action, params=data, timeout=self.timeout)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[error_key] = str(error)
            return False if not return_finding else None

        if not self._looks_like_html(response):
            return False if not return_finding else None

        reflection, idx, marker_len = classify_reflection(response.text, payload, token)

        if not return_finding:
            return reflection != REFLECTION_NONE

        if reflection in (REFLECTION_NONE, REFLECTION_ENCODED):
            return None

        context = determine_context(response.text, idx)
        severity, confidence = self._score(template, reflection, context)
        evidence = _evidence_snippet(response.text, idx, marker_len)

        return XSSFinding(
            url=form.action,
            method=form.method.upper(),
            parameter=parameter,
            payload_name=template.name,
            payload=payload,
            context=context,
            reflection=reflection,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
        )

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _looks_like_html(response) -> bool:
        content_type = response.headers.get("Content-Type", "").lower()
        return "text/html" in content_type or "application/xhtml+xml" in content_type

    @staticmethod
    def _score(template: PayloadTemplate, reflection: str, context: str) -> tuple:
        """
        Heuristic severity/confidence. This is deliberately conservative:
        it never returns "Confirmed" status (that's the verifier's job),
        and it downgrades confidence whenever the reflection context
        doesn't match what the payload was designed to break out of,
        since that mismatch is exactly the kind of case that turns out
        to be a false positive on closer inspection.
        """
        if reflection == REFLECTION_FILTERED:
            return "Low", "Low"

        if reflection == REFLECTION_RAW:
            context_matches = (
                context == template.likely_context
                or (context == CONTEXT_HTML_BODY and template.likely_context == CONTEXT_UNKNOWN)
            )
            severity = template.severity_if_raw
            confidence = "High" if context_matches else "Medium"

            # A raw '<' or '"' etc. landing in an HTML comment is real
            # markup injection but needs an additional "-->" breakout to
            # matter, so it's inherently a notch less certain.
            if context == CONTEXT_HTML_COMMENT:
                confidence = "Medium"

            return severity, confidence

        return "Low", "Low"


# ----------------------------------------------------------------------
# Module-level convenience function + CLI
# ----------------------------------------------------------------------

def scan_for_xss(crawl_result, session=None, thorough: bool = False) -> XSSScanResult:
    detector = XSSDetector(session=session, thorough=thorough)
    return detector.scan_crawl_result(crawl_result)


def main():
    """
    Standalone demo:
      * If web_crawler.py is importable, crawl the target first and test
        every parameter/form field it discovers.
      * Otherwise, fall back to testing a single URL + parameter name
        typed in directly, so this file is still useful on its own.
    """
    target = input("Enter validated target URL: ").strip()

    try:
        from web_crawler import crawl_target
        print("Crawling target to discover parameters and forms...")
        crawl_result = crawl_target(target)
        print(f"Discovered {len(crawl_result.urls_with_params)} URL(s) with parameters "
              f"and {len(crawl_result.forms)} form(s).")
        result = scan_for_xss(crawl_result)
    except ImportError:
        parameter = input("web_crawler.py not found â€” enter a single GET parameter name to test: ").strip()
        detector = XSSDetector()
        result = detector.test_url_parameter(target, parameter)

    print("\n--- XSS Detector Summary ---")
    print("Target:", result.target)
    print("Parameters tested:", result.parameters_tested)
    print("Requests sent:", result.requests_sent)
    print("Potential findings:", len(result.findings))

    for finding in result.findings:
        print(f"\n[{finding.severity}/{finding.confidence}] {finding.method} {finding.url}")
        print(f"  Parameter : {finding.parameter}")
        print(f"  Payload   : {finding.payload_name} -> {finding.payload}")
        print(f"  Context   : {finding.context}  ({finding.reflection})")
        print(f"  Status    : {finding.status}  (awaiting verifier.py)")
        print(f"  Evidence  : {finding.evidence}")

    if result.errors:
        print("\nErrors:")
        for key, message in result.errors.items():
            print(f"  {key}: {message}")

    if result.findings:
        out_path = Path("results") / (urlparse(result.target).hostname or "unknown-target") / "xss_findings.json"
        result.export_json(out_path)
        print(f"\nFindings written to {out_path}")


if __name__ == "__main__":
    main()
