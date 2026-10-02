"""
SQL Injection Detector
=======================

Part of the Web Vulnerability Detection and Risk Assessment Scanner.

Purpose:
    Detects potential SQL injection vulnerabilities in GET parameters
    and HTML form fields discovered by the Web Crawler, using three
    independent techniques (see README, Phase 7):

    Discover Parameter
           |
           v
    Baseline Request
           |
           v
    Controlled SQL Tests   -> error-based / boolean-based / time-based
           |
           v
    Compare Responses
           |
           v
    Analyze Database Error / Behavior
           |
           v
    Potential SQLi Finding
           |
           v
    Verification  (verifier.py â€” NOT this module)

Important honesty note
-----------------------
Exactly as with xss_detector.py: no black-box scanner can be "100%
accurate". SQL injection detection here relies on three signals of
differing reliability:

    * Error-based   â€” a DBMS error signature appears after a syntax-
                       breaking character is injected and did NOT
                       already appear on the unmodified baseline page.
                       This is the strongest signal this module has.
    * Boolean-based â€” a "â€¦OR true" payload behaves like the baseline
                       page while a "â€¦AND false" payload behaves
                       differently. This is only meaningful if the
                       page is stable to begin with, so a self-
                       similarity check on two baseline requests runs
                       first and the parameter is skipped if the page
                       is simply too dynamic (timestamps, CSRF tokens,
                       random IDs, ads, etc.) for diffing to mean
                       anything.
    * Time-based    â€” a SLEEP()/WAITFOR-style payload measurably
                       delays the response, confirmed with a repeat
                       request to rule out ordinary network jitter.
                       This is the noisiest signal and is OFF by
                       default because it adds load and latency; it
                       also can never rise above "Medium" confidence
                       on its own.

Every result carries status "Potential" and a confidence level, never
"Confirmed" â€” that determination is Phase 8's (verifier.py) job.

What this module does NOT do:
    * It does not attempt to extract, dump, alter, or delete any real
      data (no UNION-based data extraction, no stacked queries that
      write to the database).
    * It does not brute-force database contents or table/column names.
    * Time-based tests use short, bounded delays (a few seconds) and
      are opt-in, precisely to avoid needlessly loading the target.
"""

from __future__ import annotations

import difflib
import json
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlencode, parse_qsl

import requests


STATUS_POTENTIAL = "Potential"  # this module never assigns "Confirmed"/"Rejected"

TECHNIQUE_ERROR = "error_based"
TECHNIQUE_BOOLEAN = "boolean_based"
TECHNIQUE_TIME = "time_based"


# ----------------------------------------------------------------------
# DBMS error signatures.
#
# These are the same widely-published, generic fingerprint patterns
# used across the security community (visible in server stack traces
# whenever a raw DB error leaks to the response) â€” recognizing them is
# standard defensive tooling, not an attack technique in itself.
# ----------------------------------------------------------------------

DB_ERROR_PATTERNS = [
    ("MySQL", re.compile(r"SQL syntax.*?MySQL|Warning.*?\bmysqli?_|valid MySQL result|MySqlClient\.", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"PostgreSQL.*?ERROR|Warning.*?\bpg_|valid PostgreSQL result|Npgsql\.", re.IGNORECASE)),
    ("MSSQL", re.compile(r"Driver.*? SQL[\-_ ]*Server|OLE DB.*? SQL Server|Unclosed quotation mark|"
                          r"Warning.*?\bmssql_|System\.Data\.SqlClient\.SqlException", re.IGNORECASE)),
    ("Oracle", re.compile(r"\bORA-\d{4,5}|Oracle error|Oracle.*?Driver|Warning.*?\boci_", re.IGNORECASE)),
    ("SQLite", re.compile(r"SQLite/JDBCDriver|System\.Data\.SQLite\.SQLiteException|"
                           r"Warning.*?\bsqlite_|\[SQLITE_ERROR\]|near \".*?\": syntax error", re.IGNORECASE)),
    ("Generic", re.compile(r"unclosed quotation mark|quoted string not properly terminated|"
                            r"SQL command not properly ended|SQL syntax.*?error", re.IGNORECASE)),
]

# Minimal syntax-breaking probes. These don't try to *do* anything â€”
# they just try to make an unsanitized query invalid so the DBMS (or
# an ORM wrapping it) throws a visible error.
ERROR_PROBES = ["'", "\"", "\\", "')", "\")", "';--", "\";--"]


# ----------------------------------------------------------------------
# Boolean-based payload pairs (parallel lists â€” index i's true/false
# probes use the same quoting/comment style, so only the injected
# logic differs between them).
# ----------------------------------------------------------------------

BOOLEAN_TRUE_PROBES = [
    "' OR '1'='1",
    "' OR 1=1-- -",
    "\" OR \"1\"=\"1",
    "\" OR 1=1-- -",
    " OR 1=1-- -",
]

BOOLEAN_FALSE_PROBES = [
    "' AND '1'='2",
    "' AND 1=2-- -",
    "\" AND \"1\"=\"2",
    "\" AND 1=2-- -",
    " AND 1=2-- -",
]

# Time-based probes per DBMS family. {d} is substituted with the delay
# in seconds. Kept short and bounded by default (see time_delay below).
TIME_PROBES = [
    ("MySQL/MariaDB", "' OR SLEEP({d})-- -"),
    ("MySQL/MariaDB", "\" OR SLEEP({d})-- -"),
    ("PostgreSQL", "' OR pg_sleep({d})-- -"),
    ("MSSQL", "'; WAITFOR DELAY '0:0:{d}'--"),
    ("Generic numeric", " OR SLEEP({d})-- -"),
]


# ----------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------

@dataclass
class SQLiFinding:
    url: str
    method: str
    parameter: str
    technique: str
    payload: str
    dbms_hint: str
    evidence: str
    severity: str
    confidence: str
    status: str = STATUS_POTENTIAL
    vulnerability_type: str = "SQL Injection"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))


@dataclass
class SQLiScanResult:
    target: str
    findings: list = field(default_factory=list)   # list[SQLiFinding]
    parameters_tested: int = 0
    requests_sent: int = 0
    skipped_unstable: list = field(default_factory=list)  # "url::param" â€” page too dynamic to diff
    errors: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "parameters_tested": self.parameters_tested,
            "requests_sent": self.requests_sent,
            "skipped_unstable": self.skipped_unstable,
            "findings": [asdict(f) for f in self.findings],
            "errors": self.errors,
        }

    def export_json(self, path) -> str:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return str(out_path)


# ----------------------------------------------------------------------
# Comparison helpers
# ----------------------------------------------------------------------

def _similarity(a: str, b: str) -> float:
    """Cheap length check first, full ratio only if that's inconclusive."""
    if not a and not b:
        return 1.0
    len_a, len_b = len(a), len(b)
    if len_a and len_b:
        length_ratio = min(len_a, len_b) / max(len_a, len_b)
        if length_ratio < 0.5:
            return length_ratio  # clearly different; skip the expensive diff
    return difflib.SequenceMatcher(None, a, b).ratio()


def _evidence_snippet(text: str, match_start: int, match_end: int, radius: int = 80) -> str:
    start = max(0, match_start - radius)
    end = min(len(text), match_end + radius)
    return text[start:end].replace("\n", " ").replace("\r", " ").strip()


# ----------------------------------------------------------------------
# Detector
# ----------------------------------------------------------------------

class SQLiDetector:
    def __init__(
        self,
        session: "requests.Session | None" = None,
        timeout: int = 15,
        user_agent: str = "University-Web-Vulnerability-Scanner/1.0",
        enable_time_based: bool = False,
        time_delay: int = 4,
        stability_similarity_threshold: float = 0.90,
        max_findings_per_parameter: int | None = None,
    ):
        """
        Parameters
        ----------
        enable_time_based : bool
            Off by default. Time-based blind testing adds real load and
            latency to the target and is the least reliable signal, so
            it is opt-in rather than run automatically.
        time_delay : int
            Seconds requested in SLEEP()/WAITFOR payloads. Kept small
            (a few seconds) by default â€” enough to distinguish from
            network jitter without holding a connection open for long.
        stability_similarity_threshold : float
            Two baseline requests are compared before boolean-based
            testing starts. If their similarity ratio is below this,
            the page is judged too dynamic to diff reliably and the
            parameter is skipped for that technique (recorded in
            `skipped_unstable`) rather than risking a false result.
        """
        self.session = session or requests.Session()
        if "User-Agent" not in self.session.headers:
            self.session.headers.update({"User-Agent": user_agent})
        self.timeout = timeout
        self.enable_time_based = enable_time_based
        self.time_delay = time_delay
        self.stability_similarity_threshold = stability_similarity_threshold
        self.max_findings_per_parameter = max_findings_per_parameter

        self._baseline_cache: dict = {}  # url -> (text, status_code, elapsed, stable_similarity)

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------

    def scan_crawl_result(self, crawl_result) -> SQLiScanResult:
        """
        Test every GET parameter and form field discovered by the
        crawler. Accepts the CrawlResult produced by web_crawler.py, or
        any object exposing the same `.target` / `.parameters` /
        `.forms` shape.
        """
        result = SQLiScanResult(target=getattr(crawl_result, "target", ""))

        for url, names in getattr(crawl_result, "parameters", {}).items():
            for name in sorted(names):
                self._test_get_parameter(url, name, result)

        for form in getattr(crawl_result, "forms", []):
            field_names = [i["name"] for i in form.inputs if i.get("name")]
            for name in field_names:
                self._test_form_field(form, name, field_names, result)

        return result

    def test_url_parameter(self, url: str, parameter: str) -> SQLiScanResult:
        """Convenience entry point for testing a single GET parameter directly."""
        result = SQLiScanResult(target=url)
        self._test_get_parameter(url, parameter, result)
        return result

    # ------------------------------------------------------------------
    # GET parameter testing
    # ------------------------------------------------------------------

    def _test_get_parameter(self, url: str, parameter: str, result: SQLiScanResult) -> None:
        parsed = urlparse(url)
        base_params = dict(parse_qsl(parsed.query))
        original_value = base_params.get(parameter, "")
        result.parameters_tested += 1

        baseline = self._get_baseline(parsed, base_params, result)
        if baseline is None:
            return
        baseline_text, baseline_status, baseline_elapsed, is_stable = baseline

        findings_here = 0

        # --- Error-based -------------------------------------------------
        for probe in ERROR_PROBES:
            if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                return
            finding = self._probe_get_error(parsed, base_params, parameter, original_value,
                                             probe, baseline_text, result)
            if finding is not None:
                result.findings.append(finding)
                findings_here += 1

        # --- Boolean-based -------------------------------------------------
        if is_stable:
            for true_probe, false_probe in zip(BOOLEAN_TRUE_PROBES, BOOLEAN_FALSE_PROBES):
                if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                    return
                finding = self._probe_get_boolean(parsed, base_params, parameter, original_value,
                                                   true_probe, false_probe,
                                                   baseline_text, baseline_status, result)
                if finding is not None:
                    result.findings.append(finding)
                    findings_here += 1
                    break  # one confirmed boolean pair is enough evidence for this parameter
        else:
            key = f"{parsed.geturl()}::{parameter}"
            if key not in result.skipped_unstable:
                result.skipped_unstable.append(key)

        # --- Time-based (opt-in) --------------------------------------
        if self.enable_time_based and (self.max_findings_per_parameter is None or findings_here < self.max_findings_per_parameter):
            finding = self._probe_get_time(parsed, base_params, parameter, original_value,
                                            baseline_elapsed, result)
            if finding is not None:
                result.findings.append(finding)

    # ------------------------------------------------------------------
    # Baseline handling (GET only â€” forms are re-fetched fresh each time
    # since re-submitting a form "as-is" for a baseline is often not
    # meaningful, e.g. login forms with no valid credentials to reuse)
    # ------------------------------------------------------------------

    def _get_baseline(self, parsed, base_params: dict, result: SQLiScanResult):
        cache_key = parsed.geturl()
        if cache_key in self._baseline_cache:
            return self._baseline_cache[cache_key]

        try:
            t0 = time.monotonic()
            resp1 = self.session.get(parsed.geturl(), timeout=self.timeout)
            elapsed1 = time.monotonic() - t0
            result.requests_sent += 1

            t0 = time.monotonic()
            resp2 = self.session.get(parsed.geturl(), timeout=self.timeout)
            elapsed2 = time.monotonic() - t0
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[cache_key] = str(error)
            self._baseline_cache[cache_key] = None
            return None

        if not self._looks_like_html(resp1):
            self._baseline_cache[cache_key] = None
            return None

        stability = _similarity(resp1.text, resp2.text)
        is_stable = stability >= self.stability_similarity_threshold

        baseline = (resp1.text, resp1.status_code, min(elapsed1, elapsed2), is_stable)
        self._baseline_cache[cache_key] = baseline
        return baseline

    # ------------------------------------------------------------------
    # Error-based probe
    # ------------------------------------------------------------------

    def _probe_get_error(self, parsed, base_params, parameter, original_value,
                          probe, baseline_text, result: SQLiScanResult):
        test_params = dict(base_params)
        test_params[parameter] = f"{original_value}{probe}"
        test_url = parsed._replace(query=urlencode(test_params)).geturl()

        try:
            response = self.session.get(test_url, timeout=self.timeout)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[f"{parsed.geturl()}::{parameter}::error::{probe}"] = str(error)
            return None

        if not self._looks_like_html(response):
            return None

        for dbms_name, pattern in DB_ERROR_PATTERNS:
            match = pattern.search(response.text)
            if not match:
                continue
            # If the same signature already appears on the unmodified
            # baseline, it's not caused by our probe â€” skip it.
            if pattern.search(baseline_text):
                continue

            evidence = _evidence_snippet(response.text, match.start(), match.end())
            return SQLiFinding(
                url=parsed.geturl(),
                method="GET",
                parameter=parameter,
                technique=TECHNIQUE_ERROR,
                payload=f"{original_value}{probe}",
                dbms_hint=dbms_name,
                evidence=evidence,
                severity="High",
                confidence="High",
            )

        return None

    # ------------------------------------------------------------------
    # Boolean-based probe
    # ------------------------------------------------------------------

    def _probe_get_boolean(self, parsed, base_params, parameter, original_value,
                            true_probe, false_probe, baseline_text, baseline_status,
                            result: SQLiScanResult):
        true_params = dict(base_params)
        true_params[parameter] = f"{original_value}{true_probe}"
        false_params = dict(base_params)
        false_params[parameter] = f"{original_value}{false_probe}"

        true_url = parsed._replace(query=urlencode(true_params)).geturl()
        false_url = parsed._replace(query=urlencode(false_params)).geturl()

        try:
            true_resp = self.session.get(true_url, timeout=self.timeout)
            result.requests_sent += 1
            false_resp = self.session.get(false_url, timeout=self.timeout)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[f"{parsed.geturl()}::{parameter}::boolean"] = str(error)
            return None

        if not self._looks_like_html(true_resp) or not self._looks_like_html(false_resp):
            return None

        sim_true = _similarity(baseline_text, true_resp.text)
        sim_false = _similarity(baseline_text, false_resp.text)

        true_matches_baseline = sim_true >= 0.95 and true_resp.status_code == baseline_status
        false_differs = sim_false < 0.85 or false_resp.status_code != baseline_status
        clear_gap = (sim_true - sim_false) >= 0.10

        if not (true_matches_baseline and false_differs and clear_gap):
            return None

        confidence = "High" if (sim_true - sim_false) >= 0.25 else "Medium"
        evidence = (
            f"baseline~true similarity={sim_true:.2f} (status {true_resp.status_code}), "
            f"baseline~false similarity={sim_false:.2f} (status {false_resp.status_code})"
        )

        return SQLiFinding(
            url=parsed.geturl(),
            method="GET",
            parameter=parameter,
            technique=TECHNIQUE_BOOLEAN,
            payload=f"TRUE: {original_value}{true_probe}  |  FALSE: {original_value}{false_probe}",
            dbms_hint="Unknown",
            evidence=evidence,
            severity="High",
            confidence=confidence,
        )

    # ------------------------------------------------------------------
    # Time-based probe (opt-in)
    # ------------------------------------------------------------------

    def _probe_get_time(self, parsed, base_params, parameter, original_value,
                         baseline_elapsed, result: SQLiScanResult):
        threshold = baseline_elapsed + (self.time_delay * 0.7)

        for dbms_hint, template in TIME_PROBES:
            probe = template.format(d=self.time_delay)
            test_params = dict(base_params)
            test_params[parameter] = f"{original_value}{probe}"
            test_url = parsed._replace(query=urlencode(test_params)).geturl()

            elapsed_first = self._timed_get(test_url, result, parameter, dbms_hint)
            if elapsed_first is None or elapsed_first < threshold:
                continue

            # Require a second, independent confirmation before trusting
            # a timing signal â€” a single slow response is too easily
            # explained by ordinary network/server jitter.
            elapsed_second = self._timed_get(test_url, result, parameter, dbms_hint)
            if elapsed_second is None or elapsed_second < threshold:
                continue

            evidence = (
                f"baseline={baseline_elapsed:.2f}s, requested delay={self.time_delay}s, "
                f"observed={elapsed_first:.2f}s then {elapsed_second:.2f}s (two consistent runs)"
            )
            return SQLiFinding(
                url=parsed.geturl(),
                method="GET",
                parameter=parameter,
                technique=TECHNIQUE_TIME,
                payload=f"{original_value}{probe}",
                dbms_hint=dbms_hint,
                evidence=evidence,
                severity="High",
                confidence="Medium",  # timing signals are never High confidence on their own
            )

        return None

    def _timed_get(self, url, result: SQLiScanResult, parameter, dbms_hint):
        try:
            t0 = time.monotonic()
            self.session.get(url, timeout=self.timeout + self.time_delay + 5)
            elapsed = time.monotonic() - t0
            result.requests_sent += 1
            return elapsed
        except requests.exceptions.RequestException as error:
            result.errors[f"{url}::{parameter}::time::{dbms_hint}"] = str(error)
            return None

    # ------------------------------------------------------------------
    # Form field testing (same three techniques, POST/GET submission)
    # ------------------------------------------------------------------

    def _test_form_field(self, form, parameter: str, all_field_names: list, result: SQLiScanResult) -> None:
        result.parameters_tested += 1

        baseline = self._get_form_baseline(form, all_field_names, result)
        if baseline is None:
            return
        baseline_text, baseline_status, baseline_elapsed, is_stable = baseline

        findings_here = 0

        for probe in ERROR_PROBES:
            if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                return
            finding = self._probe_form_error(form, parameter, all_field_names, probe, baseline_text, result)
            if finding is not None:
                result.findings.append(finding)
                findings_here += 1

        if is_stable:
            for true_probe, false_probe in zip(BOOLEAN_TRUE_PROBES, BOOLEAN_FALSE_PROBES):
                if self.max_findings_per_parameter is not None and findings_here >= self.max_findings_per_parameter:
                    return
                finding = self._probe_form_boolean(form, parameter, all_field_names, true_probe, false_probe,
                                                    baseline_text, baseline_status, result)
                if finding is not None:
                    result.findings.append(finding)
                    findings_here += 1
                    break
        else:
            key = f"{form.action}::{parameter}"
            if key not in result.skipped_unstable:
                result.skipped_unstable.append(key)

    def _get_form_baseline(self, form, all_field_names, result: SQLiScanResult):
        cache_key = f"form::{form.action}::{form.method}::{','.join(sorted(all_field_names))}"
        if cache_key in self._baseline_cache:
            return self._baseline_cache[cache_key]

        data = {name: "test" for name in all_field_names}
        try:
            t0 = time.monotonic()
            resp1 = self._submit_form(form, data)
            elapsed1 = time.monotonic() - t0
            result.requests_sent += 1

            t0 = time.monotonic()
            resp2 = self._submit_form(form, data)
            elapsed2 = time.monotonic() - t0
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[cache_key] = str(error)
            self._baseline_cache[cache_key] = None
            return None

        if not self._looks_like_html(resp1):
            self._baseline_cache[cache_key] = None
            return None

        stability = _similarity(resp1.text, resp2.text)
        is_stable = stability >= self.stability_similarity_threshold
        baseline = (resp1.text, resp1.status_code, min(elapsed1, elapsed2), is_stable)
        self._baseline_cache[cache_key] = baseline
        return baseline

    def _submit_form(self, form, data: dict):
        if form.method.upper() == "POST":
            return self.session.post(form.action, data=data, timeout=self.timeout)
        return self.session.get(form.action, params=data, timeout=self.timeout)

    def _probe_form_error(self, form, parameter, all_field_names, probe, baseline_text, result: SQLiScanResult):
        data = {name: ("test" if name != parameter else f"test{probe}") for name in all_field_names}
        try:
            response = self._submit_form(form, data)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[f"{form.action}::{parameter}::error::{probe}"] = str(error)
            return None

        if not self._looks_like_html(response):
            return None

        for dbms_name, pattern in DB_ERROR_PATTERNS:
            match = pattern.search(response.text)
            if not match or pattern.search(baseline_text):
                continue
            evidence = _evidence_snippet(response.text, match.start(), match.end())
            return SQLiFinding(
                url=form.action,
                method=form.method.upper(),
                parameter=parameter,
                technique=TECHNIQUE_ERROR,
                payload=f"test{probe}",
                dbms_hint=dbms_name,
                evidence=evidence,
                severity="High",
                confidence="High",
            )
        return None

    def _probe_form_boolean(self, form, parameter, all_field_names, true_probe, false_probe,
                             baseline_text, baseline_status, result: SQLiScanResult):
        true_data = {name: ("test" if name != parameter else f"test{true_probe}") for name in all_field_names}
        false_data = {name: ("test" if name != parameter else f"test{false_probe}") for name in all_field_names}

        try:
            true_resp = self._submit_form(form, true_data)
            result.requests_sent += 1
            false_resp = self._submit_form(form, false_data)
            result.requests_sent += 1
        except requests.exceptions.RequestException as error:
            result.errors[f"{form.action}::{parameter}::boolean"] = str(error)
            return None

        if not self._looks_like_html(true_resp) or not self._looks_like_html(false_resp):
            return None

        sim_true = _similarity(baseline_text, true_resp.text)
        sim_false = _similarity(baseline_text, false_resp.text)

        true_matches_baseline = sim_true >= 0.95 and true_resp.status_code == baseline_status
        false_differs = sim_false < 0.85 or false_resp.status_code != baseline_status
        clear_gap = (sim_true - sim_false) >= 0.10

        if not (true_matches_baseline and false_differs and clear_gap):
            return None

        confidence = "High" if (sim_true - sim_false) >= 0.25 else "Medium"
        evidence = (
            f"baseline~true similarity={sim_true:.2f} (status {true_resp.status_code}), "
            f"baseline~false similarity={sim_false:.2f} (status {false_resp.status_code})"
        )
        return SQLiFinding(
            url=form.action,
            method=form.method.upper(),
            parameter=parameter,
            technique=TECHNIQUE_BOOLEAN,
            payload=f"TRUE: test{true_probe}  |  FALSE: test{false_probe}",
            dbms_hint="Unknown",
            evidence=evidence,
            severity="High",
            confidence=confidence,
        )

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _looks_like_html(response) -> bool:
        content_type = response.headers.get("Content-Type", "").lower()
        return "text/html" in content_type or "application/xhtml+xml" in content_type


# ----------------------------------------------------------------------
# Module-level convenience function + CLI
# ----------------------------------------------------------------------

def scan_for_sqli(crawl_result, session=None, enable_time_based: bool = False) -> SQLiScanResult:
    detector = SQLiDetector(session=session, enable_time_based=enable_time_based)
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
    time_based_choice = input("Enable time-based blind tests? (adds load/latency) [y/N]: ").strip().lower()
    enable_time_based = time_based_choice == "y"

    try:
        from web_crawler import crawl_target
        print("Crawling target to discover parameters and forms...")
        crawl_result = crawl_target(target)
        print(f"Discovered {len(crawl_result.urls_with_params)} URL(s) with parameters "
              f"and {len(crawl_result.forms)} form(s).")
        result = scan_for_sqli(crawl_result, enable_time_based=enable_time_based)
    except ImportError:
        parameter = input("web_crawler.py not found â€” enter a single GET parameter name to test: ").strip()
        detector = SQLiDetector(enable_time_based=enable_time_based)
        result = detector.test_url_parameter(target, parameter)

    print("\n--- SQLi Detector Summary ---")
    print("Target:", result.target)
    print("Parameters tested:", result.parameters_tested)
    print("Requests sent:", result.requests_sent)
    print("Potential findings:", len(result.findings))
    if result.skipped_unstable:
        print("Skipped as too dynamic to diff reliably:", len(result.skipped_unstable))

    for finding in result.findings:
        print(f"\n[{finding.severity}/{finding.confidence}] {finding.method} {finding.url}")
        print(f"  Parameter : {finding.parameter}")
        print(f"  Technique : {finding.technique}  (DBMS hint: {finding.dbms_hint})")
        print(f"  Payload   : {finding.payload}")
        print(f"  Status    : {finding.status}  (awaiting verifier.py)")
        print(f"  Evidence  : {finding.evidence}")

    if result.errors:
        print("\nErrors:")
        for key, message in result.errors.items():
            print(f"  {key}: {message}")

    if result.findings:
        out_path = Path("results") / (urlparse(result.target).hostname or "unknown-target") / "sqli_findings.json"
        result.export_json(out_path)
        print(f"\nFindings written to {out_path}")


if __name__ == "__main__":
    main()
