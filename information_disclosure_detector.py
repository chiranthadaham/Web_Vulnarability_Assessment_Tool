"""Disclosure signatures, exposed metadata files and source maps."""
import re
from detector_common import BaseDetector, root_url, evidence_digest, has_json


class InformationDisclosureDetector(BaseDetector):
    key, name = "information_disclosure", "Information disclosure"
    signatures = {
        "Application stack trace": r"Traceback \(most recent call last\)|Fatal error:.*? on line \d+|\bat [\w.$]+\([^\n]+\.java:\d+\)",
        "Database error details": r"SQLSTATE\[[A-Z0-9]+\]|ORA-\d{5}|You have an error in your SQL syntax",
    }

    def analyze(self, ctx, result):
        for url, response in ctx.pages():
            result.checks_performed += 1
            for title, pattern in self.signatures.items():
                if re.search(pattern, response.text, re.I | re.S):
                    result.add(url, title + " exposed", "A recognizable implementation-error signature appears in the baseline response; full content withheld.",
                        "Disable verbose production errors and log details only on the server.", severity="Low", confidence="High")
        for url, page in ctx.crawl.pages.items():
            for comment in page.comments:
                if re.search(r"\b(?:password|secret|api[_-]?key|internal|todo|debug)\b", comment, re.I):
                    result.add(url, "Security-relevant HTML comment", "HTML comment contains a security-relevant keyword. " + evidence_digest(comment),
                        "Remove sensitive implementation comments from production responses.", severity="Informational", confidence="Low")
        if not ctx.active:
            result.notes.append("Exposed-file checks need active requests; baseline disclosure analysis completed.")
            result.coverage = "indicator_only"
            return
        probes = {"/.git/HEAD": r"^ref: refs/heads/[\w/-]+\s*$", "/.env": r"(?m)^(?:DB_PASSWORD|DATABASE_URL|APP_SECRET|AWS_SECRET_ACCESS_KEY)=.+$",
                  "/debug.log": r"(?m)^\[.+?\].*(?:PHP|ERROR|WARNING|Traceback)", "/database.sql": r"(?is)CREATE TABLE\s+.+?(?:INSERT INTO|PRIMARY KEY)"}
        for path, pattern in probes.items():
            url = root_url(ctx.target, path)
            if not ctx.engine.scope.allows(url):
                continue
            response = ctx.request(result, "GET", url, allow_redirects=False)
            if response is not None and response.status_code == 200 and re.search(pattern, response.text):
                result.add(url, "Exposed development/configuration file", f"{path} returned file-specific content rather than just a successful status. " + evidence_digest(response.text),
                    "Remove public access to development artifacts, configuration and backups.", severity="High" if path in ("/.env", "/database.sql") else "Medium", confidence="High")
        for url in ctx.javascript.get("source_maps", []):
            if not ctx.engine.scope.allows(url):
                continue
            response = ctx.request(result, "GET", url, allow_redirects=False)
            document = has_json(response) if response is not None else None
            if response is not None and response.status_code == 200 and isinstance(document, dict) and document.get("version") == 3 and document.get("sourcesContent"):
                result.add(url, "Source map exposes original source content", "Valid version-3 source map includes embedded sourcesContent; source text is withheld.",
                    "Review whether publishing original source is intentional and remove embedded secrets.", severity="Informational", confidence="High")
