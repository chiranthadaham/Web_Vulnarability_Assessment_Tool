"""Version matching against a local, source-attributed advisory feed."""
import json
from pathlib import Path
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version, InvalidVersion
from detector_common import BaseDetector


class CVEDetector(BaseDetector):
    key, name = "cve", "Known component vulnerabilities"

    def analyze(self, ctx, result):
        feed = Path(ctx.options.get("cve_advisory_file") or Path(__file__).parent / "data" / "advisories.json")
        try:
            database = json.loads(feed.read_text(encoding="utf-8"))
            entries = database["advisories"]
            if not isinstance(entries, list):
                raise ValueError("advisories must be a list")
        except (OSError, ValueError, KeyError) as error:
            result.coverage = "requires_configuration"
            result.notes.append("Advisory feed unavailable or invalid: " + str(error))
            return
        result.notes.append("Local advisory feed checked on " + str(database.get("reviewed_at", "unknown date")) + "; coverage is limited to its entries. No-match is not an up-to-date declaration.")
        versioned = [tech for tech in ctx.technologies if tech.get("version")]
        if not versioned or not entries:
            result.coverage = "requires_configuration"
            result.notes.append("No usable component versions or advisory entries; broad CVE assessment is unavailable.")
            return
        covered = set()
        for technology in versioned:
            for advisory in entries:
                if technology["name"].lower() not in {name.lower() for name in advisory.get("products", [])}:
                    continue
                try:
                    version = Version(technology["version"])
                    affected = SpecifierSet(advisory["affected"])
                except (InvalidVersion, InvalidSpecifier, KeyError) as error:
                    result.notes.append("Unsupported version/range skipped: " + str(error))
                    continue
                covered.add(technology["name"])
                result.checks_performed += 1
                if version in affected and advisory.get("id") and advisory.get("reference"):
                    result.add(technology.get("source", ctx.target), "Component version matches " + advisory["id"],
                        f"{technology['name']} {technology['version']} matches affected range {advisory['affected']}. Source: {advisory['reference']}",
                        advisory.get("recommendation", "Install a vendor-fixed version and assess application-specific impact."), severity=advisory.get("severity", "Medium"), confidence="Medium",
                        description="Version match only: fingerprint uncertainty, backported fixes and application reachability can affect exploitability.")
        result.coverage = "limited_database"
        result.notes.append("Products evaluated against available advisories: " + (", ".join(sorted(covered)) or "none"))
