"""WordPress component discovery and configuration evidence; no login attacks."""
import re
from urllib.parse import parse_qs, urljoin, urlsplit
from detector_common import BaseDetector, root_url, has_json


class WordPressDetector(BaseDetector):
    key, name = "wordpress", "WordPress security"

    def analyze(self, ctx, result):
        detected = any(tech["name"].lower() == "wordpress" for tech in ctx.technologies)
        for url, response, soup in ctx.html():
            if "/wp-content/" in response.text or "/wp-includes/" in response.text:
                detected = True
            for tag in soup.find_all(["script", "link"]):
                resource = tag.get("src") or tag.get("href") or ""
                match = re.search(r"/wp-content/(plugins|themes)/([^/]+)/", resource)
                if match:
                    result.candidates.append({"component_type": match.group(1), "component": match.group(2), "version_hint": parse_qs(urlsplit(resource).query).get("ver", [None])[0], "source": urljoin(url, resource)})
                    result.checks_performed += 1
        if not detected:
            result.coverage = "not_applicable"
            return
        result.notes.append("Plugin/theme URL versions are hints, not reliable product versions. Public wp-login, REST APIs and XML-RPC are not automatically vulnerabilities.")
        if not ctx.active:
            result.coverage = "indicator_only"
            return
        for path in ("/wp-content/debug.log", "/wp-json/wp/v2/users"):
            url = root_url(ctx.target, path)
            if not ctx.engine.scope.allows(url):
                continue
            response = ctx.request(result, "GET", url, allow_redirects=False)
            if response is None or response.status_code != 200:
                continue
            if path.endswith("debug.log") and re.search(r"(?m)^\[.+?\].*PHP (?:Warning|Notice|Fatal error)", response.text):
                result.add(url, "WordPress debug log publicly readable", "WordPress log path returned timestamped PHP diagnostic entries; content withheld.",
                    "Disable public debug logging and restrict log storage.", severity="Medium", confidence="High")
            elif not path.endswith("debug.log"):
                document = has_json(response)
                if isinstance(document, list) and document and isinstance(document[0], dict) and "slug" in document[0] and "id" in document[0]:
                    result.add(url, "WordPress public author identifiers", "REST users endpoint returned author IDs and slugs; values withheld. Author publication may be intentional.",
                        "Review whether public author metadata matches the site's privacy policy.", severity="Informational", confidence="High")
