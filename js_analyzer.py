"""Passive JavaScript endpoint and source-map discovery; no JS execution."""
import re
from urllib.parse import urljoin, urldefrag
from bs4 import BeautifulSoup

class JavaScriptAnalyzer:
    ENDPOINT = re.compile(r"(?:fetch|axios\.(?:get|post|put|delete))\s*\(\s*['\"]([^'\"]+)['\"]")
    def analyze(self, responses, scope):
        endpoints, scripts, source_maps = set(), set(), set()
        for url, response in responses.items():
            content_type = response.headers.get("Content-Type", "").lower()
            texts = []
            if "html" in content_type:
                soup = BeautifulSoup(response.text, "html.parser")
                for script in soup.find_all("script"):
                    if script.get("src"):
                        scripts.add(urldefrag(urljoin(url, script["src"]))[0])
                    else:
                        texts.append(script.get_text())
            elif "javascript" in content_type or url.split("?")[0].endswith(".js"):
                texts.append(response.text)
            for text in texts:
                values = [match.group(1) for match in self.ENDPOINT.finditer(text)]
                values.extend(re.findall(r"\.open\s*\(\s*['\"](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]\s*,\s*['\"]([^'\"]+)['\"]", text, re.I))
                for value in values:
                    endpoint = urldefrag(urljoin(url, value))[0]
                    if scope.allows(endpoint):
                        endpoints.add(endpoint)
                for value in re.findall(r"sourceMappingURL=([^\s]+)", text):
                    if not value.startswith("data:"):
                        source_maps.add(urljoin(url, value))
        return {"endpoints": sorted(endpoints), "scripts": sorted(scripts), "source_maps": sorted(source_maps),
                "limitations": "Static extraction only; dynamic endpoints and JavaScript execution are not analyzed."}
