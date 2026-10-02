"""Organize discovered attack surfaces without declaring vulnerabilities."""
from urllib.parse import urlsplit

class EndpointAnalyzer:
    def analyze(self, crawl_result, scope):
        urls = set(crawl_result.urls) | set(crawl_result.js_endpoints)
        urls.update(form.action for form in crawl_result.forms)
        records = []
        for url in sorted(urls):
            path = urlsplit(url).path.lower()
            categories = []
            for name, markers in {"administration": ("/admin", "/dashboard"), "authentication": ("/login", "/logout", "/signin"),
                                  "api": ("/api", "/graphql"), "debug": ("/debug", "/metrics", "/actuator"),
                                  "upload": ("/upload",), "download": ("/download",)}.items():
                if any(marker in path for marker in markers):
                    categories.append(name)
            records.append({"url": url, "in_scope": scope.allows(url), "categories": categories,
                            "parameters": sorted(crawl_result.parameters.get(url, []))})
        return {"endpoints": records, "csrf_candidates": len(crawl_result.csrf_candidates),
                "redirect_candidates": {u: sorted(v) for u, v in crawl_result.redirect_param_candidates.items()},
                "path_candidates": {u: sorted(v) for u, v in crawl_result.path_param_candidates.items()}}
