"""Minimal GraphQL discovery/introspection; no depth or resource-exhaustion tests."""
from urllib.parse import urlsplit
from detector_common import BaseDetector, root_url, has_json


class GraphQLDetector(BaseDetector):
    key, name = "graphql", "GraphQL security"

    def analyze(self, ctx, result):
        urls = {url for url in set(ctx.crawl.urls) | set(ctx.crawl.js_endpoints) if "graphql" in urlsplit(url).path.lower()}
        if ctx.active:
            urls.add(root_url(ctx.target, "/graphql"))
        detected = False
        for url in sorted(urls):
            if not ctx.engine.scope.allows(url):
                continue
            result.candidates.append({"url": url})
            if not ctx.active:
                continue
            response = ctx.request(result, "POST", url, json={"query": "query ScannerDiscovery { __typename }"}, allow_redirects=False)
            document = has_json(response) if response is not None else None
            if not isinstance(document, dict) or not isinstance(document.get("data"), dict) or not document["data"].get("__typename"):
                continue
            detected = True
            introspection = ctx.request(result, "POST", url, json={"query": "query ScannerSchema { __schema { queryType { name } mutationType { name } } }"}, allow_redirects=False)
            schema = has_json(introspection) if introspection is not None else None
            if isinstance(schema, dict) and isinstance(schema.get("data"), dict) and schema["data"].get("__schema"):
                result.add(url, "GraphQL schema introspection accessible", "A minimal __schema query returned query/mutation type metadata in the current scan session.",
                    "Review whether schema introspection is intended and enforce authorization on protected resolvers.", severity="Informational", confidence="High", method="POST")
            for case in ctx.options.get("graphql_cases", []):
                if case.get("url") != url or not case.get("query") or not case.get("protected_marker"):
                    continue
                probe = ctx.request(result, "POST", url, json={"query": case["query"]}, allow_redirects=False)
                document = has_json(probe) if probe is not None else None
                if isinstance(document, dict) and document.get("data") and case["protected_marker"] in str(document["data"]):
                    result.add(url, "Configured protected GraphQL field returned", "The explicit protected-field test returned the configured marker; session authorization must be reviewed.",
                        "Enforce resolver-level authentication and ownership checks.", severity="Medium", confidence="Medium", method="POST")
        if not result.errors and not detected:
            result.coverage = "not_applicable" if ctx.active or not urls else "indicator_only"
        result.notes.append("Introspection and public GraphQL are not automatically vulnerabilities. No mutations or query-depth stress tests are generated.")
