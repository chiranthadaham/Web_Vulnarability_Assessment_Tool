"""
Web Crawler (Extended)
=======================

Part of the Web Vulnerability Detection and Risk Assessment Scanner.

Purpose:
    Starting from a validated target URL, map out the application's
    attack surface AND collect the extra signals the expanded detector
    set needs â€” not just "here are the parameters" but "here is what
    is worth testing them for."

This module still does NOT perform vulnerability testing. It collects
evidence; the detector modules decide what's actually exploitable.

Vulnerability classes this crawler now feeds, beyond the original
XSS / SQLi / missing-security-header set:

    - CSRF            -> forms flagged when they have no token-like
                          hidden field and use a state-changing method.
    - Open Redirect    -> parameters whose name suggests a redirect
                          target (url, next, return, redirect, ...),
                          plus every redirect chain actually observed.
    - Path Traversal   -> parameters whose name suggests a file/path
                          argument (file, path, page, template, ...).
    - Info Disclosure  -> HTML comments, Server/X-Powered-By banners,
                          directory-listing pages, robots.txt/sitemap
                          entries that reveal hidden paths.
    - JS Endpoint      -> API-looking paths pulled out of inline and
                          external <script> content via regex, since
                          this crawler does not execute JavaScript.
"""

from __future__ import annotations

import csv
import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, is_dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag, parse_qsl
from xml.etree import ElementTree

import requests
import threading
from scan_control import check_cancelled
from bs4 import BeautifulSoup, Comment


# ----------------------------------------------------------------------
# Heuristic name lists â€” used to flag *candidate* params for the
# relevant detector, not to make a verdict. The verifier module still
# has final say on whether something is actually exploitable.
# ----------------------------------------------------------------------

REDIRECT_PARAM_NAMES = {
    "url", "next", "redirect", "redirect_uri", "redirect_url", "return",
    "return_url", "returnto", "return_to", "dest", "destination", "target",
    "continue", "callback", "forward", "out", "goto", "link",
}

PATH_PARAM_NAMES = {
    "file", "filename", "path", "filepath", "page", "template", "doc",
    "document", "include", "load", "view", "folder", "dir", "download",
}

CSRF_TOKEN_NAME_HINTS = ("csrf", "token", "authenticity", "_token", "nonce")

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

INFO_DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version")

# Pulls path-like strings such as "/api/v1/users/123" or "/wp-json/..."
# out of raw JS text without needing to execute it.
JS_ENDPOINT_PATTERN = re.compile(
    r"""["'`](/(?:api|graphql|v[0-9]+|rest|internal|admin|wp-json)[a-zA-Z0-9_\-/{}.]*)["'`]""",
    re.IGNORECASE,
)

DIRECTORY_LISTING_MARKERS = ("Index of /", "Directory Listing For", "Parent Directory")


# ----------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------

@dataclass
class FormInfo:
    action: str
    method: str
    source_url: str
    inputs: list = field(default_factory=list)      # [{"name","type","value"}]
    has_csrf_token: bool = False
    state_changing: bool = False                      # POST/PUT/PATCH/DELETE
    csrf_candidate: bool = False                       # state-changing + no token


@dataclass
class PageInfo:
    url: str
    status_code: int
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)        # name -> attribute dict
    redirect_chain: list = field(default_factory=list)  # [(from_url, to_url, status)]
    comments: list = field(default_factory=list)        # HTML comments found
    info_disclosure_headers: dict = field(default_factory=dict)
    is_directory_listing: bool = False


@dataclass
class CrawlResult:
    target: str
    urls: set = field(default_factory=set)
    urls_with_params: set = field(default_factory=set)
    parameters: dict = field(default_factory=dict)       # url -> set(param names)
    redirect_param_candidates: dict = field(default_factory=dict)   # url -> set(names)
    path_param_candidates: dict = field(default_factory=dict)       # url -> set(names)
    forms: list = field(default_factory=list)             # list[FormInfo]
    csrf_candidates: list = field(default_factory=list)    # subset of forms
    pages: dict = field(default_factory=dict)              # url -> PageInfo
    js_endpoints: set = field(default_factory=set)
    robots_paths: set = field(default_factory=set)
    sitemap_paths: set = field(default_factory=set)
    directory_listing_urls: set = field(default_factory=set)
    errors: dict = field(default_factory=dict)
    pages_crawled: int = 0

    # ------------------------------------------------------------------
    # Export methods â€” write this crawl's data straight to a document.
    # Standalone: only needs csv/json/pathlib/datetime from stdlib,
    # no dependency on finding_manager, verifier, or report_generator.
    # ------------------------------------------------------------------

    def result_folder_name(self) -> str:
        """
        Derive a filesystem-safe folder name from the target's hostname,
        e.g. "https://sub.example.co.uk/path" -> "sub.example.co.uk".
        """
        hostname = urlparse(self.target).hostname or "unknown-target"
        # Strip characters that are awkward/invalid in folder names on
        # common filesystems (mainly relevant for unusual hostnames).
        safe = re.sub(r'[<>:"/\\|?*]', "_", hostname)
        return safe

    def export_all(self, results_root: str = "results") -> dict:
        """
        Write JSON, CSV, and HTML exports into:

            <results_root>/<domain>/crawl_result.json
            <results_root>/<domain>/crawl_result.csv   (+ crawl_result_forms.csv)
            <results_root>/<domain>/crawl_result.html

        Every scanned site gets its own subfolder under one shared
        "results" directory, so re-running the scanner against
        multiple targets never overwrites a previous site's output.

        Returns
        -------
        dict
            {"folder": path, "json": path, "csv": path, "html": path}
        """
        folder = Path(results_root) / self.result_folder_name()
        folder.mkdir(parents=True, exist_ok=True)

        return {
            "folder": str(folder),
            "json": self.export_json(folder / "crawl_result.json"),
            "csv": self.export_csv(folder / "crawl_result.csv"),
            "html": self.export_html(folder / "crawl_result.html"),
        }

    def to_dict(self) -> dict:
        """
        JSON-safe representation of the crawl. Converts sets to sorted
        lists and nested dataclasses (FormInfo, PageInfo) to dicts so
        json.dumps() doesn't choke on them.
        """
        def convert(value):
            if is_dataclass(value):
                return {k: convert(v) for k, v in asdict(value).items()}
            if isinstance(value, dict):
                return {str(k): convert(v) for k, v in value.items()}
            if isinstance(value, (set, list, tuple)):
                items = [convert(v) for v in value]
                try:
                    return sorted(items, key=str)
                except TypeError:
                    return items
            return value

        return {
            "target": self.target,
            "pages_crawled": self.pages_crawled,
            "urls": convert(self.urls),
            "urls_with_params": convert(self.urls_with_params),
            "parameters": convert(self.parameters),
            "redirect_param_candidates": convert(self.redirect_param_candidates),
            "path_param_candidates": convert(self.path_param_candidates),
            "forms": [convert(f) for f in self.forms],
            "csrf_candidates": [convert(f) for f in self.csrf_candidates],
            "js_endpoints": convert(self.js_endpoints),
            "robots_paths": convert(self.robots_paths),
            "sitemap_paths": convert(self.sitemap_paths),
            "directory_listing_urls": convert(self.directory_listing_urls),
            "errors": convert(self.errors),
        }

    def export_json(self, path: str) -> str:
        """Write the full crawl result to a JSON file. Returns the path written."""
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return str(out_path)

    def export_csv(self, path: str) -> str:
        """
        Write a flat, spreadsheet-friendly view of the crawl: one row
        per discovered URL, with its parameter names and candidate
        flags. Forms/JS endpoints/robots paths are summarized in
        separate CSV files alongside it (same basename, suffixed).
        """
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        for url in sorted(self.urls):
            rows.append({
                "url": url,
                "parameters": ", ".join(sorted(self.parameters.get(url, []))),
                "redirect_candidates": ", ".join(sorted(self.redirect_param_candidates.get(url, []))),
                "path_traversal_candidates": ", ".join(sorted(self.path_param_candidates.get(url, []))),
                "is_directory_listing": url in self.directory_listing_urls,
            })

        with out_path.open("w", newline="", encoding="utf-8") as fh:
            fieldnames = ["url", "parameters", "redirect_candidates",
                          "path_traversal_candidates", "is_directory_listing"]
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        # Forms get their own CSV since they don't share the URL-row shape.
        forms_path = out_path.with_name(out_path.stem + "_forms.csv")
        with forms_path.open("w", newline="", encoding="utf-8") as fh:
            fieldnames = ["action", "method", "source_url", "has_csrf_token",
                          "csrf_candidate", "field_names"]
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for form in self.forms:
                writer.writerow({
                    "action": form.action,
                    "method": form.method,
                    "source_url": form.source_url,
                    "has_csrf_token": form.has_csrf_token,
                    "csrf_candidate": form.csrf_candidate,
                    "field_names": ", ".join(i["name"] for i in form.inputs),
                })

        return str(out_path)

    def export_html(self, path: str) -> str:
        """Write a simple standalone HTML summary of the crawl. Returns the path written."""
        rows_html = []
        for url in sorted(self.urls):
            params = ", ".join(sorted(self.parameters.get(url, []))) or "&mdash;"
            redirect = ", ".join(sorted(self.redirect_param_candidates.get(url, []))) or "&mdash;"
            path_hit = ", ".join(sorted(self.path_param_candidates.get(url, []))) or "&mdash;"
            listing = "Yes" if url in self.directory_listing_urls else "No"
            rows_html.append(
                f"<tr><td>{url}</td><td>{params}</td><td>{redirect}</td>"
                f"<td>{path_hit}</td><td>{listing}</td></tr>"
            )

        forms_html = []
        for form in self.forms:
            flag = "CSRF candidate" if form.csrf_candidate else ""
            fields = ", ".join(i["name"] for i in form.inputs)
            forms_html.append(
                f"<tr><td>{form.method}</td><td>{form.action}</td>"
                f"<td>{form.source_url}</td><td>{fields}</td><td>{flag}</td></tr>"
            )

        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Crawl Summary â€” {self.target}</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 2rem; background: #f7f7f9; }}
  h1, h2 {{ margin-top: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; margin-bottom: 1.5rem; }}
  th, td {{ border: 1px solid #ddd; padding: 6px 8px; text-align: left; font-size: 0.85rem; word-break: break-all; }}
  th {{ background: #333; color: #fff; }}
  tr:nth-child(even) {{ background: #f2f2f2; }}
  .meta {{ color: #555; }}
</style></head>
<body>
<h1>Crawl Summary</h1>
<p class="meta">Target: {self.target} &nbsp;|&nbsp; Generated: {datetime.now(timezone.utc).isoformat(timespec="seconds")}
&nbsp;|&nbsp; Pages crawled: {self.pages_crawled} &nbsp;|&nbsp; URLs found: {len(self.urls)}</p>

<h2>URLs ({len(self.urls)})</h2>
<table><tr><th>URL</th><th>Parameters</th><th>Redirect candidates</th>
<th>Path-traversal candidates</th><th>Directory listing?</th></tr>
{''.join(rows_html)}
</table>

<h2>Forms ({len(self.forms)})</h2>
<table><tr><th>Method</th><th>Action</th><th>Source page</th><th>Fields</th><th>Flag</th></tr>
{''.join(forms_html)}
</table>

<h2>JS Endpoints ({len(self.js_endpoints)})</h2>
<ul>{''.join(f'<li>{ep}</li>' for ep in sorted(self.js_endpoints))}</ul>

<h2>robots.txt / sitemap.xml paths ({len(self.robots_paths) + len(self.sitemap_paths)})</h2>
<ul>{''.join(f'<li>{p}</li>' for p in sorted(self.robots_paths | self.sitemap_paths))}</ul>

</body></html>
"""
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(html, encoding="utf-8")
        return str(out_path)


class WebCrawler:
    def __init__(
        self,
        base_url: str,
        max_depth: int | None = None,
        max_pages: int | None = None,
        timeout: int = 10,
        user_agent: str = "University-Web-Vulnerability-Scanner/1.0",
        request_delay: float = 0.0,
        max_workers: int = 10,
        session=None,
        scope_manager=None,
    ):
        self.base_url = base_url
        self.base_host = urlparse(base_url).hostname
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.request_delay = request_delay  # politeness delay â€” only applied when max_workers=1
        self.max_workers = max_workers        # concurrent in-flight requests per crawl depth

        self.scope_manager = scope_manager
        self.session = session if session is not None else requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

        # Connection pool sized to match worker count, otherwise requests
        # silently queues connections behind the scenes and threading
        # buys nothing â€” this is the part people usually forget.
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=max_workers, pool_maxsize=max_workers
        )
        if session is None:
            self.session.mount("http://", adapter)
            self.session.mount("https://", adapter)

        self.result = CrawlResult(target=base_url)
        self._visited: set = set()
        self._network_slots = threading.BoundedSemaphore(max_workers)
        self._script_pool = None

    # ------------------------------------------------------------------
    # Scope / normalization
    # ------------------------------------------------------------------

    def _in_scope(self, url: str) -> bool:
        if self.scope_manager is not None:
            return self.scope_manager.allows(url)
        try:
            host = urlparse(url).hostname
        except Exception:
            return False
        return host is not None and host == self.base_host

    @staticmethod
    def _normalize(url: str) -> str:
        clean, _ = urldefrag(url)
        return clean

    # ------------------------------------------------------------------
    # robots.txt / sitemap.xml â€” cheap source of hidden paths
    # ------------------------------------------------------------------

    def _load_robots_and_sitemap(self) -> None:
        robots_url = urljoin(self.base_url, "/robots.txt")
        try:
            resp = self.session.get(robots_url, timeout=self.timeout)
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            self.result.robots_paths.add(urljoin(self.base_url, path))
                    elif line.lower().startswith("sitemap:"):
                        sitemap_url = line.split(":", 1)[1].strip()
                        self._load_sitemap(sitemap_url)
        except requests.exceptions.RequestException:
            pass  # robots.txt is optional; absence is not an error

        # Also try the conventional sitemap location even if robots.txt
        # didn't point to one.
        self._load_sitemap(urljoin(self.base_url, "/sitemap.xml"))

    def _load_sitemap(self, sitemap_url: str) -> None:
        try:
            resp = self.session.get(sitemap_url, timeout=self.timeout)
            if resp.status_code != 200:
                return
            root = ElementTree.fromstring(resp.content)
            for elem in root.iter():
                if elem.tag.endswith("loc") and elem.text:
                    self.result.sitemap_paths.add(elem.text.strip())
        except (requests.exceptions.RequestException, ElementTree.ParseError):
            pass

    # ------------------------------------------------------------------
    # Extraction helpers
    # ------------------------------------------------------------------

    def _extract_links(self, soup: BeautifulSoup, page_url: str) -> list:
        links = []
        for tag in soup.find_all("a", href=True):
            absolute = self._normalize(urljoin(page_url, tag["href"]))
            if absolute.startswith(("http://", "https://")):
                links.append(absolute)
        return links

    def _extract_comments(self, soup: BeautifulSoup) -> list:
        return [c.strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment)) if c.strip()]

    def _extract_js_endpoints(self, soup: BeautifulSoup, page_url: str) -> set:
        """
        Returns the set of endpoint-looking strings found in this page's
        inline and external scripts. Pure â€” does not touch self.result,
        so it's safe to call from a worker thread; the caller merges
        the returned set afterward.
        """
        matches = set()

        # Inline <script> content
        for script in soup.find_all("script"):
            if script.string:
                matches.update(JS_ENDPOINT_PATTERN.findall(script.string))

        # External .js files referenced from the page. Fetching these
        # here (inside the same worker call) means they ride along with
        # the page's own concurrent slot instead of adding a second,
        # separate round of sequential requests afterward.
        urls = [urljoin(page_url, script["src"]) for script in soup.find_all("script", src=True)]
        urls = [url for url in urls if self._in_scope(url)]
        if self._script_pool is None or self.max_workers == 1:
            for url in urls:
                matches.update(self._fetch_script_endpoints(url))
        else:
            # Separate executor avoids page workers waiting on their own pool.
            futures = [self._script_pool.submit(self._fetch_script_endpoints, url) for url in urls]
            for future in futures:
                matches.update(future.result())

        return matches

    def _discovery_get(self, url, **kwargs):
        with self._network_slots:
            check_cancelled(getattr(self.session, 'cancel_event', None))
            return self.session.get(url, **kwargs)

    def _fetch_script_endpoints(self, url):
        try:
            response = self._discovery_get(url, timeout=self.timeout)
            if (response.status_code == 200 and "javascript" in response.headers.get("Content-Type", "").lower()) or url.endswith(".js"):
                return set(JS_ENDPOINT_PATTERN.findall(response.text))
        except requests.exceptions.RequestException:
            pass
        return set()

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> list:
        """
        Returns the list of FormInfo discovered on this page. Pure â€” does
        not touch self.result.csrf_candidates; the caller (crawl(), in
        the main thread) filters csrf_candidate forms out of the
        returned list itself. Keeping this pure is what makes it safe
        to call from a worker thread.
        """
        forms = []
        for form_tag in soup.find_all("form"):
            action = form_tag.get("action", "").strip() or page_url
            action = urljoin(page_url, action)
            method = (form_tag.get("method", "get").strip() or "get").upper()
            if method not in ("GET", "POST"):
                method = "GET"

            inputs = []
            has_token = False
            for field_tag in form_tag.find_all(["input", "textarea", "select"]):
                name = field_tag.get("name")
                if not name:
                    continue
                field_type = field_tag.get("type", "text") if field_tag.name == "input" else field_tag.name
                value = field_tag.get("value", "")
                inputs.append({"name": name, "type": field_type, "value": value})

                if any(hint in name.lower() for hint in CSRF_TOKEN_NAME_HINTS):
                    has_token = True

            state_changing = method in STATE_CHANGING_METHODS or method == "POST"
            csrf_candidate = state_changing and not has_token

            forms.append(FormInfo(
                action=action,
                method=method,
                source_url=page_url,
                inputs=inputs,
                has_csrf_token=has_token,
                state_changing=state_changing,
                csrf_candidate=csrf_candidate,
            ))

        return forms


    def _record_parameters(self, url: str) -> None:
        parsed = urlparse(url)
        if not parsed.query:
            return
        self.result.urls_with_params.add(url)
        names = {name for name, _ in parse_qsl(parsed.query)}
        self.result.parameters.setdefault(url, set()).update(names)

        redirect_hits = {n for n in names if n.lower() in REDIRECT_PARAM_NAMES}
        if redirect_hits:
            self.result.redirect_param_candidates.setdefault(url, set()).update(redirect_hits)

        path_hits = {n for n in names if n.lower() in PATH_PARAM_NAMES}
        if path_hits:
            self.result.path_param_candidates.setdefault(url, set()).update(path_hits)

    # ------------------------------------------------------------------
    # Core crawl loop
    #
    # Processed one BFS depth-level at a time: every URL at the current
    # depth is fetched CONCURRENTLY (up to max_workers in flight), then
    # the main thread merges results and builds the next level. This is
    # the main speed win â€” crawling is I/O-bound (waiting on network),
    # so overlapping requests instead of doing them one-by-one is a
    # large real-world speedup for the same amount of work.
    #
    # Discovery rules are unchanged: same max_depth, same max_pages cap,
    # same scope restriction, same dedup via self._visited â€” all of
    # that bookkeeping still happens in the main thread only, so there's
    # no risk of two threads discovering the same link and double-
    # queuing it.
    # ------------------------------------------------------------------

    def crawl(self) -> CrawlResult:
        with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="script-discovery") as pool:
            self._script_pool = pool
            try:
                return self._crawl_pages()
            finally:
                self._script_pool = None

    def _crawl_pages(self) -> CrawlResult:
        self._load_robots_and_sitemap()

        start_url = self._normalize(self.base_url)
        self._visited.add(start_url)
        current_level = [(start_url, 0)]

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            while current_level and (self.max_pages is None or self.result.pages_crawled < self.max_pages):
                batch = current_level if self.max_pages is None else current_level[:self.max_pages - self.result.pages_crawled]

                futures = [
                    executor.submit(self._process_url, url, depth)
                    for url, depth in batch
                ]

                next_level = []
                for future in as_completed(futures):
                    url, depth, page_info, forms, links, js_matches = future.result()

                    if page_info is None:
                        continue  # request failed; already recorded in self.result.errors

                    self.result.pages_crawled += 1
                    self.result.urls.add(url)
                    self.result.pages[url] = page_info
                    self._record_parameters(url)

                    if page_info.is_directory_listing:
                        self.result.directory_listing_urls.add(url)

                    self.result.forms.extend(forms)
                    self.result.csrf_candidates.extend(f for f in forms if f.csrf_candidate)
                    self.result.js_endpoints.update(js_matches)

                    for link in links:
                        if link in self._visited or not self._in_scope(link):
                            continue
                        self._visited.add(link)
                        next_level.append((link, depth + 1))

                current_level = next_level

        return self.result

    def _process_url(self, url: str, depth: int):
        """
        Runs in a worker thread. Fetches the page and â€” if it's HTML â€”
        parses it and extracts forms, JS endpoints, and outgoing links
        in the same call, so all of that I/O (including any external
        .js files) happens concurrently with every other in-flight URL
        at this depth rather than serially afterward.

        Returns a plain tuple (not touching self.result) so the main
        thread does all shared-state mutation itself â€” that's what
        keeps this safe to run across multiple threads at once.
        """
        page_info, html = self._fetch(url)

        if page_info is None or html is None:
            return url, depth, page_info, [], [], set()

        soup = BeautifulSoup(html, "html.parser")
        page_info.comments = self._extract_comments(soup)
        forms = self._extract_forms(soup, url)
        js_matches = self._extract_js_endpoints(soup, url)
        links = self._extract_links(soup, url) if self.max_depth is None or depth < self.max_depth else []

        return url, depth, page_info, forms, links, js_matches

    def _fetch(self, url: str):
        """
        Fetch a URL and return (PageInfo, html_text_or_None).
        Captures headers, cookies, and redirect chain regardless of
        content type; only returns HTML text when the response is HTML.
        """
        try:
            response = self._discovery_get(url, timeout=self.timeout, allow_redirects=True)
        except requests.exceptions.RequestException as error:
            self.result.errors[url] = str(error)
            return None, None

        redirect_chain = [
            (r.url, r.headers.get("Location", ""), r.status_code) for r in response.history
        ]

        cookies = {
            c.name: {
                "secure": c.secure,
                "httponly": bool(c.has_nonstandard_attr("HttpOnly") or c._rest.get("HttpOnly")),
                "samesite": c._rest.get("SameSite"),
            }
            for c in self.session.cookies
        }

        info_disclosure = {
            h: response.headers[h] for h in INFO_DISCLOSURE_HEADERS if h in response.headers
        }

        page_info = PageInfo(
            url=url,
            status_code=response.status_code,
            headers=dict(response.headers),
            cookies=cookies,
            redirect_chain=redirect_chain,
            info_disclosure_headers=info_disclosure,
        )

        content_type = response.headers.get("Content-Type", "").lower()
        is_html = "text/html" in content_type or "application/xhtml+xml" in content_type

        if is_html:
            page_info.is_directory_listing = any(
                marker in response.text for marker in DIRECTORY_LISTING_MARKERS
            )
            return page_info, response.text

        return page_info, None


def crawl_target(base_url: str, max_depth: int | None = None, max_pages: int | None = None) -> CrawlResult:
    crawler = WebCrawler(base_url, max_depth=max_depth, max_pages=max_pages)
    return crawler.crawl()


def main():
    target = input("Enter validated target URL: ").strip()
    result = crawl_target(target)

    print("\n--- Crawl Summary ---")
    print("Target:", result.target)
    print("Pages crawled:", result.pages_crawled)
    print("Unique URLs found:", len(result.urls))
    print("URLs with parameters:", len(result.urls_with_params))
    print("Forms found:", len(result.forms))
    print("CSRF candidate forms:", len(result.csrf_candidates))
    print("Open-redirect candidate params:", sum(len(v) for v in result.redirect_param_candidates.values()))
    print("Path-traversal candidate params:", sum(len(v) for v in result.path_param_candidates.values()))
    print("JS endpoints discovered:", len(result.js_endpoints))
    print("robots.txt paths:", len(result.robots_paths))
    print("sitemap.xml paths:", len(result.sitemap_paths))
    print("Directory listing pages:", len(result.directory_listing_urls))

    if result.csrf_candidates:
        print("\nCSRF candidates:")
        for f in result.csrf_candidates:
            print(f"  [{f.method}] {f.action} (from {f.source_url})")

    if result.redirect_param_candidates:
        print("\nOpen redirect candidates:")
        for url, names in result.redirect_param_candidates.items():
            print(f"  {url} -> {sorted(names)}")

    if result.path_param_candidates:
        print("\nPath traversal candidates:")
        for url, names in result.path_param_candidates.items():
            print(f"  {url} -> {sorted(names)}")

    if result.errors:
        print("\nErrors:")
        for url, message in result.errors.items():
            print(f"  {url}: {message}")

    print("\n--- Exporting ---")
    paths = result.export_all(results_root="results")
    print("Folder ->", paths["folder"])
    print("JSON   ->", paths["json"])
    print("CSV    ->", paths["csv"])
    print("HTML   ->", paths["html"])


if __name__ == "__main__":
    main()