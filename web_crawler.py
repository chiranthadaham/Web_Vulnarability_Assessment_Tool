"""
Web Crawler (Extended)
=======================

Part of the Web Vulnerability Detection and Risk Assessment Scanner.

Purpose:
    Starting from a validated target URL, map out the application's
    attack surface AND collect the extra signals the expanded detector
    set needs — not just "here are the parameters" but "here is what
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

import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urldefrag, parse_qsl
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup, Comment


# ----------------------------------------------------------------------
# Heuristic name lists — used to flag *candidate* params for the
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


class WebCrawler:
    def __init__(
        self,
        base_url: str,
        max_depth: int = 2,
        max_pages: int = 100,
        timeout: int = 10,
        user_agent: str = "University-Web-Vulnerability-Scanner/1.0",
        request_delay: float = 0.0,
    ):
        self.base_url = base_url
        self.base_host = urlparse(base_url).hostname
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.request_delay = request_delay  # politeness delay between requests

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

        self.result = CrawlResult(target=base_url)
        self._visited: set = set()

    # ------------------------------------------------------------------
    # Scope / normalization
    # ------------------------------------------------------------------

    def _in_scope(self, url: str) -> bool:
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
    # robots.txt / sitemap.xml — cheap source of hidden paths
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

    def _extract_js_endpoints(self, soup: BeautifulSoup, page_url: str) -> None:
        # Inline <script> content
        for script in soup.find_all("script"):
            if script.string:
                for match in JS_ENDPOINT_PATTERN.findall(script.string):
                    self.result.js_endpoints.add(match)

        # External .js files referenced from the page
        for script in soup.find_all("script", src=True):
            js_url = urljoin(page_url, script["src"])
            if not self._in_scope(js_url):
                continue
            try:
                resp = self.session.get(js_url, timeout=self.timeout)
                if resp.status_code == 200 and "javascript" in resp.headers.get("Content-Type", "").lower() or js_url.endswith(".js"):
                    for match in JS_ENDPOINT_PATTERN.findall(resp.text):
                        self.result.js_endpoints.add(match)
            except requests.exceptions.RequestException:
                continue

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> list:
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

            form_info = FormInfo(
                action=action,
                method=method,
                source_url=page_url,
                inputs=inputs,
                has_csrf_token=has_token,
                state_changing=state_changing,
                csrf_candidate=csrf_candidate,
            )
            forms.append(form_info)
            if csrf_candidate:
                self.result.csrf_candidates.append(form_info)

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
    # ------------------------------------------------------------------

    def crawl(self) -> CrawlResult:
        self._load_robots_and_sitemap()

        start_url = self._normalize(self.base_url)
        queue = deque([(start_url, 0)])
        self._visited.add(start_url)

        while queue and self.result.pages_crawled < self.max_pages:
            url, depth = queue.popleft()

            page_info, html = self._fetch(url)
            if page_info is None:
                continue

            self.result.pages_crawled += 1
            self.result.urls.add(url)
            self.result.pages[url] = page_info
            self._record_parameters(url)

            if page_info.is_directory_listing:
                self.result.directory_listing_urls.add(url)

            if html is None:
                continue  # fetched but not HTML (e.g. an image) — nothing more to parse

            soup = BeautifulSoup(html, "html.parser")

            self.result.forms.extend(self._extract_forms(soup, url))
            self._extract_js_endpoints(soup, url)

            if depth >= self.max_depth:
                continue

            for link in self._extract_links(soup, url):
                if link in self._visited or not self._in_scope(link):
                    continue
                self._visited.add(link)
                queue.append((link, depth + 1))

        return self.result

    def _fetch(self, url: str):
        """
        Fetch a URL and return (PageInfo, html_text_or_None).
        Captures headers, cookies, and redirect chain regardless of
        content type; only returns HTML text when the response is HTML.
        """
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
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
            soup_for_comments = BeautifulSoup(response.text, "html.parser")
            page_info.comments = self._extract_comments(soup_for_comments)
            return page_info, response.text

        return page_info, None


def crawl_target(base_url: str, max_depth: int = 2, max_pages: int = 100) -> CrawlResult:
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


if __name__ == "__main__":
    main()