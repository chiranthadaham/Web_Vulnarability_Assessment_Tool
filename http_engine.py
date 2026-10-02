"""Scoped transport with optional parallel discovery and a shared budget."""
from contextlib import contextmanager, nullcontext
import threading
import time
from urllib.parse import urljoin
import requests
from rate_limiter import RateLimiter
from scan_control import check_cancelled

class ScopeError(requests.exceptions.RequestException):
    pass

class RequestLimitError(requests.exceptions.RequestException):
    pass

class HTTPEngine:
    def __init__(self, scope, session, timeout=10, max_requests=None, delay=0.02, max_redirects=None, cancel_event=None):
        self.cancel_event = cancel_event
        if timeout <= 0 or (max_requests is not None and max_requests < 1) or delay < 0 or (max_redirects is not None and max_redirects < 0):
            raise ValueError("Invalid HTTP engine limits")
        self.scope, self.session = scope, session
        self.timeout, self.max_requests, self.delay = timeout, max_requests, delay
        self.max_redirects = max_redirects
        self.requests_sent = 0
        self.blocked_requests = 0
        self._last_request = 0.0
        self._lock = threading.RLock()
        self.responses = {}
        self.rate_limiter = RateLimiter(delay)
        self._parallel = False
        self._workers = threading.local()
        self._worker_sessions = []

    @contextmanager
    def parallel_requests(self):
        """Enable isolated worker sessions during discovery only."""
        if self._parallel:
            raise RuntimeError('Parallel discovery is already enabled')
        self._parallel = True
        try:
            yield self
        finally:
            self._parallel = False
            for session in self._worker_sessions:
                session.close()
            self._worker_sessions.clear()
            self._workers = threading.local()

    def _request_session(self):
        if not self._parallel:
            return self.session
        if not hasattr(self._workers,'session'):
            worker = requests.Session()
            with self._lock:
                worker.headers.update(self.session.headers)
                worker.auth = self.session.auth
                worker.trust_env = self.session.trust_env
                worker.verify = self.session.verify
                worker.cert = self.session.cert
                worker.proxies.update(self.session.proxies)
                self._worker_sessions.append(worker)
            self._workers.session = worker
        with self._lock:
            # Each request begins with the latest shared authentication cookies.
            self._workers.session.cookies.clear()
            self._workers.session.cookies.update(self.session.cookies)
        return self._workers.session

    @property
    def headers(self):
        return self.session.headers

    @property
    def cookies(self):
        return self.session.cookies

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def request(self, method, url, **kwargs):
        with (nullcontext() if self._parallel else self._lock):
            follow = kwargs.pop("allow_redirects", True)
            kwargs.setdefault("timeout", self.timeout)
            history = []
            hop = 0
            visited = set()
            while True:
                check_cancelled(self.cancel_event)
                prepared = requests.Request(method, url, params=kwargs.get("params")).prepare().url
                if not self.scope.allows(prepared):
                    with self._lock:
                        self.blocked_requests += 1
                    raise ScopeError("Request blocked by scan scope")
                redirect_key = (method.upper(), prepared)
                if redirect_key in visited:
                    raise requests.exceptions.TooManyRedirects("Redirect cycle detected")
                visited.add(redirect_key)
                self.rate_limiter.acquire()
                with self._lock:
                    check_cancelled(self.cancel_event)
                    if self.max_requests is not None and self.requests_sent >= self.max_requests:
                        raise RequestLimitError("Scan request budget exhausted")
                    self.requests_sent += 1
                    self._last_request = time.monotonic()
                response = self._request_session().request(method, url, allow_redirects=False, **kwargs)
                with self._lock:
                    self.responses[response.url] = response
                    if self._parallel:
                        self.session.cookies.update(response.cookies)
                check_cancelled(self.cancel_event)
                if not follow or response.status_code not in (301, 302, 303, 307, 308) or not response.headers.get("Location"):
                    response.history = history
                    return response
                if self.max_redirects is not None and hop == self.max_redirects:
                    raise requests.exceptions.TooManyRedirects("Redirect limit exceeded")
                hop += 1
                history.append(response)
                url = urljoin(response.url, response.headers["Location"])
                kwargs.pop("params", None)
                if response.status_code == 303 and method.upper() != "HEAD" or response.status_code == 302 and method.upper() != "HEAD" or response.status_code == 301 and method.upper() == "POST":
                    method = "GET"
                    for key in ("data", "json", "files"):
                        kwargs.pop(key, None)
            raise requests.exceptions.TooManyRedirects()
