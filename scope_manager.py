"""Central URL scope policy shared by discovery and detectors."""
from urllib.parse import urlsplit, unquote

class ScopeManager:
    def __init__(self, target, allowed_hosts=None, allowed_ports=None, allowed_paths=None):
        parsed = urlsplit(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Target must be an HTTP(S) URL without embedded credentials")
        self.hosts = {parsed.hostname.lower(), *(h.lower() for h in (allowed_hosts or []))}
        self.ports = set(allowed_ports or [parsed.port or (443 if parsed.scheme == "https" else 80)])
        self.paths = tuple(allowed_paths or ["/"])

    def allows(self, url):
        try:
            parsed = urlsplit(url)
            path = unquote(parsed.path or "/")
            if "\\" in path or any(part in (".", "..") for part in path.split("/")):
                return False
            return (parsed.scheme in ("http", "https") and not parsed.username and not parsed.password
                    and parsed.hostname is not None and parsed.hostname.lower() in self.hosts
                    and (parsed.port or (443 if parsed.scheme == "https" else 80)) in self.ports
                    and any(prefix == "/" or path == prefix.rstrip("/") or path.startswith(prefix.rstrip("/") + "/") for prefix in self.paths))
        except (ValueError, TypeError):
            return False
