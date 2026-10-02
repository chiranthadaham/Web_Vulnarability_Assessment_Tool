"""WebSocket transport indicators and configured trusted-origin handshake checks."""
import base64
import hashlib
import re
import secrets
from urllib.parse import urlsplit, urlunsplit
from detector_common import BaseDetector


class WebSocketDetector(BaseDetector):
    key, name = "websocket", "WebSocket security"

    def analyze(self, ctx, result):
        candidates = set()
        for page_url, response in ctx.pages():
            for url in re.findall(r"wss?://[^\s'\"<>`]+", response.text):
                candidates.add(url)
                if url.startswith("ws://"):
                    result.add(page_url, "Insecure WebSocket URL referenced", "Page or script contains a ws:// endpoint reference; socket use has not been observed.",
                        "Use wss:// for WebSocket connections carrying sensitive data.", severity="Low", confidence="Medium")
        result.candidates = [{"url": url} for url in sorted(candidates)]
        result.coverage = "indicator_only" if candidates else "not_applicable"
        for case in ctx.options.get("websocket_cases", []):
            url = case.get("url", "")
            parts = urlsplit(url)
            if not ctx.active or parts.scheme not in ("ws", "wss") or not case.get("requires_trusted_origin"):
                continue
            http_url = urlunsplit(("https" if parts.scheme == "wss" else "http", parts.netloc, parts.path or "/", parts.query, ""))
            if not ctx.engine.scope.allows(http_url):
                continue
            key = base64.b64encode(secrets.token_bytes(16)).decode()
            expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            probe = ctx.request(result, "GET", http_url, headers={"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key, "Origin": "https://scanner-check.invalid"}, allow_redirects=False, stream=True)
            if probe is not None:
                try:
                    if probe.status_code == 101 and probe.headers.get("Sec-WebSocket-Accept") == expected:
                        result.add(http_url, "Protected WebSocket accepts untrusted Origin", "A configured trusted-origin socket accepted a foreign Origin and returned a valid handshake hash; no messages were sent.",
                            "Validate WebSocket origins and authenticate every sensitive connection.", severity="Medium", confidence="High")
                finally:
                    probe.close()
            if not result.errors:
                result.coverage = "completed"
        result.notes.append("Origin/authentication checks need explicit websocket_cases for sockets whose policy requires trusted origins. No socket messages are sent.")
