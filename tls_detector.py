"""Certificate validation, negotiated TLS and mixed-content checks."""
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit
from detector_common import BaseDetector


class TLSDetector(BaseDetector):
    key, name = "tls", "TLS and transport security"

    def handshake(self, host, port, timeout):
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as connection:
            with context.wrap_socket(connection, server_hostname=host) as secure:
                return secure.getpeercert(), secure.version(), secure.cipher()

    def analyze(self, ctx, result):
        for url, response, soup in ctx.html():
            if urlsplit(url).scheme != "https":
                continue
            result.checks_performed += 1
            for tag in soup.find_all(["script", "iframe", "link", "img", "audio", "video"]):
                resource = tag.get("src") or tag.get("href")
                if resource and urlsplit(urljoin(url, resource)).scheme == "http":
                    result.add(url, "HTTPS page references insecure content", f"A {tag.name} resource uses plaintext HTTP.",
                        "Serve referenced resources over HTTPS.", severity="Medium" if tag.name in ("script", "iframe") else "Low", confidence="High")
        endpoints = {(urlsplit(url).hostname, urlsplit(url).port or 443) for url, _ in ctx.pages() if urlsplit(url).scheme == "https"}
        target = urlsplit(ctx.target)
        if target.scheme == "https" and ctx.engine.scope.allows(ctx.target):
            endpoints.add((target.hostname, target.port or 443))
        if not endpoints:
            result.coverage = "not_applicable"
            result.notes.append("No in-scope HTTPS endpoint discovered; HTTP transport is assessed by the security detector.")
            return
        if not ctx.active:
            result.coverage = "indicator_only"
            result.notes.append("Certificate handshakes were not requested.")
            return
        for host, port in sorted(endpoints):
            url = f"https://{('[' + host + ']') if ':' in host else host}:{port}/"
            result.checks_performed += 1
            try:
                certificate, protocol, cipher = self.handshake(host, port, ctx.engine.timeout)
                expiry = ssl.cert_time_to_seconds(certificate["notAfter"]) if certificate.get("notAfter") else None
                if expiry and expiry - datetime.now(timezone.utc).timestamp() < 30 * 86400:
                    result.add(url, "TLS certificate expires within 30 days", "Certificate expires at " + certificate["notAfter"],
                        "Renew the certificate and monitor renewal automation.", severity="Low", confidence="High")
                if protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1") or cipher and cipher[2] < 128:
                    result.add(url, "Weak negotiated TLS configuration", f"Negotiated {protocol}, cipher {cipher[0]} with {cipher[2]} bits.",
                        "Use modern TLS protocols and strong cipher suites.", severity="Medium", confidence="High")
            except ssl.SSLCertVerificationError as error:
                result.add(url, "TLS certificate validation failed", "Certificate verify code: " + str(error.verify_code) + "; " + error.verify_message,
                    "Install a valid trusted certificate covering the target hostname.", severity="Medium", confidence="High")
            except (OSError, ssl.SSLError) as error:
                result.errors[url] = str(error)
        result.notes.append("Only the negotiated TLS configuration is checked; this does not enumerate every supported protocol or cipher. TLS handshakes are separate from the HTTP request count.")
