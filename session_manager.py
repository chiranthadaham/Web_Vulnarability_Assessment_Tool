"""Own the authenticated requests session for one scan."""
import requests

class SessionManager:
    def __init__(self, headers=None, cookies=None, auth=None):
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": "University-Web-Vulnerability-Scanner/1.0"})
        self.session.headers.update(headers or {})
        self.session.cookies.update(cookies or {})
        self.session.auth = auth

    def close(self):
        self.session.close()

    def set_credentials(self, username, password):
        self.session.auth = (username, password)

    def update_cookies(self, cookies):
        self.session.cookies.update(cookies)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


AuthenticationManager = SessionManager
