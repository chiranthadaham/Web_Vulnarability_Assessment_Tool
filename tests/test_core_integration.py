"""Offline integration checks: no connections to scan targets."""
import json
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import requests
from scope_manager import ScopeManager
from session_manager import SessionManager
from http_engine import HTTPEngine, ScopeError, RequestLimitError
from main import run_scan
from detector_registry import DETECTOR_NAMES

TARGET = 'http://lab.test:8000'


def response(url, body='', status=200, headers=None):
    result = requests.Response()
    result.url, result.status_code = url, status
    result.headers.update(headers or {'Content-Type': 'text/html'})
    result._content, result.encoding = body.encode(), 'utf-8'
    return result


def lab_request(session, method, url, **kwargs):
    path = urlsplit(url).path
    if path == '/robots.txt':
        return response(url, 'User-agent: *\nDisallow: /admin', headers={'Content-Type': 'text/plain'})
    if path == '/sitemap.xml':
        return response(url, '<urlset></urlset>', headers={'Content-Type': 'application/xml'})
    if path == '/app.js':
        return response(url, 'fetch("/api/users"); //# sourceMappingURL=app.js.map', headers={'Content-Type': 'application/javascript'})
    return response(url, '<html><head><meta name="generator" content="WordPress 6.0"><script src="/app.js"></script></head><body><a href="/admin">Admin</a><a href="/search?q=test">Search</a><form action="/search" method="get"><input name="q" value="test"></form><a href="http://outside.test/">Outside</a><script>fetch("/api/items")</script></body></html>', headers={'Content-Type': 'text/html', 'Server': 'nginx/1.20'})


class CoreTests(unittest.TestCase):
    def test_scope(self):
        scope = ScopeManager(TARGET)
        self.assertTrue(scope.allows(TARGET + '/page'))
        for url in ('http://outside.test:8000/', 'http://lab.test:9000/', 'ftp://lab.test:8000/', 'http://u:p@lab.test:8000/'):
            self.assertFalse(scope.allows(url))

    def test_path_boundary(self):
        scope = ScopeManager(TARGET, allowed_paths=['/app'])
        self.assertTrue(scope.allows(TARGET + '/app/page'))
        for path in ('/application', '/app/../private', '/app/%2e%2e/private'):
            self.assertFalse(scope.allows(TARGET + path))

    def test_redirect_scope(self):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(TARGET), manager.session, delay=0)
        with patch.object(manager.session, 'request', return_value=response(TARGET, status=302, headers={'Location': 'http://outside.test/'})) as send:
            with self.assertRaises(ScopeError):
                engine.get(TARGET)
            self.assertEqual(send.call_count, 1)

    def test_redirect_budget(self):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(TARGET), manager.session, max_requests=1, delay=0)
        with patch.object(manager.session, 'request', return_value=response(TARGET, status=302, headers={'Location': '/next'})) as send:
            with self.assertRaises(RequestLimitError):
                engine.get(TARGET)
            self.assertEqual(send.call_count, 1)

    def test_post_redirect(self):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(TARGET), manager.session, delay=0)
        with patch.object(manager.session, 'request', side_effect=[response(TARGET, status=303, headers={'Location': '/next'}), response(TARGET + '/next')]) as send:
            result = engine.post(TARGET, data={'value': 'test'})
            self.assertEqual(send.call_args.args[0], 'GET')
            self.assertNotIn('data', send.call_args.kwargs)
            self.assertEqual(len(result.history), 1)

    def test_passive_workflow(self):
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session, 'request', lab_request):
            result, destination = run_scan(TARGET, output=output, delay=0, max_pages=5)
            self.assertEqual(result['status'], 'completed', result['errors'])
            self.assertEqual(set(result['detectors']), {'security', *DETECTOR_NAMES})
            self.assertIn(TARGET + '/api/items', result['javascript']['endpoints'])
            self.assertTrue(any(item['name'] == 'WordPress' for item in result['technologies']))
            self.assertEqual(json.loads(destination.read_text())['status'], 'completed')
            self.assertTrue(result['crawl_exports'])

    def test_active_workflow(self):
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session, 'request', lab_request):
            result, _ = run_scan(TARGET, active=True, output=output, delay=0, max_pages=5)
            self.assertEqual(result['status'], 'completed', result['errors'])
            self.assertEqual(set(result['detectors']), {'security', 'xss', 'sqli', *DETECTOR_NAMES})
            self.assertTrue(result['crawl']['parameters'])
            self.assertTrue(result['crawl']['forms'])
            self.assertGreater(result['requests_sent'], 10)

    def test_exhausted_budget(self):
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session, 'request', lab_request):
            result, destination = run_scan(TARGET, output=output, max_requests=2, delay=0)
            self.assertEqual(result['status'], 'partial')
            self.assertEqual(result['requests_sent'], 2)
            self.assertTrue(destination.exists())

    def test_non_html(self):
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session, 'request', return_value=response(TARGET, '{}', headers={'Content-Type': 'application/json'})):
            result, destination = run_scan(TARGET, output=output, delay=0)
            self.assertEqual(result['status'], 'validation_failed')
            self.assertTrue(destination.exists())

    def test_time_based_requires_active(self):
        with self.assertRaises(ValueError):
            run_scan(TARGET, time_based=True)


if __name__ == '__main__':
    unittest.main()
