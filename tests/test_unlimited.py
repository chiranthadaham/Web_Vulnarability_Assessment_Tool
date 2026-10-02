"""Regression checks for scanning beyond the former coverage caps."""
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import requests
from http_engine import HTTPEngine
from scope_manager import ScopeManager
from session_manager import SessionManager
from main import run_scan
from test_core_integration import TARGET, response


class UnlimitedTests(unittest.TestCase):
    def test_requests_beyond_one_thousand(self):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(TARGET), manager.session, delay=0)
        with patch.object(manager.session, 'request', return_value=response(TARGET)):
            for _ in range(1005):
                engine.get(TARGET)
        self.assertEqual(engine.requests_sent, 1005)

    def test_more_than_one_hundred_pages_and_two_levels(self):
        def target_page(session, method, url, **kwargs):
            path = urlsplit(url).path
            if path in ('/robots.txt', '/sitemap.xml'):
                return response(url, '', headers={'Content-Type': 'text/plain'})
            number = int(path.strip('/') or '0')
            link = f'<a href="/{number + 1}">Next</a>' if number < 104 else ''
            return response(url, '<html>' + link + '</html>')
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session, 'request', target_page):
            result, _ = run_scan(TARGET, output=output, delay=0)
        self.assertEqual(result['status'], 'completed', result['errors'])
        self.assertEqual(result['crawl']['pages_crawled'], 105)
        self.assertIn(TARGET + '/104', result['crawl']['urls'])
        self.assertEqual(result['scan_limits'], {'max_pages': None, 'max_depth': None, 'max_requests': None})

    def test_long_redirect_chain_and_cycle_detection(self):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(TARGET), manager.session, delay=0)
        chain = [response(TARGET + f'/{i}', status=302, headers={'Location': f'/{i + 1}'}) for i in range(10)]
        chain.append(response(TARGET + '/10'))
        with patch.object(manager.session, 'request', side_effect=chain):
            self.assertEqual(len(engine.get(TARGET + '/0').history), 10)
        with patch.object(manager.session, 'request', return_value=response(TARGET, status=302, headers={'Location': TARGET})) as send:
            with self.assertRaises(requests.exceptions.TooManyRedirects):
                engine.get(TARGET)
            self.assertEqual(send.call_count, 1)


if __name__ == '__main__':
    unittest.main()
