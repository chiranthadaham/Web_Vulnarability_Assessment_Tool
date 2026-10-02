"""Discovery concurrency preserves evidence and the worker request ceiling."""
import threading
import time
import unittest
from unittest.mock import patch
import requests
from web_crawler import WebCrawler


class ScriptDiscoveryTests(unittest.TestCase):
    def run_fixture(self, workers):
        lock = threading.Lock()
        state = {'active': 0, 'peak': 0, 'requests': []}
        def request(session, method, url, **kwargs):
            with lock:
                state['active'] += 1
                state['peak'] = max(state['peak'], state['active'])
                state['requests'].append(url)
            try:
                response = requests.Response()
                response.url = url
                response.status_code = 200
                response.encoding = 'utf-8'
                if url.endswith('.js'):
                    time.sleep(.04)
                    response.headers['Content-Type'] = 'application/javascript'
                    number = url.rsplit('/', 1)[-1].split('.')[0]
                    response._content = ('fetch("/api/' + number + '")').encode()
                elif url == 'http://fixture.test/':
                    response.headers['Content-Type'] = 'text/html'
                    response._content = ('<!-- preserved comment -->' + ''.join('<script src="/%s.js"></script>' % n for n in range(8)) + '<script src="http://outside.test/bad.js"></script><form action="/submit"><input name="query"></form>').encode()
                else:
                    response.status_code = 404
                    response._content = b''
                return response
            finally:
                with lock:
                    state['active'] -= 1
        with requests.Session() as session, patch.object(requests.Session, 'request', request):
            started = time.perf_counter()
            result = WebCrawler('http://fixture.test/', max_workers=workers, session=session).crawl()
            duration = time.perf_counter() - started
        return result, state, duration

    def test_parallel_and_sequential_discovery_preserve_evidence(self):
        sequential, one, _ = self.run_fixture(1)
        parallel, four, _ = self.run_fixture(4)
        self.assertEqual(sequential.to_dict(), parallel.to_dict())
        self.assertEqual(sorted(one['requests']), sorted(four['requests']))
        self.assertEqual(len(parallel.js_endpoints), 8)
        self.assertEqual(parallel.pages_crawled, 1)
        self.assertTrue(parallel.forms)
        self.assertFalse(any('outside.test' in url for url in four['requests']))

    def test_concurrent_downloads_obey_worker_setting(self):
        _, state, _ = self.run_fixture(4)
        self.assertGreater(state['peak'], 1)
        self.assertLessEqual(state['peak'], 4)
        _, state, _ = self.run_fixture(1)
        self.assertEqual(state['peak'], 1)