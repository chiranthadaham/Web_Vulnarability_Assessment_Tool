"""Dashboard checks using Flask's client and simulated target responses."""
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import requests
from main import run_scan
from detector_registry import DETECTOR_NAMES
from web.app import create_app
from test_core_integration import lab_request, TARGET


class WebTests(unittest.TestCase):
    def test_updated_template_and_versioned_assets(self):
        import re
        app = create_app(lambda *args, **kwargs: None, self.output.name)
        client = app.test_client()
        page = client.get('/').get_data(as_text=True)
        self.assertIn('severity-filter',page)
        self.assertIn('TEMPLATES_AUTO_RELOAD',app.config)
        self.assertTrue(app.config['TEMPLATES_AUTO_RELOAD'])
        for asset in ('style.css','assessment.js','script.js'):
            self.assertRegex(page,re.escape(asset)+r'\?v=[a-f0-9]{12}')

    def setUp(self):
        self.output = tempfile.TemporaryDirectory()
        self.addCleanup(self.output.cleanup)

    def client(self, runner):
        app = create_app(runner, self.output.name)
        app.config['TESTING'] = True
        client = app.test_client()
        self.assertEqual(client.get('/').status_code, 200)
        with client.session_transaction() as session:
            token = session['csrf']
        return app, client, {'X-CSRF-Token': token}

    def wait(self, client, scan_id):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            job = client.get('/api/scans/' + scan_id).get_json()
            if job['status'] != 'running':
                return job
            time.sleep(.01)
        self.fail('Background scan did not finish')

    def test_single_button_triggers_all_existing_checks(self):
        called = []
        def runner(target, **kwargs):
            called.append(kwargs.copy())
            kwargs['delay'] = 0
            return run_scan(target, **kwargs)
        app, client, headers = self.client(runner)
        html = client.get('/').get_data(as_text=True)
        self.assertEqual(html.count('type="submit"'), 1)
        self.assertIn('id="stop-button"',html)
        self.assertIn('Test Website', html)
        with patch.object(requests.Session, 'request', lab_request):
            started = client.post('/api/scans', json={'target': TARGET}, headers=headers)
            self.assertEqual(started.status_code, 202)
            scan_id = started.get_json()['id']
            job = self.wait(client, scan_id)
        self.assertEqual(job['status'], 'completed', job)
        self.assertTrue(called[0]['active'])
        self.assertTrue(called[0]['time_based'])
        self.assertTrue(called[0]['thorough'])
        self.assertIsNone(called[0]['max_pages'])
        self.assertIsNone(called[0]['max_depth'])
        self.assertIsNone(called[0]['max_requests'])
        self.assertEqual(set(job['result']['detectors']), {'security', 'xss', 'sqli', *DETECTOR_NAMES})
        download = client.get('/api/scans/' + scan_id + '/download')
        self.assertEqual(download.status_code, 200)
        self.assertIn('attachment', download.headers['Content-Disposition'])
        self.assertNotIn('owner', client.get('/api/scans/' + scan_id).get_json())
        other = app.test_client()
        self.assertEqual(other.get('/api/scans/' + scan_id).status_code, 404)
        self.assertEqual(other.get('/api/scans/' + scan_id + '/download').status_code, 404)

    def test_csrf_required(self):
        _, client, _ = self.client(lambda *args, **kwargs: self.fail('Unexpected scan'))
        self.assertEqual(client.post('/api/scans', json={'target': TARGET}).status_code, 403)

    def test_invalid_input_does_not_start_scan(self):
        _, client, headers = self.client(lambda *args, **kwargs: self.fail('Unexpected scan'))
        for payload in ({}, [], {'target': ''}, {'target': 'ftp://lab.test'}, {'target': 'http://u:p@lab.test'}, {'target': 3}):
            self.assertEqual(client.post('/api/scans', json=payload, headers=headers).status_code, 400)

    def test_concurrent_scan_rejected(self):
        release = threading.Event()
        def runner(target, **kwargs):
            release.wait(3)
            return {'status': 'completed'}, None
        _, client, headers = self.client(runner)
        first = client.post('/api/scans', json={'target': TARGET}, headers=headers)
        try:
            self.assertEqual(first.status_code, 202)
            self.assertEqual(client.post('/api/scans', json={'target': TARGET}, headers=headers).status_code, 409)
            self.assertEqual(client.get('/api/scans/' + first.get_json()['id'] + '/download').status_code, 409)
        finally:
            release.set()
            self.wait(client, first.get_json()['id'])

    def test_worker_failure_is_visible(self):
        def runner(*args, **kwargs):
            raise RuntimeError('fixture error')
        _, client, headers = self.client(runner)
        with self.assertLogs('web.app', level='ERROR'):
            started = client.post('/api/scans', json={'target': TARGET}, headers=headers)
            job = self.wait(client, started.get_json()['id'])
        self.assertEqual(job['status'], 'failed')
        self.assertIn('could not finish', job['error'])

    def test_static_assets_and_safe_evidence_rendering(self):
        _, client, _ = self.client(lambda *args, **kwargs: None)
        css = client.get('/static/style.css')
        self.addCleanup(css.close)
        self.assertEqual(css.status_code, 200)
        script = client.get('/static/script.js')
        self.addCleanup(script.close)
        self.assertEqual(script.status_code, 200)
        self.assertIn('textContent', script.get_data(as_text=True))
        self.assertNotIn('innerHTML', script.get_data(as_text=True))
        self.assertIn("script-src 'self'", client.get('/').headers['Content-Security-Policy'])


if __name__ == '__main__':
    unittest.main()
