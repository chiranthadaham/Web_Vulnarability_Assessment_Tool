import tempfile
import threading
import unittest
from unittest.mock import Mock
from http_engine import HTTPEngine
from scope_manager import ScopeManager
from scan_control import ScanCancelled
from main import run_scan
from web.app import create_app

class CancellationTests(unittest.TestCase):
    def test_cancelled_transport_sends_no_requests(self):
        event=threading.Event();event.set();session=Mock()
        engine=HTTPEngine(ScopeManager('http://lab.test'),session,cancel_event=event)
        with self.assertRaises(ScanCancelled):engine.get('http://lab.test')
        session.request.assert_not_called()

    def test_cancelled_scan_is_saved_without_network(self):
        event=threading.Event();event.set()
        with tempfile.TemporaryDirectory() as folder:
            result,path=run_scan('http://lab.test',output=folder,cancel_event=event)
            self.assertEqual(result['status'],'cancelled')
            self.assertEqual(result['requests_sent'],0)
            self.assertTrue(path.exists())
            self.assertTrue(result['storage']['saved'])

    def test_stop_requires_owner_and_csrf_and_waits_for_worker(self):
        entered=threading.Event();release=threading.Event();finished=threading.Event()
        def runner(target,**kwargs):
            entered.set();release.wait(3)
            finished.set()
            return {'target':target,'status':'cancelled','findings':[]},None
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(runner,folder);client=app.test_client();client.get('/')
            with client.session_transaction() as session:token=session['csrf']
            headers={'X-CSRF-Token':token}
            scan=client.post('/api/scans',json={'target':'http://lab.test'},headers=headers).get_json()['id']
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(client.post('/api/scans/'+scan+'/stop').status_code,403)
                other=app.test_client();other.get('/')
                with other.session_transaction() as session:other_token=session['csrf']
                self.assertEqual(other.post('/api/scans/'+scan+'/stop',headers={'X-CSRF-Token':other_token}).status_code,404)
                self.assertEqual(client.post('/api/scans/'+scan+'/stop',headers=headers).status_code,202)
                self.assertEqual(client.get('/api/scans/'+scan).get_json()['status'],'stopping')
                self.assertEqual(client.post('/api/scans',json={'target':'http://lab.test'},headers=headers).status_code,409)
            finally:
                release.set();finished.wait(2)
                # Wait until persistence finishes before deleting its folder.
                import time
                for _ in range(100):
                    if client.get('/api/scans/'+scan).get_json()['status']=='cancelled':break
                    time.sleep(.01)
            self.assertEqual(client.get('/api/scans/'+scan).get_json()['status'],'cancelled')
