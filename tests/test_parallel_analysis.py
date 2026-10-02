import tempfile
import threading
import unittest
from unittest.mock import patch
import requests
from main import run_scan
from parallel_analysis import analyze_independently
from web.app import create_app
from test_core_integration import lab_request, TARGET

class ParallelAnalysisTests(unittest.TestCase):
    def test_independent_tasks_overlap_and_errors_are_retained(self):
        barrier=threading.Barrier(3)
        def task(value):barrier.wait(timeout=3);return value
        results,errors=analyze_independently({str(i):lambda i=i:task(i) for i in range(3)},3)
        self.assertEqual(results,{'0':0,'1':1,'2':2});self.assertFalse(errors)
        def fail():raise ValueError('fixture failure')
        results,errors=analyze_independently({'ok':lambda:1,'bad':fail},2)
        self.assertEqual(results,{'ok':1});self.assertEqual(errors,{'bad':'fixture failure'})

    def test_serial_and_parallel_detection_evidence_agree(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(requests.Session,'request',lab_request):
            serial,_=run_scan(TARGET,output=folder,delay=0,crawl_workers=1)
            parallel,_=run_scan(TARGET,output=folder,delay=0,crawl_workers=4)
        def evidence(result):
            return {name:{'coverage':detector['coverage'],'errors':detector['errors'],
                'findings':sorted((f['url'],f['vulnerability_type'],f['severity'],f['evidence']) for f in detector['findings'])}
                for name,detector in result['detectors'].items()}
        self.assertEqual(evidence(serial),evidence(parallel))
        self.assertEqual(serial['requests_sent'],parallel['requests_sent'])

    def test_settings_validation_owner_isolation_and_next_scan(self):
        received=[];finished=threading.Event()
        def runner(target,**kwargs):
            received.append(kwargs['crawl_workers']);finished.set()
            return {'target':target,'status':'completed','findings':[]},None
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(runner,folder);client=app.test_client();client.get('/')
            with client.session_transaction() as session:token=session['csrf']
            headers={'X-CSRF-Token':token}
            self.assertEqual(client.post('/api/settings',json={'parallel_workers':8}).status_code,403)
            for invalid in (0,33,True,2.5,'8',None):
                self.assertEqual(client.post('/api/settings',json={'parallel_workers':invalid},headers=headers).status_code,400)
            self.assertEqual(client.post('/api/settings',json={'parallel_workers':8},headers=headers).status_code,200)
            self.assertEqual(client.get('/api/settings').get_json()['parallel_workers'],8)
            self.assertEqual(app.test_client().get('/api/settings').get_json()['parallel_workers'],4)
            scan=client.post('/api/scans',json={'target':TARGET},headers=headers).get_json()['id']
            self.assertTrue(finished.wait(2))
            import time
            for _ in range(100):
                if client.get('/api/scans/'+scan).get_json()['status']!='running':break
                time.sleep(.01)
            self.assertEqual(received,[8])
