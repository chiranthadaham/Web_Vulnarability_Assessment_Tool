"""Analysis, persistence, export, pacing and dashboard history regressions."""
import copy
import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import requests
from finding_manager import FindingManager
from finding_normalizer import FindingNormalizer
from risk_manager import RiskManager
from verifier import VulnerabilityVerifier
from database_manager import DatabaseManager
from export_manager import ExportManager
from report_generator import ReportGenerator
from config_manager import ConfigurationManager
from rate_limiter import RateLimiter
from plugin_manager import PluginManager
from notification_manager import NotificationManager
from logger import CredentialFilter
from web.app import create_app
from test_core_integration import TARGET, response
import test_additional_detectors as additional_tests


def sample_scan():
    findings = FindingManager('fixture-scan').collect({'open_redirect':{'findings':[{
        'url':TARGET+'/?next=/home','parameter':'next','method':'GET',
        'vulnerability_type':'User-controlled external redirect','severity':'Medium',
        'confidence':'High','evidence':'Controlled Location header','recommendation':'Validate origins'}]}})
    risk = RiskManager().assess(findings)
    return {'scan_id':'fixture-scan','target':TARGET,'status':'completed',
        'started_at':'2026-10-01T10:00:00Z','finished_at':'2026-10-01T10:01:00Z',
        'requests_sent':12,'findings':findings,'risk_summary':risk,'limitations':['Fixture limitations'],
        'detectors':{'open_redirect':{'coverage':'completed','notes':[]}},
        'detector_catalog':{'open_redirect':'Open redirects'},
        'crawl':{'pages_crawled':1,'pages':{TARGET:{'status_code':200,'headers':{'Content-Type':'text/html'}}},
                 'parameters':{TARGET+'/?next=/home':['next']},'forms':[]},
        'technologies':[{'name':'jQuery','version':'3.4.1','confidence':'Medium','source':TARGET}]}


class SupportingTests(unittest.TestCase):
    def test_normalization_merges_evidence_and_techniques(self):
        raw = {'url':TARGET+'/?q=a','parameter':'q','vulnerability_type':'SQL injection','severity':'high','confidence':'medium','evidence':'First','technique':'error'}
        second = {**raw,'url':TARGET+'/?q=b','evidence':'Second','technique':'boolean'}
        findings = FindingManager('scan').collect({'sqli':{'findings':[raw,second]}})
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]['evidence_items'],['First','Second'])
        self.assertEqual(findings[0]['techniques'],['error','boolean'])
        self.assertEqual(findings[0]['status'],'Potential')
        different = {**raw,'url':TARGET+'/?q=a&id=2'}
        self.assertEqual(len(FindingManager('scan').collect({'sqli':{'findings':[raw,different]}})),2)

    def test_stable_ids_and_separate_scan_ids(self):
        raw=sample_scan()['findings'][0]
        normalizer=FindingNormalizer()
        self.assertEqual(normalizer.normalize(raw,'open_redirect','a')['finding_id'],normalizer.normalize(raw,'open_redirect','a')['finding_id'])
        self.assertNotEqual(normalizer.normalize(raw,'open_redirect','a')['finding_id'],normalizer.normalize(raw,'open_redirect','b')['finding_id'])

    def test_risk_is_not_cvss_or_verification(self):
        findings=sample_scan()['findings']
        summary=RiskManager().assess(findings)
        self.assertEqual(findings[0]['risk_score'],5)
        self.assertIn('not CVSS',summary['method'])
        self.assertEqual(findings[0]['verification_status'],'Not verified')

    def test_verifier_reproduced_and_not_reproduced(self):
        helper=additional_tests.DetectorTests();helper.setUp()
        self.addCleanup(helper.doCleanups)
        ctx=helper.context(url=TARGET+'/?next=/home')
        findings=sample_scan()['findings']
        def fake(session,method,url,**kwargs):
            return response(url,status=302,headers={'Location':parse_qs(urlsplit(url).query)['next'][0]})
        with patch.object(requests.Session,'request',fake):
            summary=VulnerabilityVerifier().verify(findings,ctx)
        self.assertEqual(summary['reproduced'],1)
        self.assertEqual(findings[0]['status'],'Reproduced')
        self.assertNotEqual(findings[0]['status'],'Confirmed')
        with patch.object(requests.Session,'request',lambda session,method,url,**kwargs: response(url,'ordinary')):
            summary=VulnerabilityVerifier().verify(findings,ctx)
        self.assertEqual(summary['not_reproduced'],1)

    def test_verifier_never_replays_post_forms(self):
        findings=sample_scan()['findings'];findings[0]['method']='POST'
        with patch.object(requests.Session,'request',side_effect=AssertionError('Unexpected request')):
            summary=VulnerabilityVerifier().verify(findings,None)
        self.assertEqual(summary['not_verified'],1)

    def test_database_roundtrip_filter_owner_and_review(self):
        with tempfile.TemporaryDirectory() as folder:
            db=DatabaseManager(Path(folder)/'scanner.db');scan=sample_scan()
            scan['findings'][0]['title']='Component version matches CVE-2020-11022'
            db.save_scan(scan,owner='alice');db.save_scan(scan,owner='alice')
            self.assertEqual(len(db.history(owner='alice')),1)
            self.assertEqual(db.history(owner='bob'),[])
            self.assertIsNone(db.get_scan(scan['scan_id'],owner='bob'))
            self.assertEqual(len(db.findings(scan['scan_id'],severity='Medium')),1)
            self.assertEqual(db.findings(scan['scan_id'],severity='Critical'),[])
            db.update_review_status(scan['scan_id'],scan['findings'][0]['finding_id'],'False positive')
            self.assertEqual(db.get_scan(scan['scan_id'])['findings'][0]['review_status'],'False positive')
            with db.connection() as connection:
                for table in ('urls','parameters','technologies','findings','cves'):
                    self.assertGreater(connection.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],0)

    def test_database_transaction_rolls_back_invalid_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            db=DatabaseManager(Path(folder)/'scanner.db');scan=sample_scan();db.save_scan(scan)
            corrupt=copy.deepcopy(scan);corrupt['target']='changed';del corrupt['findings'][0]['finding_id']
            with self.assertRaises(KeyError):db.save_scan(corrupt)
            self.assertEqual(db.get_scan(scan['scan_id'])['target'],TARGET)

    def test_html_escaping_csv_formula_and_pdf(self):
        scan=sample_scan();scan['findings'][0]['title']='<script>alert(1)</script>'
        scan['findings'][0]['evidence_items']=['<img onerror="alert(1)">']
        scan['findings'][0]['recommendation']='=HYPERLINK("bad")'
        html=ReportGenerator().render_html(scan)
        self.assertNotIn('<script>alert(1)</script>',html)
        self.assertIn('&lt;script&gt;',html)
        self.assertIn("'=HYPERLINK",ExportManager().render_csv(scan))
        with tempfile.TemporaryDirectory() as folder:
            files=ExportManager().export_scan(scan,folder,pdf=True)
            self.assertEqual(json.loads((Path(folder)/files['json']).read_text())['scan_id'],scan['scan_id'])
            if 'pdf' in files:
                self.assertTrue((Path(folder)/files['pdf']).read_bytes().startswith(b'%PDF'))

    def test_config_roundtrip_rejects_invalid_and_keeps_no_caps(self):
        with tempfile.TemporaryDirectory() as folder:
            manager=ConfigurationManager(Path(folder)/'settings.json')
            self.assertIsNone(manager.load()['max_requests'])
            manager.save({'delay':0.3});self.assertEqual(manager.load()['delay'],0.3)
            for values in ({'max_requests':0},{'timeout':float('inf')},{'delay':-1},{'unknown':3},{'pdf_reports':'yes'}):
                with self.assertRaises(ValueError):manager.save(values)

    def test_rate_limiter_paces_without_a_request_budget(self):
        now=[0.0]; waits=[]
        def sleep(seconds):waits.append(seconds);now[0]+=seconds
        limiter=RateLimiter(.25,clock=lambda:now[0],sleeper=sleep)
        for _ in range(4):limiter.acquire()
        self.assertEqual(waits,[.25,.25,.25])

    def test_plugins_registered_only_explicitly(self):
        manager=PluginManager()
        class Plugin:
            key='fixture_plugin'
            def scan(self,context):pass
        manager.register(Plugin)
        self.assertEqual(len(manager.detectors()),25)
        with self.assertRaises(ValueError):manager.register(Plugin)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'plugin.py'
            path.write_text('class Plugin:\n    key="loaded_fixture"\n    def scan(self,context): return None\nDETECTOR_CLASS=Plugin\n')
            manager.load_file(path)
        self.assertIn('loaded_fixture',manager.registry)

    def test_local_notifications_and_logging_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            manager=NotificationManager(Path(folder)/'events.jsonl')
            manager.notify(sample_scan())
            self.assertEqual(len(manager.events('fixture-scan')),1)
        record=logging.LogRecord('fixture',logging.INFO,'',1,'GET http://user:password@lab/?token=private&safe=ok',(),None)
        CredentialFilter().filter(record)
        self.assertNotIn('private',record.getMessage());self.assertNotIn('password',record.getMessage())

    def test_saved_history_survives_dashboard_restart_and_is_owner_scoped(self):
        with tempfile.TemporaryDirectory() as folder:
            first=create_app(lambda *args,**kwargs: None,folder);client=first.test_client();client.get('/')
            with client.session_transaction() as session:owner=session['owner']
            first.extensions['database'].save_scan(sample_scan(),owner=owner)
            self.assertEqual(len(client.get('/api/history').get_json()['scans']),1)
            cookie=client.get_cookie('session').value
            second=create_app(lambda *args,**kwargs: None,folder);restored=second.test_client();restored.set_cookie('session',cookie)
            self.assertEqual(restored.get('/api/scans/fixture-scan').status_code,200)
            self.assertEqual(len(restored.get('/api/scans/fixture-scan/findings?severity=Medium').get_json()['findings']),1)
            for format in ('json','csv','html','pdf'):
                self.assertEqual(restored.get('/api/scans/fixture-scan/download?format='+format).status_code,200)
            self.assertEqual(second.test_client().get('/api/scans/fixture-scan/download').status_code,404)
            self.assertEqual(restored.get('/api/scans/fixture-scan/download?format=exe').status_code,400)


if __name__ == '__main__':unittest.main()
