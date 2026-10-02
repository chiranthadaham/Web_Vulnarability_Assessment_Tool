"""Positive and negative detector fixtures. No external target requests."""
import base64
import hashlib
import json
import re
import ssl
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch
import requests
from bs4 import BeautifulSoup
from detector_common import ScanContext
from detector_registry import DETECTOR_CLASSES
from scope_manager import ScopeManager
from session_manager import SessionManager
from http_engine import HTTPEngine
from web_crawler import CrawlResult, FormInfo, PageInfo
from test_core_integration import TARGET, response
from main import run_scan
import tempfile

CLASSES = {cls.key: cls for cls in DETECTOR_CLASSES}


class DetectorTests(unittest.TestCase):
    def context(self, body='<html>Ordinary page</html>', url=TARGET + '/?file=ok', headers=None,
                forms=None, options=None, technologies=None, active=True):
        manager = SessionManager()
        self.addCleanup(manager.close)
        engine = HTTPEngine(ScopeManager(url), manager.session, delay=0)
        crawl = CrawlResult(TARGET)
        crawl.urls.add(url)
        if urlsplit(url).query:
            crawl.urls_with_params.add(url)
            crawl.parameters[url] = set(parse_qs(urlsplit(url).query))
        crawl.forms = forms or []
        crawl.pages[url] = PageInfo(url, 200)
        return ScanContext(crawl, engine, {url: response(url, body, headers=headers)},
                           technologies or [], {}, active, options or {})

    def scan(self, key, ctx, handler=None):
        def fake(session, method, url, **kwargs):
            return handler(session, method, url, kwargs) if handler else response(url, '<html>Not found</html>', status=404)
        with patch.object(requests.Session, 'request', fake):
            return CLASSES[key]().scan(ctx)

    def test_registry_contains_all_24_modules(self):
        self.assertEqual(len(CLASSES), 24)
        for cls in DETECTOR_CLASSES:
            self.assertEqual(cls.__module__, cls.key + '_detector')

    def test_ordinary_soft_404_pages_are_not_vulnerabilities(self):
        for key in CLASSES:
            with self.subTest(detector=key):
                result = self.scan(key, self.context())
                self.assertFalse(result.findings, result.to_dict())
                self.assertFalse(result.errors, result.to_dict())

    def test_csrf_missing_and_present_token(self):
        form = FormInfo(TARGET + '/change', 'POST', TARGET, inputs=[{'name': 'email', 'type': 'text'}], state_changing=True)
        self.assertTrue(self.scan('csrf', self.context(forms=[form])).findings)
        form.inputs.append({'name': 'csrf_token', 'type': 'hidden', 'value': 'a-long-unpredictable-token'})
        self.assertFalse(self.scan('csrf', self.context(forms=[form])).findings)

    def test_open_redirect_never_follows_foreign_destination(self):
        ctx = self.context(url=TARGET + '/?next=/home')
        seen = []
        def handler(session, method, url, kwargs):
            seen.append(url)
            value = parse_qs(urlsplit(url).query)['next'][0]
            return response(url, status=302, headers={'Location': value})
        result = self.scan('open_redirect', ctx, handler)
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(all(url.startswith(TARGET) for url in seen))

    def test_path_traversal_lab_canary(self):
        ctx = self.context(options={'traversal_canary': {'payload': '../lab-file.txt', 'expected': 'lab-content-marker'}})
        result = self.scan('path_traversal', ctx, lambda s,m,u,k: response(u, 'lab-content-marker' if parse_qs(urlsplit(u).query)['file'][0] == '../lab-file.txt' else 'ordinary'))
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0]['confidence'], 'High')

    def test_file_inclusion_lab_canary(self):
        ctx = self.context(options={'inclusion_canary': {'payload': 'lab-template', 'expected': 'rendered-lab-content'}})
        result = self.scan('file_inclusion', ctx, lambda s,m,u,k: response(u, 'rendered-lab-content' if parse_qs(urlsplit(u).query)['file'][0] == 'lab-template' else 'ordinary'))
        self.assertTrue(result.findings)

    def test_ssrf_requires_callback_and_correlates_tokens(self):
        ctx = self.context(url=TARGET + '/?url=https://example.invalid')
        self.assertEqual(self.scan('ssrf', ctx).coverage, 'requires_configuration')
        tokens = set()
        ctx.options = {'ssrf_callback_url': 'https://callback.invalid', 'ssrf_callback_verifier': lambda token: token in tokens}
        def handler(s,m,u,k):
            tokens.add(parse_qs(urlsplit(u).query)['url'][0].rsplit('/',1)[1])
            return response(u)
        self.assertTrue(self.scan('ssrf', ctx, handler).findings)

    def test_command_markers_need_execution_not_reflection(self):
        ctx = self.context(url=TARGET + '/?cmd=original')
        def handler(s,m,u,k):
            value = parse_qs(urlsplit(u).query)['cmd'][0]
            match = re.search(r"printf '%s%s' '([a-f0-9]+)' '([a-f0-9]+)'", value)
            return response(u, ''.join(match.groups()) if match else 'ordinary')
        self.assertTrue(self.scan('command_injection', ctx, handler).findings)
        reflected = self.scan('command_injection', ctx, lambda s,m,u,k: response(u, parse_qs(urlsplit(u).query)['cmd'][0]))
        self.assertFalse(reflected.findings)

    def test_authentication_password_transport(self):
        form = FormInfo(TARGET + '/login', 'POST', TARGET, inputs=[{'name':'password','type':'password'}])
        self.assertTrue(self.scan('authentication', self.context(forms=[form])).findings)

    def test_authorization_compares_explicit_identities(self):
        ctx = self.context(options={'authorization_cases': [{'url': TARGET + '/private', 'protected_marker': 'PRIVATE-CONTENT', 'allowed_identity': {'cookies': {'role': 'owner'}}, 'denied_identity': {'cookies': {'role': 'other'}}}]})
        result = self.scan('authorization', ctx, lambda s,m,u,k: response(u, 'PRIVATE-CONTENT'))
        self.assertTrue(result.findings)
        protected = self.scan('authorization', ctx, lambda s,m,u,k: response(u, 'PRIVATE-CONTENT' if s.cookies.get('role') == 'owner' else 'forbidden', status=200 if s.cookies.get('role') == 'owner' else 403))
        self.assertFalse(protected.findings)
        self.assertFalse(ctx.engine.cookies.get('role'))

    def test_cors_reflection_and_invalid_wildcard(self):
        result = self.scan('cors', self.context(), lambda s,m,u,k: response(u, headers={'Access-Control-Allow-Origin': k['headers']['Origin'], 'Access-Control-Allow-Credentials': 'true'}))
        self.assertTrue(result.findings)
        invalid = self.scan('cors', self.context(headers={'Content-Type':'text/html','Access-Control-Allow-Origin':'*','Access-Control-Allow-Credentials':'true'}, active=False))
        self.assertEqual(invalid.findings[0]['severity'], 'Informational')

    def test_http_method_advertisements_are_not_confirmation(self):
        advertised = self.scan('http_method', self.context(), lambda s,m,u,k: response(u, headers={'Allow':'GET, PUT, DELETE'}))
        self.assertFalse(advertised.findings)
        trace = self.scan('http_method', self.context(), lambda s,m,u,k: response(u, 'TRACE / HTTP/1.1\nX-Scanner-Method-Check: scanner-method-canary' if m=='TRACE' else ''))
        self.assertTrue(trace.findings)

    def test_disclosure_content_required_and_redacted(self):
        def handler(s,m,u,k):
            return response(u, 'DB_PASSWORD=privatevalue' if u.endswith('/.env') else 'ordinary')
        result = self.scan('information_disclosure', self.context(), handler)
        self.assertTrue(result.findings)
        self.assertNotIn('privatevalue', json.dumps(result.to_dict()))

    def test_sensitive_secret_redaction(self):
        secret = 'ghp_' + 'A' * 36
        result = self.scan('sensitive_data', self.context(body=secret))
        self.assertTrue(result.findings)
        self.assertNotIn(secret, json.dumps(result.to_dict()))

    def test_json_credentials_are_detected_and_redacted(self):
        secret = 'production-secret-value-1234'
        result = self.scan('sensitive_data', self.context(body=json.dumps({'api_key': secret}), headers={'Content-Type':'application/json'}))
        self.assertTrue(result.findings)
        self.assertNotIn(secret, json.dumps(result.to_dict()))

    def test_exposed_endpoints_require_diagnostic_content(self):
        result = self.scan('exposed_endpoint', self.context(), lambda s,m,u,k: response(u, '# HELP requests_total Request count\n# TYPE requests_total counter' if u.endswith('/metrics') else '<html>Login</html>'))
        self.assertEqual(len(result.findings), 1)
        self.assertIn('/metrics', result.findings[0]['url'])

    def test_misconfiguration_debug_signature(self):
        self.assertTrue(self.scan('misconfiguration', self.context(body='Werkzeug Debugger')).findings)

    def test_tls_expiry_and_mixed_content(self):
        ctx = self.context(url='https://lab.test/', body='<script src="http://lab.test/app.js"></script>')
        with patch.object(CLASSES['tls'], 'handshake', return_value=({'notAfter': 'Jan 01 00:00:00 2020 GMT'}, 'TLSv1.3', ('TLS_AES_128_GCM_SHA256','TLSv1.3',128))):
            result = self.scan('tls', ctx)
        self.assertEqual(len(result.findings), 2)

    def test_upload_requires_lab_configuration(self):
        form = FormInfo(TARGET + '/upload','POST',TARGET,inputs=[{'type':'file','name':'file'}])
        ctx = self.context(forms=[form])
        self.assertEqual(self.scan('file_upload', ctx).coverage, 'indicator_only')
        ctx.options = {'file_upload_cases': [{'url': TARGET + '/upload', 'field':'file','forbidden_extension':'html', 'acceptance_verifier': lambda r,marker: r.json().get('stored') == marker}]}
        result = self.scan('file_upload', ctx, lambda s,m,u,k: response(u,json.dumps({'stored':k['files']['file'][1].decode()}),headers={'Content-Type':'application/json'}))
        self.assertTrue(any('restriction bypass' in f['vulnerability_type'] for f in result.findings))

    def test_wordpress_debug_log_and_component_hints(self):
        ctx = self.context(body='<script src="/wp-content/plugins/example/app.js?ver=1.0"></script>')
        result = self.scan('wordpress', ctx, lambda s,m,u,k: response(u, '[01-Oct-2026] PHP Warning: lab fixture' if u.endswith('debug.log') else '{}'))
        self.assertTrue(result.findings)
        self.assertEqual(result.candidates[0]['component'], 'example')

    def test_cve_version_boundaries_and_uncertainty(self):
        for version, vulnerable in [('1.1.9',False),('1.2',True),('3.4.1',True),('3.5.0',False),('3.5.1',False)]:
            with self.subTest(version=version):
                ctx = self.context(technologies=[{'name':'jQuery','version':version,'source':TARGET}])
                self.assertEqual(bool(self.scan('cve', ctx).findings),vulnerable)
        self.assertEqual(self.scan('cve', self.context()).coverage, 'requires_configuration')

    def test_xxe_parser_indicators_and_callback(self):
        ctx = self.context(body='failed to load external entity',headers={'Content-Type':'application/xml'})
        self.assertTrue(self.scan('xxe', ctx).findings)
        tokens = set()
        ctx.options = {'xxe_cases':[{'url':TARGET+'/xml','body_template':'<!DOCTYPE root [SCANNER_ENTITY_DECLARATION]><root>SCANNER_ENTITY_REFERENCE</root>'}], 'xxe_callback_url':'https://callback.invalid','xxe_callback_verifier':lambda token: token in tokens}
        def handler(s,m,u,k):
            tokens.add(re.search(r'callback.invalid/([a-f0-9]+)',k['data'].decode()).group(1))
            return response(u)
        result = self.scan('xxe', ctx, handler)
        self.assertTrue(any('controlled callback' in f['vulnerability_type'] for f in result.findings))

    def test_ssti_arithmetic_and_reflection_false_positive(self):
        ctx = self.context(url=TARGET + '/?name=Alice')
        def handler(s,m,u,k):
            value = parse_qs(urlsplit(u).query)['name'][0]
            match = re.search(r'(\d+)\*(\d+)',value)
            return response(u,str(int(match[1])*int(match[2])) if match else 'ordinary')
        self.assertTrue(self.scan('ssti',ctx,handler).findings)
        self.assertFalse(self.scan('ssti',ctx,lambda s,m,u,k: response(u,parse_qs(urlsplit(u).query)['name'][0])).findings)

    def test_deserialization_indicators_never_execute(self):
        value = base64.b64encode(b'\xac\xed\x00\x05fixture').decode()
        ctx = self.context(url=TARGET+'/?object='+value)
        result = self.scan('deserialization',ctx)
        self.assertTrue(result.findings)
        self.assertNotIn(value,json.dumps(result.to_dict()))
        self.assertEqual(result.coverage,'indicator_only')

    def test_prototype_pollution_static_indicators(self):
        ctx = self.context(body='<script>const data=JSON.parse(location.hash); _.merge(target,data);</script>')
        result = self.scan('prototype_pollution',ctx)
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0]['confidence'],'Low')

    def test_graphql_introspection_is_informational(self):
        def handler(s,m,u,k):
            query=k['json']['query']
            document={'data':{'__typename':'Query'}} if '__typename' in query else {'data':{'__schema':{'queryType':{'name':'Query'}}}}
            return response(u,json.dumps(document),headers={'Content-Type':'application/json'})
        result = self.scan('graphql',self.context(),handler)
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0]['severity'],'Informational')

    def test_websocket_origin_case_requires_valid_handshake(self):
        ctx = self.context(body='<script>new WebSocket("ws://lab.test:8000/socket")</script>',options={'websocket_cases':[{'url':'ws://lab.test:8000/socket','requires_trusted_origin':True}]})
        def handler(s,m,u,k):
            key=k['headers']['Sec-WebSocket-Key']
            accepted=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            result=response(u,status=101,headers={'Sec-WebSocket-Accept':accepted})
            result.raw = None
            result._content_consumed = True
            return result
        result=self.scan('websocket',ctx,handler)
        self.assertTrue(any('untrusted Origin' in f['vulnerability_type'] for f in result.findings))

    def test_baseline_snapshot_is_not_polluted_by_probes(self):
        ctx=self.context()
        self.scan('information_disclosure',ctx,lambda s,m,u,k: response(u,'DB_PASSWORD=privatevalue'))
        self.assertFalse(self.scan('sensitive_data',ctx).findings)

    def test_invalid_certificate_still_reaches_tls_detector(self):
        error = ssl.SSLCertVerificationError(1, 'fixture certificate expired')
        error.verify_code = 10
        error.verify_message = 'certificate has expired'
        with tempfile.TemporaryDirectory() as output, patch.object(requests.Session,'request',side_effect=requests.exceptions.SSLError('fixture certificate validation failure')), patch.object(CLASSES['tls'],'handshake',side_effect=error):
            result, _ = run_scan('https://lab.test/',active=True,output=output,delay=0)
        self.assertEqual(result['status'],'validation_failed')
        self.assertTrue(result['detectors']['tls']['findings'])


if __name__ == '__main__':
    unittest.main()
