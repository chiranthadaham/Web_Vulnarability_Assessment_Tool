import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from config_manager import ConfigurationManager
from scan_profiles import profile, apply_profile
from native_rating import assessment
from main import run_scan
from xss_detector import XSSDetector
from sqli_detector import SQLiDetector
import requests

class IntensityTests(unittest.TestCase):
    def test_default_maximum_and_invalid_settings(self):
        self.assertEqual(ConfigurationManager('missing-test-settings.json').defaults['intensity'],4)
        for value in (0,5,True,2.5,'4'):
            with self.assertRaises(ValueError):profile(value)

    def test_presets_limit_coverage_without_overriding_tighter_explicit_limits(self):
        self.assertEqual(apply_profile(1,None,None,True,True),(20,2,False,False))
        self.assertEqual(apply_profile(2,None,None,True,True),(75,4,False,True))
        self.assertEqual(apply_profile(3,None,None,True,True),(250,8,True,True))
        self.assertEqual(apply_profile(4,None,None,True,True),(None,None,True,True))
        self.assertEqual(apply_profile(4,2,1,False,False),(2,1,False,False))

    def test_quick_scan_runs_detectors_but_is_provisional(self):
        def fake(session,method,url,**kwargs):
            response=requests.Response();response.url=url;response.status_code=200
            response.headers['Content-Type']='text/html';response.encoding='utf-8'
            response._content=b'<html><!-- comment --><a href="/search?q=test">Search</a></html>'
            return response
        with TemporaryDirectory() as folder,patch.object(requests.Session,'request',fake),patch('main.XSSDetector',wraps=XSSDetector) as xss,patch('main.SQLiDetector',wraps=SQLiDetector) as sqli:
            scan,_=run_scan('http://profile.test/',active=True,time_based=True,thorough=True,intensity=1,output=folder,delay=0)
        self.assertEqual(scan['status'],'partial')
        self.assertEqual(len(scan['detectors']),27)
        self.assertFalse(xss.call_args.kwargs['thorough'])
        self.assertFalse(sqli.call_args.kwargs['enable_time_based'])
        self.assertEqual(scan['scan_limits']['max_pages'],20)
        self.assertTrue(assessment(scan)['provisional'])

    def test_ratings_remain_risk_led_and_provisional_without_blanket_penalty(self):
        scan={'status':'completed','crawl':{},'detector_catalog':{'a':'A'},'detectors':{'a':{'coverage':'completed'}},'findings':[{'severity':'Medium'},{'severity':'Low'}]}
        self.assertEqual(assessment(scan)['score'],95)
        scan['intensity']={'level':1}
        self.assertEqual(assessment(scan)['score'],95)
        self.assertTrue(assessment(scan)['provisional'])
        scan['findings']=[{'severity':'High'}]
        self.assertEqual(assessment(scan)['score'],79)
        scan['findings']=[{'severity':'Critical'}]
        self.assertEqual(assessment(scan)['score'],59)
