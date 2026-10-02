import unittest
from native_rating import assessment

class NativeRatingTests(unittest.TestCase):
    def fixture(self,findings=None):
        return {'status':'completed','crawl':{},'findings':findings or [],'detector_catalog':{'security':'Security'},'detectors':{'security':{'coverage':'completed'}}}
    def test_complete_and_severity_caps(self):
        self.assertEqual(assessment(self.fixture())['score'],100)
        self.assertEqual(assessment(self.fixture())['grade'],'A')
        for level,cap in [('Critical',59),('High',79),('Medium',96)]:
            self.assertEqual(assessment(self.fixture([{'severity':level}]))['score'],cap)
    def test_failed_cancelled_and_incomplete(self):
        for status in ['failed','cancelled','validation_failed']:
            scan=self.fixture();scan['status']=status
            self.assertIsNone(assessment(scan)['score'])
        scan=self.fixture();scan['detectors']['security']['coverage']='indicator_only'
        self.assertEqual(assessment(scan)['score'],100)
        self.assertTrue(assessment(scan)['provisional'])
