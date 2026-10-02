import json
import tempfile
import unittest
from pathlib import Path
from web_service import smoke_test,stop_service

class WebServiceTests(unittest.TestCase):
    def test_web_service_cancels_saves_and_stops(self):
        with tempfile.TemporaryDirectory() as folder:
            result=Path(folder)/'result.json';smoke_test(result)
            self.assertTrue(json.loads(result.read_text())['passed'])

    def test_stop_without_service_preserves_other_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'saved.txt';path.write_text('preserved')
            self.assertEqual(stop_service(folder),'Web service is already stopped.')
            self.assertEqual(path.read_text(),'preserved')
