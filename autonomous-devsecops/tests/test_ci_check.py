"""CI diagnostics expose failure locations, not assertion or credential values."""
import json
import unittest
from backend.test_check import SafeResult

class CIDiagnosticsTests(unittest.TestCase):
    def test_failure_location_without_private_assertion_values(self):
        class Failing(unittest.TestCase):
            def runTest(self):self.fail('PRIVATE_ASSERTION_VALUE_NEVER_EXPORT')
        result=SafeResult();Failing().run(result)
        text=json.dumps(result.diagnostics)
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(result.diagnostics[0]['exception'],'AssertionError')
        self.assertIn('test_ci_check.py',text)
        self.assertNotIn('PRIVATE_ASSERTION_VALUE_NEVER_EXPORT',text)
