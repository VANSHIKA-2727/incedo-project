"""Real local Semgrep checks; fixtures are scanned only, never compiled or executed."""
import hashlib
from pathlib import Path
import shutil
import unittest
from scanners.adapters import scan_category

FIXTURES=Path(__file__).parent/'fixtures'/'memory_safety'

@unittest.skipUnless(shutil.which('semgrep'),'Semgrep must be installed for real rule verification')
class MemorySafetyTests(unittest.TestCase):
    def test_unsafe_lifetimes_and_bounds_with_safe_comparisons(self):
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in FIXTURES.iterdir()}
        report=scan_category(FIXTURES.resolve(),'sast')
        self.assertEqual(report['status'],'completed_with_findings')
        self.assertFalse(report.get('coverage_incomplete'))
        matches={(f['file_path'],f['start_line'],f['rule_id']) for f in report['findings']}
        expected={('unsafe.c',3,'c-cpp-use-after-free'),('unsafe.c',4,'c-cpp-use-after-free'),('unsafe.c',5,'c-cpp-use-after-free'),
                  ('unsafe.c',6,'c-cpp-double-free'),('unsafe.c',7,'c-cpp-constant-array-out-of-bounds'),('unsafe.c',8,'c-cpp-constant-array-out-of-bounds'),
                  ('unsafe.cpp',2,'cpp-use-after-delete'),('unsafe.cpp',3,'cpp-use-after-delete'),('unsafe.cpp',4,'cpp-use-after-delete'),
                  ('unsafe.cpp',5,'cpp-double-delete'),('unsafe.cpp',6,'cpp-double-delete'),('unsafe.cpp',7,'c-cpp-constant-array-out-of-bounds')}
        self.assertEqual(matches,expected)
        self.assertFalse(any(f['file_path'].startswith('safe.') for f in report['findings']))
        self.assertTrue(all('SQL' not in f['remediation_guidance'] for f in report['findings']))
        self.assertTrue(any('single owner' in f['remediation_guidance'] for f in report['findings']))
        self.assertEqual(before,{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in FIXTURES.iterdir()})
