"""PDF content, escaping and current-evidence isolation."""
import io
import unittest
from copy import deepcopy
from pypdf import PdfReader
from backend.application import Analysis
from backend.engine import ROOT
from backend.pdf_report import build_pdf
from ai.investigate import run_investigation
from test_ai import MockProvider, final

class PdfTests(unittest.TestCase):
    def setUp(self):
        self.analysis=Analysis(ROOT/'tests/fixtures/normal.csv')
        self.addCleanup(self.analysis.close)

    def test_readable_analytics_without_ai_and_escaped_title(self):
        result=build_pdf(self.analysis,display_name='<Test & report>')
        text='\n'.join(p.extract_text() for p in PdfReader(io.BytesIO(result)).pages)
        for expected in ('Executive summary','Data quality','Overall calculated','Signal and duration',
                         'Grouped and temporal','AI investigation','Practical next steps','Unavailable','<Test & report>'):
            self.assertIn(expected,text)
        self.assertNotIn('calling_number',text)

    def test_reject_stale_ai_report(self):
        report=run_investigation(self.analysis.store,authorized=True,provider=MockProvider([final([])]))
        stale=deepcopy(report);stale['investigation_metadata']['dataset_id']='different'
        with self.assertRaisesRegex(ValueError,'different analysis'):
            build_pdf(self.analysis,stale)

    def test_reject_same_source_with_different_declaration_or_counts(self):
        report=run_investigation(self.analysis.store,authorized=True,provider=MockProvider([final([])]))
        for key, value in [('source_origin','user_declared_synthetic'),('accepted_records',999)]:
            with self.subTest(key=key):
                stale=deepcopy(report);stale['investigation_metadata'][key]=value
                with self.assertRaisesRegex(ValueError,'different analysis'):
                    build_pdf(self.analysis,stale)
