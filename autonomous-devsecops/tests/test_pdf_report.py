"""Export content, redaction boundary, cache and project isolation checks."""
import io
import unittest
from unittest.mock import patch
from pypdf import PdfReader
import dashboard as ui
from backend.pdf_report import build_pdf

class PDFTests(unittest.TestCase):
    def test_content_markup_and_multipage_layout(self):
        import json
        value={'overall_status':'partial','scanner_results':[{'tool':'semgrep','category':'sast','status':'failed','finding_count':None,'duration_seconds':1}],
               'findings':[{'title':'<script>not markup</script>','file_path':'src/a_b.py','severity':'unknown'}],
               'snapshot':{'partial':True,'skipped':[{'path':'large.csv','reason':'file_size_limit'}]},'limitations':['Coverage incomplete.']}
        artifacts={'security-123.json':{'mime':'application/json','body':json.dumps(value).encode()}}
        body=build_pdf('Example project',artifacts);reader=PdfReader(io.BytesIO(body))
        text='\n'.join(p.extract_text() for p in reader.pages)
        for term in ('Example project','partial','semgrep','large.csv','file_size_limit','not markup','src/a_b.py'):self.assertIn(term,text)
        self.assertTrue(body.startswith(b'%PDF'));self.assertGreater(len(reader.pages),0)
    def test_cache_and_project_switch(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');self.addCleanup(s.clear)
        s.add_report('security',{'status':'partial'})
        with patch('backend.pdf_report.build_pdf',return_value=b'%PDF-test') as build:
            self.assertEqual(ui.pdf_export(s),ui.pdf_export(s));build.assert_called_once()
            s.add_report('inspection',{'languages':['Python']});ui.pdf_export(s);self.assertEqual(build.call_count,2)
        s.select(ui.DEMO,'demo');self.assertIsNone(ui.pdf_export(s))
    def test_tool_diagnostics_and_unarchived_ai_results_are_exported(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');self.addCleanup(s.clear)
        s.data['scanner_health']=[{'tool':'trivy','version':'test-version','installation':'Available'}]
        s.data['security']={'overall_status':'partial','scanner_results':[{'tool':'trivy','category':'dependency','status':'failed','reason':'database_or_network_error','command':['trivy','fs'],'database':{'freshness':'stale'}}],'findings':[]}
        s.data['investigation']={'status':'partial','executive_summary':'Evidence retained after provider limit','tool_execution_trace':[{'tool':'scan_security'}]}
        text=''.join(p.extract_text() for p in PdfReader(io.BytesIO(ui.pdf_export(s))).pages)
        for term in ('test-version','database_or_network_error','stale','Evidence retained after provider limit','scan_security'):self.assertIn(term,text)

    def test_all_finding_details_and_provider_counters_survive_export(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');self.addCleanup(s.clear)
        s.data['security']={'overall_status':'completed','scanner_results':[],
            'findings':[{'title':'Audit finding','end_line':19,'references':['https://example.org/advisory'],
                         'original_severity':'WARNING','sanitized_evidence':'Evidence retained without source'}]}
        s.data['investigation']={'status':'partial','stop_reason':'provider_rate_limit',
            'provider_rate_limits':{'retry-after':60,'x-ratelimit-remaining-tokens':0}}
        text=''.join(p.extract_text() for p in PdfReader(io.BytesIO(ui.pdf_export(s))).pages)
        for value in ('19','https://example.org/advisory','WARNING','Evidence retained without source','Retry-after','60','provider_rate_limit'):self.assertIn(value,text)

    def test_simple_summary_precedes_bounded_technical_notes(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');self.addCleanup(s.clear)
        s.data['security']={'overall_status':'completed','scanner_results':[{'tool':'gitleaks','category':'secret','status':'completed_with_findings','finding_count':1,'command':['gitleaks','dir']}],'findings':[{'title':'Potential credential','file_path':'config.env','remediation_guidance':'Rotate and remove the credential.'}]}
        s.data['investigation']={'status':'partial','stop_reason':'provider_rate_limit','findings':[],
            'coverage':{'required_checks':['scan_security:secret'],'missing_checks':['scan_security:secret'],'unassessed_findings':1}}
        text=''.join(p.extract_text() for p in PdfReader(io.BytesIO(ui.pdf_export(s))).pages)
        self.assertLess(text.index('Executive summary'),text.index('Technical notes and coverage'))
        self.assertIn('Pending',text);self.assertIn('Rotate and remove',text)
        self.assertGreater(text.index('Command:'),text.index('Technical notes and coverage'))

    def test_large_report_stays_within_five_pages_and_counts_omissions(self):
        import json
        findings=[{'title':'Long finding '+str(i)+' '+('detail '*1000),'severity':'high','category':'sast',
                   'file_path':'source/file'+str(i)+'.c','rule_id':'c-cpp-use-after-free'} for i in range(500)]
        value={'overall_status':'partial','scanner_results':[],'findings':findings}
        artifacts={'security-stress.json':{'mime':'application/json','body':json.dumps(value).encode()}}
        reader=PdfReader(io.BytesIO(build_pdf('Large project',artifacts)))
        self.assertLessEqual(len(reader.pages),5)
        text=''.join(p.extract_text() for p in reader.pages)
        for term in ('500 scanner observations','494 additional observations','Remedies and verification','single owner','Technical notes and coverage','full redacted observations'):
            self.assertIn(term,text)

    def test_ai_only_report_includes_observed_findings_and_specific_remedies(self):
        import json
        value={'status':'completed','provider_name':'gemini','findings':[{}],
               'evidence':[{'kind':'security_finding','source':'semgrep','evidence_id':'ev_test',
                    'data':{'category':'sast','severity':'high','rule_id':'c-cpp-double-free','start_line':6}}],
               'local_component_details':{'ev_test':{'file_path':'unsafe.c'}}}
        artifacts={'ai-investigation-test.json':{'mime':'application/json','body':json.dumps(value).encode()}}
        reader=PdfReader(io.BytesIO(build_pdf('AI project',artifacts)))
        text=''.join(p.extract_text() for p in reader.pages)
        self.assertLessEqual(len(reader.pages),5)
        for term in ('unsafe.c','c-cpp-double-free','Release each allocation once','gemini'):self.assertIn(term,text)

    def test_secret_redaction_before_export(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');self.addCleanup(s.clear)
        s.add_report('security',{'api_key':'DO_NOT_PUBLISH_THIS_VALUE'})
        body=ui.pdf_export(s);text=''.join(p.extract_text() for p in PdfReader(io.BytesIO(body)).pages)
        self.assertNotIn('DO_NOT_PUBLISH_THIS_VALUE',text)

    def test_operational_ai_observations_and_actions_are_in_short_pdf(self):
        import json
        value={'status':'completed','findings':[{'category':'missing_configuration','title':'Configuration readiness hypothesis',
            'assessment_status':'supported_hypothesis','recommended_action':'Restore required service configuration and repeat readiness.',
            'observed_problem':[{'path':['data','http_status'],'value':503},{'path':['data','checks','configuration'],'value':False}]}]}
        artifacts={'ai-investigation-runtime.json':{'mime':'application/json','body':json.dumps(value).encode()}}
        reader=PdfReader(io.BytesIO(build_pdf('Runtime test',artifacts)));text=''.join(page.extract_text() for page in reader.pages)
        for phrase in ('Runtime findings','Configuration readiness hypothesis','http status = 503','configuration = False','Restore required service configuration'):
            self.assertIn(phrase,text)
        self.assertLessEqual(len(reader.pages),5)
