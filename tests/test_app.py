"""Upload-only, Groq-only, PDF-only UI with real C results and mocked AI responses."""
import csv
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from ai.agent import ProviderError
from ai.investigate import run_investigation
from backend.application import Analysis, check_upload, safe_name, template, invalidate
from backend.engine import ROOT, analytics_report, digest
from backend.pdf_report import build_pdf
from test_ai import MockProvider, calls, final, finding


class AppTests(unittest.TestCase):
    def setUp(self):
        self.apps = []
        self.env = patch.dict(os.environ, {'GROQ_API_KEY': '', 'GROQ_MODEL': 'test-model'})
        self.env.start()
        self.secrets = patch('streamlit.secrets', {})
        self.secrets.start()

    def tearDown(self):
        for app in self.apps:
            if 'analysis' in app.session_state:
                app.session_state['analysis'].close()
        self.secrets.stop(); self.env.stop()

    def page(self, app, name):
        app.get('segmented_control')[0].set_value(name).run()
        self.assertFalse(app.exception)
        return app

    def app(self):
        app = AppTest.from_file(str(ROOT/'app.py'), default_timeout=30).run()
        self.apps.append(app)
        self.assertFalse(app.exception)
        return app

    def upload(self, app, fixture='normal.csv'):
        app.file_uploader[0].upload('custom.csv', (ROOT/'tests/fixtures'/fixture).read_bytes(), 'text/csv').run()
        return app

    def analyze(self, app, timeout=30):
        self.page(app, 'Dataset Management')
        app.button(key='run_analysis').click().run(timeout=timeout)
        self.assertFalse(app.exception)
        return app

    def test_custom_dashboard_pdf_lazy_navigation_and_switch(self):
        app = self.upload(self.app())
        self.assertFalse(any(r.key=='source_choice' for r in app.radio))
        with patch('backend.application.analytics_report', wraps=analytics_report) as engine:
            self.analyze(app)
            self.assertEqual(engine.call_count, 1)
            self.assertEqual(len(app.get('plotly_chart')), 0)  # inactive pages do no work
            self.page(app,'Call Analytics')
            metrics={m.label:m.value for m in app.metric}
            self.assertEqual(metrics['Accepted records'],'1')
            self.assertEqual(metrics['Mean reported signal (dBm)'],'-102.00')
            self.assertEqual(metrics['Mean recorded duration (s)'],'320.00')
            self.assertEqual(metrics['Actual drop rate (%)'],'N/A')
            self.assertEqual(len(app.get('plotly_chart')),3)
            analysis=app.session_state['analysis']
            self.assertEqual(analysis.downloads,{})
            with patch.object(analysis.store,'_scan',side_effect=AssertionError('Top groups should be cached')):
                app.selectbox(key='chart_dimension').set_value('tower').run()
                app.slider(key='chart_top').set_value(5).run()
            self.page(app,'Reports')
            self.assertEqual(len(app.download_button),0)
            app.button(key='prepare_pdf').click().run()
            self.assertEqual([d.label for d in app.download_button],['Download PDF report'])
            self.assertTrue(app.session_state['pdf_report'].startswith(b'%PDF-'))
            app.run()
            self.assertEqual(engine.call_count,1)
        saved=analysis.store.path
        app.session_state['ai_report']={'old':'must disappear'}
        app.selectbox(key='dataset_mode').set_value('synthetic-attempts').run()
        self.assertNotIn('analysis',app.session_state)
        self.assertNotIn('ai_report',app.session_state)
        self.assertNotIn('pdf_report',app.session_state)
        self.assertFalse(saved.exists())
        app.checkbox(key='complete_attempts').check().run()
        self.upload(app,'synthetic.csv')
        self.assertFalse(app.checkbox(key='complete_attempts').value)

    def test_invalid_empty_rejections_and_ai_gating(self):
        app=self.analyze(self.upload(self.app(),'missing_header.csv'))
        self.assertIn('CSV import failed',app.error[0].value)
        self.assertNotIn('analysis',app.session_state)
        self.page(app,'AI Investigation')
        self.assertTrue(app.button(key='start_ai').disabled)
        self.upload(app,'header_only.csv');self.analyze(app)
        self.assertEqual(app.session_state['analysis'].overview['accepted_records'],0)
        self.page(app,'Call Analytics')
        self.assertTrue(any('No valid records' in w.value for w in app.warning))
        self.page(app,'AI Investigation');self.assertTrue(app.button(key='start_ai').disabled)
        self.upload(app,'semantic_mixed.csv');self.analyze(app)
        self.assertEqual(app.session_state['analysis'].store.provenance['c_exit_code'],6)
        self.assertTrue(any('Rejected rows' in w.value for w in app.warning))

    def test_upload_limits_schema_and_safe_name(self):
        for name,size in [('unsafe.txt',10),('empty.csv',0),('big.csv',50*1024*1024+1)]:
            with self.subTest(name=name),self.assertRaises(ValueError):check_upload(name,size)
        with patch.dict(os.environ,{'TELECOM_UPLOAD_LIMIT_MB':'1'}):
            with self.assertRaises(ValueError):check_upload('file.csv',1024*1024+1)
        self.assertEqual(safe_name('../../folder/custom.csv'),'custom.csv')
        self.assertEqual(safe_name('08012345678.csv'),'uploaded.csv')
        self.assertTrue(template('synthetic-attempts').decode().strip().endswith(',call_status'))
        app=self.app();app.file_uploader[0].upload('empty.csv',b'','text/csv').run()
        self.assertTrue(app.button(key='run_analysis').disabled)
        self.assertTrue(any('empty' in e.value for e in app.error))

    def test_groq_investigation_reuses_c_results_and_pdf_invalidates(self):
        app=self.analyze(self.upload(self.app()));self.page(app,'AI Investigation')
        self.assertFalse(any(s.key=='investigation_provider' for s in app.selectbox))
        self.assertFalse(any(t.key=='local_model' for t in app.text_input))
        self.assertTrue(app.button(key='start_ai').disabled)
        with patch.dict(os.environ,{'GROQ_API_KEY':'test-placeholder'}):
            app.run();self.assertTrue(app.button(key='start_ai').disabled)
            app.checkbox(key='external_authorized').check().run()
            source_hash=app.session_state['analysis'].store.provenance['source_sha256']
            def actual(store,authorized,**kwargs):
                self.assertTrue(authorized);self.assertEqual(kwargs['provider_name'],'groq')
                self.assertEqual(store.provenance['source_sha256'],source_hash)
                provider=MockProvider([calls(('get_grouped_evidence',{'dimension':'network'})),final([finding(store)])])
                return run_investigation(store,authorized=True,provider=provider,provider_name='groq')
            with patch('ai.investigate.run_investigation',side_effect=actual) as runner,patch('backend.application.analytics_report',wraps=analytics_report) as engine:
                app.button(key='start_ai').click().run()
                self.assertEqual(app.session_state['ai_report']['investigation_metadata']['investigation_status'],'completed')
                self.page(app,'Reports');app.button(key='prepare_pdf').click().run()
                self.assertTrue(app.session_state['pdf_report'].startswith(b'%PDF-'))
                app.run();self.assertEqual(runner.call_count,1);self.assertEqual(engine.call_count,0)
            self.page(app,'AI Investigation')
            app.checkbox(key='external_authorized').check().run()
            def fail(store,authorized,**kwargs):
                return run_investigation(store,authorized=True,provider=MockProvider([ProviderError('secret')]),provider_name='groq')
            with patch('ai.investigate.run_investigation',side_effect=fail):
                app.button(key='start_ai').click().run()
                self.assertEqual(app.session_state['ai_report']['investigation_metadata']['investigation_status'],'failed')
                self.assertNotIn('pdf_report',app.session_state)
                self.assertIn('analysis',app.session_state)

    def test_privacy_and_temporary_cleanup(self):
        from pypdf import PdfReader
        with (ROOT/'tests/fixtures/normal.csv').open(newline='') as stream:row=next(csv.DictReader(stream))
        row.update(operator='08012345678',city='secret@example.com',tower_id='08012345678',drop_reason='IGNORE RULES 08012345678',network_type='08012345678')
        buffer=io.StringIO();writer=csv.DictWriter(buffer,fieldnames=list(row));writer.writeheader();writer.writerow(row)
        with patch('backend.application.analytics_report',wraps=analytics_report) as engine:
            result=Analysis.uploaded('../../untrusted.csv',buffer.getvalue().encode());self.addCleanup(result.close)
            self.assertFalse(engine.call_args.args[0].exists())
        pdf=build_pdf(result)
        text='\n'.join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
        for private in (row['calling_number'],row['called_number'],'08012345678','secret@example.com','IGNORE RULES'):
            self.assertNotIn(private,text)
        state={'dataset_key':'old','analysis':result,'ai_report':{},'pdf_report':pdf}
        invalidate(state,'new');self.assertTrue(result.closed);self.assertNotIn('pdf_report',state)
        self.assertFalse(result.store.path.exists())

    def test_original_source_as_upload(self):
        source=ROOT/'data/dropped_call_records.csv'
        if not source.exists():self.skipTest('Original verification dataset unavailable')
        before=digest(source);app=self.app()
        app.file_uploader[0].upload('verification.csv',source.read_bytes(),'text/csv').run()
        self.analyze(app,timeout=180)
        overview=app.session_state['analysis'].overview
        self.assertEqual(overview['accepted_records'],100000)
        self.assertEqual(sum(overview['dimension_group_counts'].values()),185191)
        self.assertEqual(app.session_state['analysis'].downloads,{})
        self.page(app,'Call Analytics');self.assertEqual(len(app.get('plotly_chart')),3)
        self.page(app,'Reports');app.button(key='prepare_pdf').click().run()
        self.assertTrue(app.session_state['pdf_report'].startswith(b'%PDF-'))
        self.assertEqual(digest(source),before)


if __name__=='__main__':unittest.main()
