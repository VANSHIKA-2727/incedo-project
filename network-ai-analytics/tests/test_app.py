"""Local orchestration, AppTest navigation and mock-provider integration."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from backend import preprocessing as p,collector
from ui.workflow import Workspace,Options,filtered_events,event_csv,provisional_rows,host_chart_rows
from ui.charts import time_chart

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/fixtures/anomalies'

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.w=Workspace(storage_root=Path(self.temp.name).resolve());self.addCleanup(self.cleanup)
    def cleanup(self):
        if self.w.active():self.w.stop()
        self.w._discard_upload()
    def choose(self,name='c_sustained_latency.csv'):
        self.w.upload((FIX/name).read_bytes(),name)
        self.w.configure(Options(probe_target_alias='synthetic-target'))
    def test_valid_upload(self):
        self.choose();self.assertEqual(self.w.stage,'Data ready');self.assertEqual(self.w.validation['quality']['total_input_rows'],27)
    def test_upload_path_not_used(self):
        self.w.upload((FIX/'a_normal.csv').read_bytes(),'../../escape.csv')
        self.assertEqual(Path(self.w.raw_path).parent,self.w.storage_root/'data/uploads');self.assertTrue(Path(self.w.raw_path).name.startswith('upload_'))
    def test_invalid_upload_preserves_existing(self):
        self.choose();old=self.w.raw_path
        for content,name in ((b'','empty.csv'),(b'x,y\n1,2','bad.csv'),(b'x','bad.zip'),(b'\xff','invalid.csv')):
            with self.subTest(name=name):
                with self.assertRaises((p.ValidationError,UnicodeError)):self.w.upload(content,name)
                self.assertEqual(self.w.raw_path,old)
    def test_oversized_upload(self):
        with self.assertRaises(p.ValidationError):self.w.upload(b'x'*(20*1024*1024+1),'large.csv')
    def test_analysis_uses_real_backend(self):
        self.choose();stages=[];self.w.analyze(stages.append)
        self.assertEqual(len(stages),4);self.assertEqual(self.w.anomalies['summary']['total_events'],1)
        self.assertEqual(self.w.anomalies['events'][0]['severity'],'critical')
        self.assertEqual(self.w.analytics['dataset_id'],self.w.dataset_id)
        self.assertIsNotNone(self.w.download('analytics_json'))
    def test_no_analysis_without_data(self):
        with self.assertRaises(p.ValidationError):self.w.analyze()
    def test_switch_invalidates_downloads(self):
        self.choose();self.w.analyze();old=self.w.dataset_id
        self.w.upload((FIX/'a_normal.csv').read_bytes(),'new.csv')
        self.assertNotEqual(old,self.w.dataset_id);self.assertIsNone(self.w.analytics);self.assertIsNone(self.w.ai_report)
        with self.assertRaises(p.ValidationError):self.w.download('analytics_json')
    def test_settings_invalidate_results(self):
        self.choose();self.w.analyze();self.w.configure(Options(window_seconds=60))
        self.assertIsNone(self.w.analytics);self.assertIsNone(self.w.anomalies);self.assertEqual(set(self.w.artifacts),{'raw_csv'})
    def test_modified_output_blocked(self):
        self.choose();self.w.artifacts['raw_csv']['sha256']='wrong'
        with self.assertRaises(p.ValidationError):self.w.download('raw_csv')
    def test_reset_only_owned_copy(self):
        self.choose();path=Path(self.w.raw_path);original=(FIX/'c_sustained_latency.csv').read_bytes();self.w.reset()
        self.assertFalse(path.exists());self.assertEqual((FIX/'c_sustained_latency.csv').read_bytes(),original);self.assertFalse(self.w.artifacts)
    def test_explicit_ai_authorization(self):
        self.choose();self.w.analyze()
        with patch('ui.workflow.ai.generate_report') as call:
            with self.assertRaises(p.ValidationError):self.w.generate(False)
            call.assert_not_called()
    def test_mock_ai_report_and_no_rerun(self):
        self.choose();self.w.analyze()
        from test_ai_report_generator import valid_response
        calls=[]
        def transport(messages,config):
            calls.append(1);payload=json.loads(messages[1]['content'])['evidence']
            return {'content':json.dumps(valid_response({'payload':payload})),'finish_reason':'stop','usage':None}
        report=self.w.generate(True,transport=transport);self.assertEqual(report['generation_status'],'generated');self.assertEqual(len(calls),1)
        self.assertEqual(report['dataset_id'],self.w.dataset_id);self.assertTrue(self.w.download('ai_md'))
    def test_provider_failure_preserves_analytics(self):
        self.choose();self.w.analyze();original=self.w.analytics
        def transport(*args):return {'content':'bad','finish_reason':'stop','usage':None}
        report=self.w.generate(True,transport=transport);self.assertEqual(report['generation_status'],'validation_failed');self.assertIs(self.w.analytics,original)
    def test_filter_does_not_mutate(self):
        self.choose();self.w.analyze();before=copy.deepcopy(self.w.anomalies)
        self.assertEqual(filtered_events(self.w.anomalies,severity=['low']),[]);self.assertEqual(self.w.anomalies,before)
        self.assertIn(b'critical',event_csv(self.w.anomalies))
    def test_real_local_go_stop(self):
        interfaces=[i for i in collector.discover_interfaces() if i['name']=='lo0' and i['is_up'] and i['counter_available']]
        if not interfaces:self.skipTest('Local loopback interface unavailable')
        self.w.start('lo0',interval=1,duration=5)
        try:
            with self.assertRaises(p.ValidationError):self.w.start('lo0')
            deadline=time.monotonic()+2
            while not self.w.live.get_samples() and time.monotonic()<deadline:time.sleep(.01)
            self.w.stop();count=self.w.live.snapshot()['sample_count'];time.sleep(.03)
            self.assertEqual(count,self.w.live.snapshot()['sample_count']);self.assertFalse(self.w.active());self.assertIsNotNone(self.w.raw_path)
        finally:
            if self.w.active():self.w.stop()
    def test_probe_authorization_required(self):
        with self.assertRaises(p.ValidationError):self.w.start('lo0',probe_target='example.com')
    def test_chart_gaps(self):
        from test_analytics import rows
        rs=rows([1,2,3],kind='metrics');rs[1]['interval_status']='sampling_gap'
        fig=time_chart(rs,['rx_throughput_mbps'],'Traffic','Mbps');self.assertIn(None,list(fig.data[0].y));self.assertFalse(fig.data[0].connectgaps)

    def test_ai_blocks_changed_source_before_provider(self):
        self.choose();self.w.analyze()
        path=Path(self.w.artifacts['analytics_json']['path']);path.write_text(path.read_text()+' ')
        with patch('ui.workflow.ai.generate_report') as generate:
            with self.assertRaises(p.ValidationError):self.w.generate(authorized=True)
            generate.assert_not_called()
        self.assertIsNotNone(self.w.analytics);self.assertFalse(self.w.busy)

    def test_host_chart_merges_per_field_ownership(self):
        first={'host_id':'h','data_source':'synthetic','session_id':'s','host_sample_id':'sample','cpu_percent':12,'memory_percent':None,'metric_status':{'cpu_percent':'ok','memory_percent':'duplicate_host_sample'}}
        second={**first,'cpu_percent':None,'memory_percent':34,'metric_status':{'cpu_percent':'duplicate_host_sample','memory_percent':'ok'}}
        original=copy.deepcopy([first,second]);combined=host_chart_rows([first,second])
        self.assertEqual(len(combined),1);self.assertEqual(combined[0]['cpu_percent'],12);self.assertEqual(combined[0]['memory_percent'],34)
        self.assertEqual([first,second],original)
        conflict={**first,'cpu_percent':99}
        self.assertEqual(host_chart_rows([first,conflict])[0]['metric_status']['cpu_percent'],'conflicting_host_sample')

    def test_preview_excludes_sampling_gap(self):
        from test_collector import mock_row
        first=mock_row();first.update(timestamp_utc='2026-01-01T00:00:00+00:00',elapsed_seconds=0)
        second=mock_row();second.update(timestamp_utc='2026-01-01T00:00:20+00:00',elapsed_seconds=20,bytes_recv=100000)
        self.assertIsNone(provisional_rows([first,second],5)[1]['rx_throughput_mbps'])
        self.assertIsNotNone(provisional_rows([first,second],10)[1]['rx_throughput_mbps'])

    def test_anomaly_failure_preserves_analytics_and_rows(self):
        self.choose()
        with patch('ui.workflow.d.detect_anomalies',side_effect=p.ValidationError('mock anomaly failure')):
            with self.assertRaises(p.ValidationError):self.w.analyze()
        self.assertIsNotNone(self.w.analytics);self.assertTrue(self.w.rows);self.assertIsNone(self.w.anomalies);self.assertEqual(self.w.stage,'Failed')
        self.assertTrue(self.w.download('analytics_json'))
    def test_scatter_uses_backend_relationship(self):
        from ui.charts import correlation_chart
        from test_analytics import rows
        rs=rows([1,2,3],kind='metrics')
        for row in rs:row['cpu_percent']=row['rx_throughput_mbps']*10;row['metric_status']['cpu_percent']='ok'
        relationship={'metrics':['cpu_percent','rx_throughput_mbps'],'coefficient':1.,'paired_count':3}
        figure=correlation_chart(rs,relationship);self.assertEqual(list(figure.data[0].x),[10,20,30])
        self.assertIsNone(correlation_chart(rs,{**relationship,'coefficient':None}))

class AppTests(unittest.TestCase):
    def app(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        app=AppTest.from_file(str(ROOT/'app.py'),default_timeout=15)
        app.session_state['workspace']=Workspace(storage_root=Path(temp.name).resolve())
        return app.run()
    def select(self,app,page):app.radio(key='page').set_value(page).run();self.assertFalse(app.exception)
    def test_overview_and_empty_states(self):
        app=self.app();self.assertFalse(app.exception);self.assertEqual(app.title[0].value,'Network Intelligence')
        self.assertTrue(any(b.label=='Start New Analysis' for b in app.button))
        for page in ('Analytics','Anomalies','AI Reports'):
            self.select(app,page);self.assertTrue(any('Complete data' in i.value for i in app.info))
    def test_guided_navigation(self):
        app=self.app();next(b for b in app.button if b.label=='Start New Analysis').click().run();self.assertEqual(app.session_state['page'],'Data Collection');self.assertFalse(app.exception)
    def test_completed_pages_and_no_repeated_analysis(self):
        app=self.app();w=app.session_state['workspace'];w.upload((FIX/'c_sustained_latency.csv').read_bytes(),'synthetic.csv');w.configure(Options(probe_target_alias='synthetic-target'));w.analyze()
        try:
            with patch.object(w,'analyze',side_effect=AssertionError('must not rerun')):
                for page in ('Overview','Analytics','Anomalies','AI Reports'):
                    self.select(app,page);self.assertFalse(app.exception)
            self.assertTrue(any(b.label=='Generate AI Report' for b in app.button));self.assertTrue(next(b for b in app.button if b.label=='Generate AI Report').disabled)
        finally:w._discard_upload()
    def test_new_analysis_confirmation(self):
        app=self.app();self.assertTrue(next(b for b in app.button if b.label=='New Analysis').disabled)
        next(c for c in app.checkbox if c.label.startswith('Clear the current workspace')).check().run();next(b for b in app.button if b.label=='New Analysis').click().run()
        self.assertFalse(app.exception);self.assertEqual(app.session_state['page'],'Data Collection');self.assertTrue(next(b for b in app.button if b.label=='New Analysis').disabled)
    def test_upload_run_filter_and_ai_widgets(self):
        app=self.app();self.select(app,'Data Collection');app.radio(key='source_choice').set_value('Historical CSV').run()
        app.file_uploader[0].set_value(('synthetic.csv',(FIX/'c_sustained_latency.csv').read_bytes(),'text/csv')).run()
        next(b for b in app.button if b.label=='Validate & select CSV').click().run()
        app.text_input[0].set_value('synthetic-target')
        next(b for b in app.button if b.label=='Apply settings').click().run()
        next(b for b in app.button if b.label=='Run Analysis').click().run()
        self.assertFalse(app.exception);w=app.session_state['workspace']
        try:
            self.select(app,'Anomalies');self.assertEqual(w.anomalies['summary']['total_events'],1)
            self.assertEqual(next(m for m in app.metric if m.label=='Total events').value,'1')
            app.multiselect[0].set_value(['critical']).run();self.assertFalse(app.exception)
            from ai.report_generator import ProviderConfig
            status_patch=patch('ai.report_generator.provider_environment',return_value=('mocked_key',ProviderConfig()))
            status_patch.start();self.addCleanup(status_patch.stop)
            self.select(app,'AI Reports')
            auth=next(c for c in app.checkbox if c.label.startswith('I authorize sharing'))
            auth.check().run()
            from ai import report_generator as backend_ai
            from test_ai_report_generator import valid_response
            original=backend_ai.generate_report
            def transport(messages,config):
                payload=json.loads(messages[1]['content'])['evidence'];return {'content':json.dumps(valid_response({'payload':payload})),'finish_reason':'stop','usage':None}
            def mocked(*args,**kwargs):kwargs['transport']=transport;return original(*args,**kwargs)
            with patch('ui.workflow.ai.generate_report',side_effect=mocked) as calls:
                next(b for b in app.button if b.label=='Generate AI Report').click().run();self.assertEqual(calls.call_count,1)
                app.run();self.assertEqual(calls.call_count,1)
            self.assertFalse(app.exception);self.assertEqual(w.ai_report['generation_status'],'generated')
            self.assertTrue(any('mocked_provider' in c.value for c in app.caption))
            self.assertTrue(any(b.label=='Download AI report (.md)' for b in app.get('download_button')))
            next(b for b in app.button if b.label=='Preview saved report').click().run();self.assertFalse(app.exception)
            self.assertEqual(app.title[0].value,'Report Preview')
            self.assertTrue(any(b.label=='Download this report (.md)' for b in app.get('download_button')))
        finally:w._discard_upload()
    def test_invalid_uploaded_csv_has_recovery_message(self):
        app=self.app();self.select(app,'Data Collection');app.radio(key='source_choice').set_value('Historical CSV').run()
        app.file_uploader[0].set_value(('bad.csv',b'wrong,columns\n1,2','text/csv')).run()
        next(b for b in app.button if b.label=='Validate & select CSV').click().run()
        self.assertFalse(app.exception);self.assertTrue(app.error);self.assertIn('template',app.error[0].value.lower())
    def test_source_selection_survives_navigation(self):
        app=self.app();self.select(app,'Data Collection');app.radio(key='source_choice').set_value('Historical CSV').run()
        app.file_uploader[0].set_value(('normal.csv',(FIX/'a_normal.csv').read_bytes(),'text/csv')).run()
        next(b for b in app.button if b.label=='Validate & select CSV').click().run()
        self.select(app,'Overview');self.select(app,'Data Collection')
        self.assertEqual(app.radio(key='source_choice').value,'Historical CSV');self.assertEqual(len(app.file_uploader),1)
    def test_event_rejection_has_clear_recovery_message(self):
        app=self.app();w=app.session_state['workspace'];w.upload((FIX/'c_sustained_latency.csv').read_bytes(),'synthetic.csv');w.configure(Options(probe_target_alias='synthetic-target'));w.analyze()
        from test_ai_report_generator import valid_response
        def transport(messages,config):
            response=valid_response({'payload':json.loads(messages[1]['content'])['evidence']});response['anomaly_explanations']=[]
            return {'content':json.dumps(response),'finish_reason':'stop','usage':None}
        w.generate(True,transport=transport);self.select(app,'AI Reports')
        self.assertTrue(any('exactly once' in item.value for item in app.error))
        self.assertTrue(any('Missing event explanations:' in item.value for item in app.markdown))
        self.assertIsNotNone(w.analytics);self.assertIsNotNone(w.anomalies)
    def test_network_quality_explains_disabled_probes(self):
        app=self.app();w=app.session_state['workspace'];w.upload((FIX/'a_normal.csv').read_bytes(),'synthetic.csv');w.analyze()
        for row in w.rows:row['probe_status']='disabled'
        for entry in w.analytics['network_analytics']:entry['probes']=[]
        self.select(app,'Analytics')
        self.assertTrue(any('probes were disabled' in item.value for item in app.info))
        self.assertTrue(any(b.label=='Open Data Collection' for b in app.button))
    def test_preview_without_report_has_action(self):
        app=self.app();self.select(app,'Report Preview')
        self.assertTrue(any('Generate a report' in item.value for item in app.info))
        self.assertTrue(any(b.label=='Open AI Reports' for b in app.button))
    def test_old_report_review_notice_is_in_preview(self):
        app=self.app();w=app.session_state['workspace'];w.upload((FIX/'c_sustained_latency.csv').read_bytes(),'synthetic.csv');w.configure(Options(probe_target_alias='synthetic-target'));w.analyze()
        from test_ai_report_generator import valid_response
        def transport(messages,config):
            response=valid_response({'payload':json.loads(messages[1]['content'])['evidence']})
            return {'content':json.dumps(response),'finish_reason':'stop','usage':None}
        w.generate(True,transport=transport)
        # Simulate an older accepted report that current validation must flag.
        w.ai_report['ai_interpretation']['executive_summary']='The network is healthy.'
        self.select(app,'Report Preview')
        self.assertTrue(any('Review required' in item.value for item in app.warning))
        self.assertTrue(any('# Review required' in item.value for item in app.markdown))
        self.assertTrue(any(b.label=='Download this report (.md)' for b in app.get('download_button')))
    def test_provider_configuration_error_is_safe(self):
        app=self.app();w=app.session_state['workspace'];w.upload((FIX/'a_normal.csv').read_bytes(),'normal.csv');w.analyze()
        with patch('ai.report_generator.provider_environment',side_effect=ValueError('private-secret-value')):self.select(app,'AI Reports')
        self.assertFalse(app.exception);self.assertTrue(app.error);self.assertNotIn('private-secret-value',app.error[0].value);self.assertIsNotNone(w.analytics)
    def test_historical_format_visible(self):
        app=self.app();self.select(app,'Data Collection');app.radio(key='source_choice').set_value('Historical CSV').run()
        self.assertFalse(app.exception);self.assertTrue(any('historical-1.0' in m.value for m in app.markdown))

if __name__=='__main__':unittest.main()


def tearDownModule():
    # Streamlit 1.68 creates a module-owned stdlib TemporaryDirectory for AppTest.
    # Close it explicitly so warning-as-error suites do not leak it at interpreter exit.
    from streamlit.testing.v1.app_test import TMP_DIR
    TMP_DIR.cleanup()
