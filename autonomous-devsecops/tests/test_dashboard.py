"""Frontend/helper tests. Scanners, provider and Docker are mocked where indicated.
Pure inspection, ZIP handling and session invalidation use real local functions.
"""
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from streamlit.testing.v1 import AppTest
import dashboard as ui

APP=str(ui.ROOT/'app.py')

def zip_bytes(entries):
    result=io.BytesIO()
    with zipfile.ZipFile(result,'w',zipfile.ZIP_DEFLATED) as archive:
        for name,body in entries:archive.writestr(name,body)
    return result.getvalue()

def widget(at,kind,label):return next(v for v in getattr(at,kind) if v.label==label)
def page(at,label):return at.radio(key='section').set_value(label).run()
def choose(at,fixtures=False):
    # Test-only setup for unchanged trusted backend/runtime coverage. These choices
    # are deliberately absent from the public project selector.
    page(at,'Project Management')
    at.session_state['_dashboard'].select(ui.FIXTURES if fixtures else ui.DEMO,'fixtures' if fixtures else 'demo')
    at.run();return at


def security_report(pid,failed=False):
    return {'project_id':pid,'overall_status':'partial' if failed else 'completed',
      'scanner_results':[{'tool':'semgrep','category':'sast','tool_version':'test-mocked','status':'tool_unavailable' if failed else 'completed_with_findings','duration_seconds':.1,'finding_count':None if failed else 1}],
      'findings':[] if failed else [{'finding_id':'finding_test','severity':'high','category':'sast','tool':'semgrep','file_path':'query.py','rule_id':'python-sql-string-concat','vulnerability_id':None,'package_name':None,'affected_version':None,'fixed_version':None,'remediation_guidance':'Use parameters.'}],
      'snapshot':{'partial':False},'limitations':['Mocked frontend fixture, not a live scan.']}

class UploadAndSessionTests(unittest.TestCase):
    def test_valid_upload_excludes_generated_files_and_cleans_on_switch(self):
        data=zip_bytes([('sample/package.json','{"dependencies":{"express":"1"}}'),('sample/index.js','console.log("scan only");'),('sample/node_modules/generated.js','ignore')])
        owner,path,summary=ui.extract_zip(data)
        session=ui.Session();session.select(path,'upload',owner)
        report=ui.inspect(session);self.assertIn('JavaScript',report['languages']);self.assertEqual(summary['excluded_entries'],1)
        session.data.update(approved_generation=session.generation,proposal={'test':True},runtime_target='old',investigation={'old':True})
        old=Path(owner.name);session.select(ui.DEMO,'demo')
        self.assertFalse(old.exists());self.assertEqual(session.data,{});self.assertEqual(len(session.artifacts),0)
    def test_one_gb_limit_and_stream_upload_without_archive_copy(self):
        limits=ui.ZipLimits()
        self.assertEqual(limits.compressed,1024**3);self.assertEqual(limits.expanded,2*1024**3)
        with self.assertRaises(ui.DashboardError):ui.ZipLimits(compressed=1024**3+1)
        class Upload(io.BytesIO):
            def getvalue(self):raise AssertionError('Full upload copy should not be requested')
        stream=Upload(zip_bytes([('main.py','print("static only")')]))
        stream.seek(2)
        owner,path,_=ui.extract_zip(stream)
        try:self.assertTrue((path/'main.py').exists());self.assertEqual(stream.tell(),2)
        finally:owner.cleanup()
        class Oversize(Upload):
            def tell(self):return 1024**3+1 if super().tell()==len(self.getbuffer()) else super().tell()
        with self.assertRaises(ui.DashboardError):ui.extract_zip(Oversize(zip_bytes([('x','test')])))
    def test_traversal_absolute_collision_and_symlinks_rejected(self):
        for name in ('../escape.py','/absolute.py','C:/absolute.py','a\\b.py','x/../bad.py'):
            with self.subTest(name=name),self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes([(name,'text')]))
        for entries in ([('App.py','a'),('app.py','b')],[('a','file'),('a/x.py','data')]):
            with self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes(entries))
        linked=zipfile.ZipInfo('link');linked.create_system=3;linked.external_attr=(stat.S_IFLNK|0o777)<<16
        with self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes([(linked,'/etc/passwd')]))
    def test_zip_limits_malformed_and_no_overwrite(self):
        with self.assertRaises(ui.DashboardError):ui.extract_zip(b'not a zip')
        for limits in (ui.ZipLimits(compressed=10),ui.ZipLimits(expanded=2),ui.ZipLimits(file_bytes=2),ui.ZipLimits(entries=1)):
            with self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes([('a.py','abcd'),('b.py','data')]),limits)
        with self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes([('a.txt','x'*100000)]),ui.ZipLimits(ratio=2))
    def test_local_path_boundary_and_actual_inspection(self):
        self.assertEqual(ui.authorized_local(str(ui.DEMO)),ui.DEMO.resolve())
        for value in ('/',str(ui.ROOT.parent),str(Path.home())):
            with self.assertRaises(ui.DashboardError):ui.authorized_local(value)
        s=ui.Session();s.select(ui.DEMO,'local');self.assertEqual(ui.inspect(s)['project_id'],s.pid)
    def test_uploads_cannot_deploy_run_ai_unapproved_or_execute_remediation(self):
        s=ui.Session();s.select(ui.FIXTURES,'upload')
        for action in (lambda:ui.start_runtime(s,'image','healthy',True),lambda:ui.cli(s,'investigate',authorized=False),lambda:ui.execute_proposal(s)):
            with self.assertRaises(ui.DashboardError):action()
    def test_display_redaction_and_report_association(self):
        s=ui.Session();s.select(ui.DEMO,'demo');secret='gsk_'+'A'*40
        s.add_report('safe/report',{'secret':secret,'project_id':s.pid})
        self.assertNotIn(secret,next(iter(s.artifacts.values()))['body'].decode());self.assertNotIn('/',next(iter(s.artifacts)))
        self.assertEqual(ui.clean({'api_key':'a'*64})['api_key'],'[REDACTED]')
        self.assertEqual(ui.clean('a'*64),'[REDACTED]')
        self.assertEqual(ui.clean({'sha256':'a'*64})['sha256'],'a'*64)
        self.assertEqual(ui.clean({'secret':1})['secret'],1)
        s.select(ui.FIXTURES,'fixtures');self.assertFalse(s.artifacts)
    def test_reports_follow_current_investigation_and_preserve_full_markdown(self):
        s=ui.Session();s.select(ui.DEMO,'demo');s.data['investigation']={'investigation_id':'first'}
        s.add_report('remediation-result',{'status':'old'});s.add_report('inspection',{'files':1})
        s.data['investigation']={'investigation_id':'second'}
        self.assertEqual(len(ui.visible_reports(s)),1)
        document='Safe report words. '*2000
        s.add_report('ai-investigation',document,'text/markdown')
        self.assertEqual(next(a['body'] for a in s.artifacts.values() if a['mime']=='text/markdown'),document.encode())
    def test_encrypted_and_unsafe_device_archives_are_rejected(self):
        data=bytearray(zip_bytes([('main.py','print("scan only")')]))
        for signature,offset in ((b'PK\x03\x04',6),(b'PK\x01\x02',8)):
            start=data.index(signature);data[start+offset]|=1
        with self.assertRaises(ui.DashboardError):ui.extract_zip(bytes(data))
        fifo=zipfile.ZipInfo('pipe');fifo.create_system=3;fifo.external_attr=(stat.S_IFIFO|0o600)<<16
        with self.assertRaises(ui.DashboardError):ui.extract_zip(zip_bytes([(fifo,'')]))
    def test_worker_arguments_are_fixed_and_main_thread_cli_used(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures')
        with patch('dashboard.subprocess.run') as process:
            process.return_value.returncode=2
            with self.assertRaises(ui.DashboardError):ui.cli(s,'investigate',objective='shell',authorized=True)
            process.assert_not_called()
        s.data['approved_generation']=s.generation;s.select(ui.DEMO,'demo')
        with self.assertRaises(ui.DashboardError):ui.execute_proposal(s)
    def test_scanner_context_is_explicitly_non_ai_and_scope_bound(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');s.data['security']=security_report(s.pid)
        captured=ui.capture_scanner_context(s)
        self.assertEqual(captured['provider_execution'],'not_called');self.assertEqual(captured['findings'],[])
        self.assertEqual(len(captured['evidence']),1);self.assertIn('finding_test',captured['scanner_finding_to_evidence'])
        self.assertEqual(captured['project_id'],s.pid)
        # Only the owned test-generated report is removed; production/history files are untouched.
        import shutil
        shutil.rmtree(Path(s.data['investigation_path']).parent)
        s.data['security']['project_id']='another_project'
        with self.assertRaises(ui.DashboardError):ui.capture_scanner_context(s)
    def test_ci_frontend_scope_excludes_credentials_and_unsafe_fixtures(self):
        from backend.ci_check import scan_dashboard
        observed=[]
        def scanner(path):
            observed.extend(p.relative_to(path).as_posix() for p in path.rglob('*') if p.is_file())
            return {'overall_status':'completed','findings':[]}
        with patch('backend.ci_check.scan_project',side_effect=scanner):report=scan_dashboard()
        self.assertEqual(set(observed),{'app.py','dashboard.py','requirements.txt','.streamlit/config.toml'})
        self.assertEqual(report['ci_scope'],'dashboard_selected_files')
    def test_inflight_result_cannot_contaminate_switched_project(self):
        s=ui.Session();s.select(ui.DEMO,'demo')
        def action():
            s.select(ui.FIXTURES,'fixtures')
            s.data['security']={'project_id':'old_project'}
            s.add_report('security',{'old':True})
            return {'old':True}
        with self.assertRaises(ui.DashboardError):s.perform('security',action)
        self.assertEqual(s.project,ui.FIXTURES);self.assertFalse(s.data);self.assertFalse(s.artifacts);self.assertFalse(s.busy)
    def test_fixed_worker_preserves_partial_report_and_selected_ci_scope(self):
        from types import SimpleNamespace
        s=ui.Session();s.select(ui.DEMO,'demo');s.data['pipeline_path']=str(ui.ROOT/'reports/ci-local/selected.json')
        report={'status':'partial','stop_reason':'provider_rate_limit'};directory=ui.ROOT/'reports'/s.pid/'investigation_test'
        def process(command,**kwargs):
            kwargs['stdout'].write(('Investigation partial: provider_rate_limit\nReports: '+str(directory)+'\n').encode())
            return SimpleNamespace(returncode=2)
        with patch('dashboard.subprocess.run',side_effect=process) as run,patch('dashboard.attach_investigation',return_value=report):
            result=ui.cli(s,'investigate',authorized=True)
        command=run.call_args.args[0]
        self.assertEqual(command[:3],[__import__('sys').executable,'-m','ai.investigate'])
        self.assertIn('--pipeline-report',command);self.assertEqual(result['status'],'partial')
    def test_abandoned_busy_flag_recovers_but_live_action_remains_locked(self):
        import threading
        s=ui.Session();s.busy=True
        self.assertEqual(s.perform('Retry',lambda:'ok'),'ok');self.assertFalse(s.busy)
        started=threading.Event();finish=threading.Event()
        def task():s.perform('Long action',lambda:(started.set(),finish.wait(5)))
        thread=threading.Thread(target=task);thread.start();self.assertTrue(started.wait(2))
        try:
            self.assertIs(ui.prepare_session(s),s);self.assertTrue(s.busy)
            with self.assertRaises(ui.ActionInProgress):s.perform('Duplicate',lambda:None)
        finally:finish.set();thread.join(3)
        self.assertFalse(s.busy)
    def test_legacy_session_migration_recovers_stuck_flag_and_clears_approval(self):
        from types import SimpleNamespace
        old=SimpleNamespace(project=ui.DEMO,kind='demo',generation='old',upload_owner=None,data={'approved_generation':'old','inspection':{'valid':True}},artifacts={},created_containers=set(),busy=True)
        with patch('dashboard._other_session_thread',return_value=None):s=ui.prepare_session(old)
        self.assertFalse(s.busy);self.assertNotIn('approved_generation',s.data);self.assertTrue(s.data['inspection']['valid'])
        self.assertFalse(old.data)
    def test_upload_commit_survives_render_interruption_and_excludes_venv_links(self):
        link=zipfile.ZipInfo('project/.venv/bin/python');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
        archive=zip_bytes([('project/app.py','print("scan only")'),('project/.venv/large.bin','x'*100000),(link,'/usr/bin/python')])
        s=ui.Session();owner=None
        def commit(result):
            owner,path,summary=result;s.select(path,'upload',owner);s.data['upload_summary']=summary
        try:
            s.perform('Extract',lambda:ui.extract_zip(archive,ui.ZipLimits(entries=1,file_bytes=50)),commit=commit)
            self.assertEqual(s.kind,'upload');self.assertEqual(s.data['upload_summary']['excluded_entries'],2)
            self.assertFalse(s.busy);self.assertFalse((s.project/'.venv').exists())
        finally:s.clear()
    def test_interrupted_extraction_removes_its_temporary_copy(self):
        class Interrupted(BaseException):pass
        with tempfile.TemporaryDirectory(prefix='devsecops-upload-test-',dir=ui.ROOT) as parent,patch('dashboard.UPLOADS',Path(parent)/'uploads'):
            def progress(*args):raise Interrupted()
            with self.assertRaises(Interrupted):ui.extract_zip(zip_bytes([('app.py','pass')]),progress=progress)
            self.assertFalse(list(ui.UPLOADS.iterdir()))
    def test_busy_action_and_failure_preserve_previous_results(self):
        s=ui.Session();s.select(ui.DEMO,'demo');s.data['security']={'existing':True};s.busy=True;s._action_thread=__import__('threading').current_thread()
        with self.assertRaises(ui.DashboardError):s.perform('new',lambda:None)
        s.busy=False
        with self.assertRaises(ValueError):s.perform('new',lambda:(_ for _ in ()).throw(ValueError()))
        self.assertFalse(s.busy);self.assertEqual(s.data['security'],{'existing':True})

class FrontendTests(unittest.TestCase):
    def app(self):
        at=AppTest.from_file(APP,default_timeout=30).run();self.addCleanup(lambda:at.session_state['_dashboard'].clear())
        self.assertFalse(at.exception);return at
    def test_initialization_builtins_and_real_inspection_rendering(self):
        at=self.app();choose(at,True);self.assertEqual(at.session_state['_dashboard'].kind,'fixtures')
        widget(at,'button','Inspect Project').click().run();self.assertFalse(at.exception)
        self.assertIn('Python',at.session_state['_dashboard'].data['inspection']['languages'])
        page(at,'Overview');self.assertEqual(at.metric[0].value,'Not Run')
    def test_overview_does_not_render_streamlit_objects_and_connects_to_scan(self):
        at=self.app();choose(at,True);page(at,'Overview')
        self.assertFalse(at.exception)
        self.assertFalse(at.get('doc_string'))
        self.assertNotIn('DeltaGenerator',str(at))
        widget(at,'button','Next: scan this project').click().run()
        self.assertEqual(at.radio(key='section').value,'Security Analysis')
        s=at.session_state['_dashboard']
        with patch('dashboard.scan_project',return_value=security_report(s.pid)) as scan:
            widget(at,'button','Run Security Scan').click().run()
            page(at,'Overview');self.assertEqual(at.metric[0].value,'1')
            page(at,'Reports');self.assertTrue(at.get('download_button'))
            scan.assert_called_once()
        self.assertFalse(at.exception)

    def test_uploaded_ai_page_skips_tool_discovery_and_offers_security_only(self):
        at=self.app();s=at.session_state['_dashboard'];s.select(ui.FIXTURES,'local')
        with patch('ai.tools.Tools',side_effect=AssertionError('Unrequested tool discovery')):
            page(at,'AI Investigation');at.run()
        self.assertFalse(at.exception)
        self.assertEqual(widget(at,'selectbox','Investigation objective').options,['security'])
        page(at,'Operations Monitoring')
        self.assertTrue(any('trusted local demo directory' in item.value for item in at.info))
        self.assertTrue(any(item.label=='Continue to security analysis' for item in at.button))

    def test_scanner_purposes_and_explicit_installation_probe(self):
        at=self.app();choose(at,True)
        with patch('dashboard.scanner_health',return_value=[{'tool':'semgrep','version':'test','installation':'Available'}]) as probe:
            page(at,'Security Analysis');probe.assert_not_called()
            self.assertIn('Semgrep',str(at));self.assertIn('Trivy',str(at));self.assertIn('Gitleaks',str(at))
            widget(at,'button','Check installed scanner versions').click().run()
            probe.assert_called_once();self.assertFalse(at.exception)

    def test_large_file_option_passes_bounded_limits(self):
        at=self.app();choose(at,True);page(at,'Security Analysis');session=at.session_state['_dashboard']
        widget(at,'checkbox','Include larger files (up to 16 MB each)').check().run()
        with patch('dashboard.scan_project',return_value=security_report(session.pid)) as scan:
            widget(at,'button','Run Security Scan').click().run()
            limits=scan.call_args.kwargs['limits']
            self.assertEqual(limits.max_file_bytes,16*1024*1024)
            self.assertEqual(limits.max_total_bytes,64*1024*1024)
        self.assertFalse(at.exception)

    def test_findings_search_and_pdf_download(self):
        at=self.app();choose(at,True);session=at.session_state['_dashboard']
        session.data['security']=security_report(session.pid)
        session.add_report('security',session.data['security']);page(at,'Security Analysis')
        widget(at,'text_input','Search findings').set_value('no_matching_file_123').run()
        self.assertTrue(any('filters hide' in x.value for x in at.info))
        widget(at,'text_input','Search findings').set_value('query.py').run()
        self.assertFalse(any('filters hide' in x.value for x in at.info))
        page(at,'Reports');self.assertFalse(at.exception)
        self.assertEqual(at.download_button[0].label,'Download PDF report')
        self.assertFalse(at.code)

    def test_ai_repeat_requires_new_run_and_cooldown_blocks_worker(self):
        import time
        at=self.app();choose(at,True);session=at.session_state['_dashboard']
        session.data['investigation']={'status':'partial','stop_reason':'provider_rate_limit','findings':[]}
        with patch('ai.investigate.load_config'),patch.dict(os.environ,{'LLM_PROVIDER':'groq','LLM_API_KEY':'test-only'}):
            page(at,'AI Investigation')
            widget(at,'checkbox','Authorize sending bounded sanitized project evidence to Groq. No raw source or secret values.').check().run()
            self.assertTrue(widget(at,'button','Start AI Investigation').disabled)
            widget(at,'checkbox','Start a new investigation (uses Groq quota)').check().run()
            self.assertFalse(widget(at,'button','Start AI Investigation').disabled)
            session.data['_ai_retry_until']=time.monotonic()+15;at.run()
            self.assertTrue(widget(at,'button','Start AI Investigation').disabled)
            with patch('dashboard.subprocess.run') as worker:
                with self.assertRaisesRegex(ui.DashboardError,'cooldown'):ui.cli(session,'investigate',authorized=True)
                worker.assert_not_called()

    def test_only_upload_and_authorized_local_inputs_are_exposed(self):
        at=self.app()
        self.assertEqual(widget(at,'radio','Project input').options,['ZIP upload','Local directory'])
        self.assertFalse(any('built-in' in x.label.lower() for x in at.button))
        self.assertFalse(any(x.label=='Built-in project' for x in at.selectbox))
        legacy=AppTest.from_file(APP,default_timeout=30)
        legacy.session_state['project_input']='Built-in';legacy.run()
        self.addCleanup(lambda:legacy.session_state['_dashboard'].clear())
        self.assertFalse(legacy.exception)
        self.assertEqual(widget(legacy,'radio','Project input').value,'ZIP upload')

    def test_stuck_session_is_recovered_on_page_load(self):
        at=self.app();at.session_state['_dashboard'].busy=True;at.run()
        self.assertFalse(at.exception);self.assertFalse(at.session_state['_dashboard'].busy)
        self.assertTrue(at.info)
    def test_authorized_local_selection_and_invalid_path_handling(self):
        at=self.app();widget(at,'radio','Project input').set_value('Local directory').run()
        widget(at,'text_input','Authorized project directory').set_value(str(ui.DEMO)).run()
        widget(at,'checkbox','I am authorized to inspect and scan this local project.').check().run()
        widget(at,'button','Select local project').click().run()
        self.assertEqual(at.session_state['_dashboard'].kind,'demo')
        widget(at,'button','Inspect Project').click().run();self.assertFalse(at.exception)
        widget(at,'text_input','Authorized project directory').set_value('/').run()
        widget(at,'button','Select local project').click().run()
        self.assertTrue(at.error);self.assertEqual(at.session_state['_dashboard'].project,ui.DEMO)
        page(at,'Operations Monitoring');self.assertTrue(any(b.label=='Refresh Docker & authorized targets' for b in at.button))
    def test_real_file_uploader_and_project_switch_cleanup(self):
        at=self.app();widget(at,'radio','Project input').set_value('ZIP upload').run()
        at.file_uploader[0].upload('project.zip',zip_bytes([('main.js','console.log("never executed")')]),mime_type='application/zip').run()
        widget(at,'checkbox','I am authorized to upload and statically scan this project.').check().run()
        widget(at,'button','Extract & select ZIP').click().run();self.assertFalse(at.exception)
        s=at.session_state['_dashboard'];old=Path(s.upload_owner.name);self.assertTrue(old.exists());self.assertEqual(s.kind,'upload')
        widget(at,'button','Inspect Project').click().run();self.assertIn('JavaScript',s.data['inspection']['languages'])
        choose(at)
        self.assertFalse(old.exists());self.assertNotIn('inspection',s.data)
    def test_invalid_upload_error_retains_project(self):
        at=self.app();choose(at);widget(at,'radio','Project input').set_value('ZIP upload').run()
        at.file_uploader[0].upload('bad.zip',zip_bytes([('../escape','bad')]),mime_type='application/zip').run()
        widget(at,'checkbox','I am authorized to upload and statically scan this project.').check().run()
        widget(at,'button','Extract & select ZIP').click().run();self.assertTrue(at.error);self.assertEqual(at.session_state['_dashboard'].kind,'demo');self.assertFalse(at.exception)
    def test_security_rendering_missing_scanner_and_no_automatic_rerun(self):
        at=self.app();choose(at,True);page(at,'Security Analysis');s=at.session_state['_dashboard']
        with patch('dashboard.scan_project',return_value=security_report(s.pid)) as scan:
            widget(at,'button','Run Security Scan').click().run();self.assertFalse(at.exception);self.assertEqual(len(s.data['security']['findings']),1)
            widget(at,'selectbox','Severity').set_value('high').run();at.run();scan.assert_called_once()
        with patch('dashboard.scan_project',return_value=security_report(s.pid,True)):
            widget(at,'button','Run Security Scan').click().run();self.assertFalse(at.exception);self.assertEqual(s.data['security']['scanner_results'][0]['status'],'tool_unavailable')
        page(at,'Reports');self.assertTrue(at.download_button);self.assertTrue(at.download_button[0].proto.url)
    def test_docker_unavailable_and_upload_operations_blocked(self):
        at=self.app();choose(at);page(at,'Operations Monitoring')
        with patch('dashboard.engine_info',return_value={'available':False}):widget(at,'button','Refresh Docker & authorized targets').click().run()
        self.assertTrue(at.warning);self.assertFalse(at.exception)
        choose(at,True);page(at,'Operations Monitoring');self.assertFalse(any(b.label=='Collect Runtime Evidence' for b in at.button))
    def test_operations_actual_schema_rendering_with_mocked_measurements(self):
        at=self.app();choose(at);s=at.session_state['_dashboard'];cid='a'*64
        s.data['runtime_inventory']={'engine':{'available':True},'targets':[{'container_id':cid,'name':'mock-demo','status':'running'}],'images':[]}
        stamp='2026-12-15T12:00:00+00:00';metrics={'timestamp':stamp,'data':{'cpu_percent':0.2,'memory_percent':11.5}}
        report={'overall_status':'completed','monitoring':{'samples':[{'metrics':metrics,'health':{'data':{'http_status':503,'ready':False}},'container':{'data':{'running':True}}}]},'container_inspection':{'data':{'status':'running','restart_count':0}},'logs':{'data':[{'timestamp':stamp,'level':'ERROR','message':'configuration_error required=APP_SERVICE_NAME'}]},'incidents':[]}
        page(at,'Operations Monitoring')
        with patch('dashboard.operations_report',return_value=report):widget(at,'button','Collect Runtime Evidence').click().run()
        self.assertFalse(at.exception);self.assertEqual(at.metric[0].value,'503');self.assertTrue(s.data['operations'])
    def test_ai_authorization_trace_and_partial_provider_result(self):
        at=self.app();choose(at);s=at.session_state['_dashboard']
        report={'status':'partial','executive_summary':'Mocked provider failed after evidence collection.','provider_execution':'injected_test_provider','stop_reason':'provider_rate_limit','findings':[],
                'tool_execution_trace':[{'sequence':1,'tool':'inspect_project','selection_source':'deterministic','execution_status':'completed','cached':False,'arguments':{},'evidence_ids':[]}],'coverage':{},'verification':{},'limitations':['mocked frontend test']}
        def worker(session,*args,**kwargs):session.data['investigation']=report;return report
        with patch('ai.investigate.load_config'),patch.dict(os.environ,{'LLM_PROVIDER':'groq','LLM_API_KEY':'test-only'}),patch('dashboard.cli',side_effect=worker) as run:
            page(at,'AI Investigation');self.assertTrue(widget(at,'button','Start AI Investigation').disabled)
            widget(at,'checkbox','Authorize sending bounded sanitized project evidence to Groq. No raw source or secret values.').check().run()
            widget(at,'button','Start AI Investigation').click().run();self.assertFalse(at.exception);self.assertTrue(at.warning)
            at.run();run.assert_called_once();self.assertTrue(at.dataframe)
    def test_gemini_configuration_and_consent_are_provider_specific(self):
        at=self.app();choose(at)
        with patch('ai.investigate.load_config'),patch.dict(os.environ,{'LLM_PROVIDER':'gemini','LLM_MODEL':'gemini-3.1-flash-lite','GEMINI_API_KEY':'gemini-test-only'}):
            page(at,'AI Investigation')
            self.assertFalse(at.exception)
            self.assertTrue(widget(at,'button','Start AI Investigation').disabled)
            self.assertTrue(any('generativelanguage.googleapis.com' in x.value for x in at.caption))
            widget(at,'checkbox','Authorize sending bounded sanitized project evidence to Google Gemini. No raw source or secret values.').check().run()
            self.assertFalse(widget(at,'button','Start AI Investigation').disabled)

    def test_remediation_removed_and_old_navigation_recovers(self):
        at=self.app();choose(at,True)
        self.assertNotIn('Remediation',at.radio(key='section').options)
        self.assertFalse(any('proposal' in b.label.lower() for b in at.button))
        legacy=AppTest.from_file(APP,default_timeout=30)
        legacy.session_state['section']='Remediation';legacy.run()
        self.addCleanup(lambda:legacy.session_state['_dashboard'].clear())
        self.assertFalse(legacy.exception);self.assertEqual(legacy.radio(key='section').value,'Reports')

    def test_stale_review_digest_rejected_without_backend_approval(self):
        s=ui.Session();s.select(ui.FIXTURES,'fixtures');p={'project_id':s.pid,'investigation_id':'i','changes':['old']}
        s.data.update(proposal=p,proposal_path='unused',investigation={'investigation_id':'i'})
        with patch('dashboard.load_proposal',return_value={**p,'changes':['changed']}),patch('dashboard.decide') as decision:
            with self.assertRaises(ui.DashboardError):ui.approve_proposal(s,True)
            decision.assert_not_called()

def tearDownModule():
    # AppTest creates this process-global temporary directory on import. Close it explicitly.
    from streamlit.testing.v1.app_test import TMP_DIR
    TMP_DIR.cleanup()

if __name__=='__main__':unittest.main()
