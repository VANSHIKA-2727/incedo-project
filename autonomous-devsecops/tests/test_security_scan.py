"""Deterministic adapter tests use explicitly mocked scanner JSON, not live findings."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from backend.security_scan import scan_project
from scanners.adapters import scan_prepared, version, native_sast
from scanners.findings import finding, relative_path, safe_metadata
from scanners.runner import ScanLimits, executable, restricted_environment, run_process, snapshot

ROOT=Path(__file__).resolve().parents[1]
FIXTURES=ROOT/'tests/fixtures/security'


class SecurityTests(unittest.TestCase):
    def test_hosted_semgrep_cold_start_budget_is_bounded(self):
        ctx={'limits':ScanLimits(timeout=45)}
        reply={'status':'exited','returncode':0,'data':b'1.189.0'}
        with patch.dict(os.environ,{'SUITE_HOSTED':'1'}),patch('scanners.adapters.executable',return_value=None),patch('scanners.adapters.run_process',return_value=reply) as run:
            self.assertEqual(version('semgrep',ctx)[0],'1.189.0')
            self.assertEqual(run.call_args.kwargs['timeout'],45)
            ctx['limits']=ScanLimits()
            version('semgrep',ctx)
            self.assertEqual(run.call_args.kwargs['timeout'],90)
            version('gitleaks',ctx)
            self.assertEqual(run.call_args.kwargs['timeout'],20)

    def test_hosted_native_version_avoids_duplicate_python_startup(self):
        ctx={'limits':ScanLimits(timeout=7)}
        reply={'status':'exited','returncode':0,'data':b'semgrep-core version: 1.189.0 (build)'}
        with patch.dict(os.environ,{'SUITE_HOSTED':'1'}),patch('scanners.adapters.executable',return_value='/trusted/semgrep-core'),patch('scanners.adapters.run_process',return_value=reply) as run:
            self.assertEqual(version('semgrep',ctx)[0],'1.189.0')
            run.assert_called_once_with('semgrep-core',['-version'],ctx,timeout=7)

    def test_native_sast_explicit_languages_and_error_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'a.py').write_text('pass');(root/'a.cpp').write_text('');(root/'data.txt').write_text('')
            reply={'status':'exited','returncode':0,'data':b'{"results":[],"errors":[{"type":"ParseError"}],"paths":{"scanned":["a"]}}'}
            with patch('scanners.adapters.run_process',return_value=reply) as run:
                result=native_sast({'base':root,'target':root,'limits':ScanLimits()})
            self.assertEqual(run.call_count,1);self.assertEqual(len(json.loads(result['data'])['errors']),1)
            manifest=json.loads((root/'native-targets.json').read_text())
            self.assertEqual({v[1]['analyzer'] for v in manifest[1]},{'python','cpp'})
            for call in run.call_args_list:
                self.assertEqual(call.args[0],'semgrep-core');self.assertIn('-json_nodots',call.args[1]);self.assertNotIn('./data.txt',call.args[1])

    def test_c_code_is_selected_for_configured_sast_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory);(path/'sample.c').write_text('void demo(void) {}\n')
            result={'category':'sast','tool':'semgrep','tool_version':'test','status':'completed_without_findings','duration_seconds':0,'findings':[],'limitations':[]}
            with patch('backend.security_scan.scan_prepared',return_value=result) as adapter:
                report=scan_project(path,['sast'])
                adapter.assert_called_once();self.assertEqual(adapter.call_args.args[0],'sast')
                self.assertEqual(report['overall_status'],'completed')

    def prepared(self):
        context=snapshot(FIXTURES);ctx=context.__enter__()
        self.addCleanup(context.__exit__,None,None,None)
        return ctx

    def mock_run(self,payload,exit_code=0):
        def run(tool,args,context,**kwargs):
            if args in (['--version'],['version']):
                return {'status':'exited','returncode':0,'duration_seconds':.01,'data':b'1.2.3','reason':None}
            return {'status':'exited','returncode':exit_code,'duration_seconds':.02,
                    'data':payload if isinstance(payload,bytes) else json.dumps(payload).encode(),'reason':None}
        return run

    def test_metadata_token_like_filenames_are_redacted(self):
        marker='SYNTHETIC_'+('A'*45)
        value=safe_metadata({'source_files':[marker+'.py'],'project_name':marker,'sha256':'a'*64})
        self.assertNotIn(marker,json.dumps(value));self.assertEqual(value['sha256'],'a'*64)

    def test_restricted_environment_and_unapproved_executable(self):
        with patch.dict(os.environ,{'OPENAI_API_KEY':'SYNTHETIC_DO_NOT_FORWARD','GITLEAKS_CONFIG':'untrusted','PYTHONPATH':'untrusted'}):
            env=restricted_environment('/tmp/private')
        self.assertNotIn('OPENAI_API_KEY',env);self.assertNotIn('GITLEAKS_CONFIG',env);self.assertNotIn('PYTHONPATH',env)
        with self.assertRaises(ValueError):executable('sh')
        with self.assertRaises(ValueError):ScanLimits(timeout=901)

    def test_safe_snapshot_boundaries_limits_and_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'project';root.mkdir()
            outside=Path(temporary)/'outside';outside.write_text('NEVER COPIED')
            (root/'link.py').symlink_to(outside)
            (root/'app.py').write_text('not executed')
            (root/'.env').write_text('synthetic=placeholder')
            (root/'.semgrepignore').write_text('*')
            (root/'node_modules').mkdir();(root/'node_modules/hidden').write_text('hidden')
            with snapshot(root) as ctx:
                target=ctx['target'];self.assertTrue((target/'.env').exists())
                self.assertFalse((target/'link.py').exists());self.assertFalse((target/'.semgrepignore').exists())
                self.assertFalse((target/'node_modules').exists());self.assertTrue(ctx['coverage']['partial'])
            self.assertFalse(target.exists())
            with snapshot(root,ScanLimits(max_files=1)) as ctx:
                self.assertEqual(ctx['coverage']['files'],1);self.assertTrue(ctx['coverage']['partial'])

    def test_runner_real_timeout_output_limit_and_missing_binary(self):
        ctx=self.prepared()
        with patch('scanners.runner.executable',return_value=None):
            self.assertEqual(run_process('semgrep',[],ctx)['status'],'tool_unavailable')
        # Controlled Python processes exercise cleanup, not arbitrary project code.
        with patch('scanners.runner.executable',return_value=sys.executable):
            result=run_process('semgrep',['-c','import time; time.sleep(5)'],ctx,timeout=.1)
            self.assertEqual(result['status'],'timed_out')
            ctx['limits']=ScanLimits(max_output_bytes=100)
            result=run_process('semgrep',['-c','print("x"*1000)'],ctx)
            self.assertEqual(result['reason'],'output_limit')

    def test_explicit_process_arguments_environment_and_no_shell(self):
        ctx=self.prepared()
        with patch('scanners.runner.subprocess.Popen',side_effect=OSError) as process:
            run_process('gitleaks',['version'],ctx)
        args,options=process.call_args
        self.assertIsInstance(args[0],list);self.assertFalse(options['shell'])
        self.assertEqual(options['cwd'],ctx['target']);self.assertTrue(options['start_new_session'])
        self.assertNotIn('LLM_API_KEY',options['env'])

    def test_semgrep_findings_exit_and_no_source_excerpt(self):
        ctx=self.prepared()
        payload={'results':[{'check_id':'test-sql','path':'insecure_query.py','start':{'line':3},'end':{'line':3},
                             'extra':{'severity':'ERROR','message':'SQL query review','lines':'PRIVATE SOURCE OMITTED'}}],
                 'errors':[],'paths':{'scanned':['insecure_query.py']}}
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload,1)):
            result=scan_prepared('sast',ctx,'project-test')
        self.assertEqual(result['status'],'completed_with_findings')
        item=result['findings'][0];self.assertEqual(item['severity'],'high');self.assertEqual(item['original_severity'],'ERROR')
        self.assertNotIn('PRIVATE SOURCE OMITTED',json.dumps(result))
        self.assertIn('--no-rewrite-rule-ids',result['command'])

    def test_gitleaks_double_redaction_and_unknown_severity(self):
        ctx=self.prepared();secret='SYNTHETIC_credential_value_not_a_real_key'
        payload=[{'File':'synthetic-secret.txt','RuleID':'test-rule','StartLine':2,'EndLine':2,
                  'Secret':secret,'Match':'token='+secret,'Description':secret}]
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload,10)):
            result=scan_prepared('secret',ctx,'project-test')
        self.assertEqual(result['status'],'completed_with_findings');self.assertNotIn(secret,json.dumps(result))
        self.assertEqual(result['findings'][0]['severity'],'unknown')
        self.assertIsNone(result['findings'][0]['original_severity'])
        self.assertIn('--redact=100',result['command'])

    def test_trivy_vulnerability_and_configuration_normalization(self):
        ctx=self.prepared()
        # Fictitious IDs here are test schema values only, not reported live results.
        payload={'SchemaVersion':2,'Results':[{'Target':'requirements.txt','Type':'pip','Vulnerabilities':[
            {'VulnerabilityID':'CVE-2099-0001','PkgName':'example','InstalledVersion':'1.0','FixedVersion':'2.0','Severity':'HIGH'}]}]}
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload,10)),patch('scanners.adapters.database_metadata',return_value={'available':True,'freshness':'current'}):
            result=scan_prepared('dependency',ctx,'project-test')
        self.assertEqual(result['status'],'completed_with_findings')
        self.assertEqual(result['findings'][0]['affected_version'],'1.0')
        self.assertEqual(result['findings'][0]['fixed_version'],'2.0')
        payload={'SchemaVersion':2,'Results':[{'Target':'Dockerfile','Type':'dockerfile','Misconfigurations':[
            {'ID':'TEST-ROOT','Title':'Root user','Severity':'UNRECOGNIZED','CauseMetadata':{'StartLine':3,'EndLine':3}}]}]}
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload,10)):
            result=scan_prepared('configuration',ctx,'project-test')
        self.assertEqual(result['findings'][0]['severity'],'unknown')
        self.assertEqual(result['findings'][0]['original_severity'],'UNRECOGNIZED')

    def test_failed_malformed_inconsistent_or_escaping_results(self):
        ctx=self.prepared()
        for payload,code in ((b'{broken',0),({'results':[]},1),({'results':[]},2)):
            with self.subTest(code=code),patch('scanners.adapters.run_process',side_effect=self.mock_run(payload,code)):
                self.assertEqual(scan_prepared('sast',ctx,'project-test')['status'],'failed')
        payload={'results':[{'check_id':'rule','path':'../outside.py','extra':{},'start':{},'end':{}}]}
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload)):
            self.assertEqual(scan_prepared('sast',ctx,'project-test')['status'],'failed')
        for path in ('../outside','/etc/passwd','a\\b'):
            with self.assertRaises(ValueError):relative_path(path,ctx['target'])

    def test_adapter_unavailable_timeout_and_setup_failure(self):
        ctx=self.prepared()
        for status in ('tool_unavailable','timed_out'):
            response={'status':status,'returncode':None,'data':None,'reason':'test','duration_seconds':.1}
            with patch('scanners.adapters.run_process',return_value=response):
                result=scan_prepared('sast',ctx,'project-test')
            self.assertEqual(result['status'],status)
            self.assertIsNone(result['finding_count'])
        with patch('scanners.adapters.version',side_effect=PermissionError):
            result=scan_prepared('dependency',ctx,'project-test')
        self.assertEqual(result['status'],'failed');self.assertIsNone(result['finding_count'])

    def test_no_clean_scan_on_missing_database_and_stable_identifiers(self):
        ctx=self.prepared()
        payload={'SchemaVersion':2,'Results':[]}
        with patch('scanners.adapters.run_process',side_effect=self.mock_run(payload)),patch('scanners.adapters.database_metadata',return_value={'available':False}):
            self.assertEqual(scan_prepared('dependency',ctx,'project-test')['status'],'failed')
        first=finding('project-a','semgrep','1','sast','app.py',rule='rule',start=3)
        second=finding('project-a','semgrep','2','sast','app.py',rule='rule',start=3)
        self.assertEqual(first['finding_id'],second['finding_id'])
        self.assertNotEqual(first['finding_id'],finding('project-b','semgrep','1','sast','app.py',rule='rule',start=3)['finding_id'])

    def test_lockfile_only_project_selects_dependency_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory)/'package-lock.json').write_text('{"lockfileVersion":3,"packages":{}}')
            def scan(category,*args,**kwargs):
                return {'category':category,'tool':'trivy','tool_version':'1','status':'completed_without_findings',
                        'duration_seconds':.1,'findings':[],'limitations':[]}
            with patch('backend.security_scan.scan_prepared',side_effect=scan) as runner:
                report=scan_project(directory,['dependency'])
            self.assertEqual(runner.call_count,1)
            self.assertEqual(report['project_metadata']['scanner_dependency_indicators'][0]['path'],'package-lock.json')
            self.assertEqual(report['scanner_results'][0]['status'],'completed_without_findings')

    def test_coordinator_preserves_partial_results_and_deduplicates_selection(self):
        item=finding('project-a','semgrep','1','sast','insecure_query.py',rule='rule')
        def scan(category,*args,**kwargs):
            return {'category':category,'tool':'semgrep' if category=='sast' else 'trivy','tool_version':'1',
                    'status':'completed_with_findings' if category=='sast' else 'failed','findings':[item] if category=='sast' else [],
                    'duration_seconds':.1,'limitations':[]}
        with patch('backend.security_scan.scan_prepared',side_effect=scan) as calls:
            report=scan_project(FIXTURES,['sast','sast','dependency'])
        self.assertEqual(calls.call_count,2);self.assertEqual(report['overall_status'],'partial')
        self.assertEqual(len(report['findings']),1);self.assertEqual(report['findings_by_severity'],{'unknown':1})
        self.assertIsNone(report['findings_by_category']['dependency'])
        self.assertNotIn('findings',report['scanner_results'][0])


if __name__=='__main__':unittest.main()
