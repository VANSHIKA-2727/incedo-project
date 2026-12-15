"""Deterministic remediation tests; approvals/providers/scanner/Docker results are mocked.

No fixture is executed, no real proposal is approved, and no containers are created.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from ai.evidence import AgentLimits,Registry
from ai.remediation import generate_proposal,options
from ai.tools import Scope,Tools
import backend.remediation as engine

class RemediationTests(unittest.TestCase):
    def setUp(self):
        (engine.ROOT/'reports').mkdir(exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(prefix='remediation-test-',dir=engine.ROOT/'reports');self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name);self.root=base/'fixtures';self.root.mkdir()
        for name in engine.FIXTURE_FILES:shutil.copyfile(engine.FIXTURES/name,self.root/name)
        self.original=engine.inventory(self.root,engine.FIXTURE_FILES)
        for target,value in [('backend.remediation.FIXTURES',self.root),('ai.remediation.FIXTURES',self.root),('backend.remediation.STORE',base/'state'),('backend.remediation.OUTPUT',base/'proposals')]:
            mock=patch(target,value);mock.start();self.addCleanup(mock.stop)
        project='project_'+hashlib.sha256(os.fsencode(self.root)).hexdigest()[:24]
        self.raw={'finding_id':'source_finding','tool':'semgrep','tool_version':'1.0','category':'sast','file_path':'insecure_query.py','rule_id':'python-sql-string-concat',
                  'severity':'high','original_severity':'ERROR','package_name':None,'affected_version':None,'fixed_version':None,'vulnerability_id':None}
        registry=Registry(project,'test_investigation',AgentLimits());ref=registry.security(self.raw,'semgrep')
        self.record=registry.get(ref);self.local=registry.display[ref]
        self.report={'investigation_id':'test_investigation','project_id':project,'evidence':[self.record],
                     'local_scope':{'project_directory':str(self.root)},'local_component_details':{ref:self.local},'findings':[]}
        self.scan={'tool':'semgrep','tool_version':'1.0','category':'sast','status':'completed_with_findings','finding_count':1,'findings':[self.raw],'snapshot':{'partial':False},'rules_sha256':'rules'}
        scanner=patch('backend.remediation.scan_category',return_value=copy.deepcopy(self.scan));self.scanner=scanner.start();self.addCleanup(scanner.stop)
    def proposal(self):return engine.issue_proposal(self.report,self.root,self.record,None,self.local,'parameterize_query')
    def approve(self,path,p):return engine.decide(path,engine.digest(p),approve=True)
    def assert_original(self):self.assertEqual(engine.inventory(self.root,engine.FIXTURE_FILES),self.original)
    def test_proposal_review_and_no_changes_before_approval(self):
        path,p=self.proposal();self.assertEqual(p['status'],'awaiting_approval');self.assertIn('WHERE title = ?',p['sanitized_diff'])
        with self.assertRaises((engine.RemediationError,OSError)):engine.apply(path)
        self.assertFalse((path.parent/'execution.json').exists());self.assert_original()
    def test_rejected_and_modified_proposals(self):
        path,p=self.proposal();engine.decide(path,engine.digest(p),approve=False)
        with self.assertRaises(engine.RemediationError):engine.apply(path)
        raw=json.loads(path.read_text());raw['payload']['changes'][0]['after']='unsafe replacement';path.write_text(json.dumps(raw))
        with self.assertRaises(engine.RemediationError):engine.load_proposal(path)
        self.assert_original()
    def test_wrong_digest_and_stale_project(self):
        path,p=self.proposal()
        with self.assertRaises(engine.RemediationError):engine.decide(path,'0'*64,approve=True)
        (self.root/'insecure_query.py').write_text('changed by test')
        with self.assertRaises(engine.RemediationError):self.approve(path,p)
    def test_approved_patch_only_applies_in_isolation(self):
        path,p=self.proposal();self.approve(path,p);state=engine.apply(path)
        isolated=path.parent/state['workspace']
        self.assertIn('WHERE title = ?', (isolated/'insecure_query.py').read_text());self.assert_original()
        with self.assertRaises(engine.RemediationError):engine.apply(path)
    def test_successful_realistic_scanner_comparison(self):
        path,p=self.proposal();self.approve(path,p);engine.apply(path)
        after={**self.scan,'status':'completed_without_findings','findings':[],'finding_count':0}
        self.scanner.return_value=after
        result=engine.verify_applied(path)
        self.assertEqual(result['status'],'partially_verified');self.assertTrue(result['comparison']['selected_finding_absent'])
        self.assertEqual(result['regression']['status'],'not_applicable');self.assert_original()
        report=json.loads((path.parent/'result.json').read_text());self.assertEqual(report['before']['findings'],[self.raw]);self.assertFalse(result['rollback'])
    def test_failed_scanner_rolls_back_not_resolved(self):
        path,p=self.proposal();self.approve(path,p);state=engine.apply(path)
        self.scanner.return_value={'status':'failed','tool':'semgrep','tool_version':'1.0','findings':[]}
        result=engine.verify_applied(path)
        self.assertEqual(result['status'],'rolled_back');self.assertTrue(result['rollback']);self.assertIsNone(result['comparison']['selected_finding_absent'])
        self.assertFalse((path.parent/state['workspace']).exists());self.assert_original()
    def test_still_present_or_new_blocking_findings_fail(self):
        path,p=self.proposal();self.approve(path,p);engine.apply(path)
        result=engine.verify_applied(path);self.assertEqual(result['status'],'rolled_back')
        after={**self.scan,'findings':[{**self.raw,'rule_id':'new-rule'}]}
        comparison=engine.scanner_comparison(p,after);self.assertTrue(comparison['new_blocking_findings']);self.assertFalse(comparison['passed'])
    def test_path_traversal_absolute_binary_and_symlink(self):
        for path in ('../outside','/etc/passwd','a/../x','a//b','./x','a\\b'):
            with self.assertRaises(engine.RemediationError):engine.relative(path)
        (self.root/'link').symlink_to('/etc/passwd')
        with self.assertRaises(engine.RemediationError):engine.read_regular(self.root,'link')
        (self.root/'binary').write_bytes(b'\x00bad')
        with self.assertRaises(engine.RemediationError):engine.read_regular(self.root,'binary')
    def test_workspace_tampering_rolls_back(self):
        path,p=self.proposal();self.approve(path,p);state=engine.apply(path)
        (path.parent/state['workspace']/'unexpected.py').write_text('unexpected')
        result=engine.verify_applied(path);self.assertEqual(result['status'],'rolled_back');self.assert_original()
    def test_secret_diff_and_reports_do_not_contain_marker(self):
        raw={**self.raw,'tool':'gitleaks','category':'secret','file_path':'synthetic-secret.txt','rule_id':'devsecops-synthetic-token','severity':'unknown','original_severity':None}
        registry=Registry(self.report['project_id'],'secret-test',AgentLimits());ref=registry.security(raw,'gitleaks');record=registry.get(ref)
        report={**self.report,'evidence':[record]};self.scanner.return_value={**self.scan,'tool':'gitleaks','category':'secret','findings':[raw]}
        path,p=engine.issue_proposal(report,self.root,record,None,registry.display[ref],'remove_synthetic_secret')
        self.assertEqual(p['eligibility'],'eligible_for_controlled_application')
        import re
        marker=re.search(r'DEVSECOPS_TEST_ONLY_[0-9A-F]{32}',engine.read_regular(self.root,'synthetic-secret.txt').decode()).group()
        self.assertNotIn(marker,path.read_text());self.assertNotIn(marker,(path.parent/'proposal.md').read_text())
    def test_invalid_evidence_and_unauthorized_target(self):
        record={**self.record,'evidence_id':'ev_missing'}
        with self.assertRaises(engine.RemediationError):engine.issue_proposal(self.report,self.root,record,None,self.local,'parameterize_query')
        with self.assertRaises(engine.RemediationError):engine.issue_proposal(self.report,engine.ROOT,self.record,None,self.local,'parameterize_query')
    def test_verification_logic_change_invalidates_approval(self):
        path,p=self.proposal()
        p['verification_code_hashes']['tests/test_demo_app.py']='0'*64
        engine.write_json(path,engine.seal(p))
        with self.assertRaises(engine.RemediationError):self.approve(path,p)
    def test_ai_proposal_is_bounded_and_does_not_approve(self):
        source=Path(self.temp.name)/'investigation.json';source.write_text(json.dumps(self.report))
        class Provider:
            def select(inner,messages,schemas,*args):
                payload=json.loads(messages[-1]['content']);self.assertNotIn('authorized_minimal_edit',payload)
                return {'tool':'propose_remediation','arguments':{'recipe':'parameterize_query','evidence_id':self.record['evidence_id']}}
        path,p=generate_proposal(source,evidence_id=self.record['evidence_id'],use_ai=True,allow_external=True,provider=Provider())
        self.assertEqual(p['planner'],'injected_test_provider');self.assertEqual(p['status'],'awaiting_approval');self.assert_original()
        with self.assertRaises(engine.RemediationError):generate_proposal(source,evidence_id=self.record['evidence_id'],use_ai=True)
    def test_ai_cannot_invent_edit_or_approve(self):
        source=Path(self.temp.name)/'investigation.json';source.write_text(json.dumps(self.report))
        class Bad:
            def select(inner,*args):return {'tool':'approve','arguments':{}}
        with self.assertRaises(engine.RemediationError):generate_proposal(source,evidence_id=self.record['evidence_id'],use_ai=True,allow_external=True,provider=Bad())
        self.assert_original()
    def test_agent_tool_is_read_only_planning_only(self):
        tools=Tools(Scope(self.root,self.report['project_id'],'security'));tools.registry.records[self.record['evidence_id']]=self.record
        result=tools.call('plan_remediation',{'evidence_ids':[self.record['evidence_id']]})
        self.assertEqual(result['remediation_options'][0]['proposed_recipe'],'parameterize_query')
        for name in ('approve','apply','verify','shell'):self.assertEqual(tools.call(name,{})['status'],'rejected')
        self.assert_original()
    def test_regression_failure_rolls_back_isolated_demo_configuration(self):
        # Mock actual runtime evidence for a trusted demo proposal; never create a real container.
        project='project_'+hashlib.sha256(os.fsencode(engine.DEMO)).hexdigest()[:24]
        registry=Registry(project,'mock-ops',AgentLimits());cid='a'*64
        health=registry.add('http_health','test',{'http_status':503,'ready':False,'checks':{'configuration':False,'database':True}},container_id=cid)
        logs=registry.add('log_events','test',{'events':[{'event':'missing_service_configuration'}]},container_id=cid)
        record=registry.get(health);report={'investigation_id':'mock-ops','project_id':project,'evidence':list(registry.records.values())}
        baseline={'container_id':cid,'evidence_ids':[health,logs]}
        with patch('ai.tools.Scope.create',return_value=Scope(engine.DEMO,project,'operations',cid,None,None,True)),patch('backend.remediation.inspect_container',return_value={'scenario':'missing-config','image_id':'test-image'}),patch('backend.remediation.image_record',return_value={'image_id':'test-image','build_context_sha256':'test-context'}),patch('operations.monitoring.health_check',return_value={'collection_status':'completed','data':{'http_status':503,'ready':False,'checks':{'configuration':False,'database':True}}}),patch('operations.monitoring.collect_logs',return_value={'collection_status':'completed','data':[{'message':'configuration_error required=APP_SERVICE_NAME','level':'ERROR'}]}),patch('operations.monitoring.collect_metrics',return_value={'collection_status':'completed','data':{'cpu_percent':0.1}}):
            path,p=engine.issue_proposal(report,engine.DEMO,record,None,{},'restore_demo_configuration',operational_baseline=baseline)
        self.assertEqual(p['eligibility'],'eligible_for_controlled_application')
        engine.decide(path,engine.digest(p),approve=True,allow_verification_container=True);state=engine.apply(path)
        with patch('backend.remediation.run_demo_regression',return_value={'status':'failed','tests_run':7}),patch('backend.remediation.start_demo') as start:
            result=engine.verify_applied(path)
        start.assert_not_called();self.assertEqual(result['status'],'rolled_back');self.assertEqual(result['failure_reason'],'regression_failed')
        self.assertFalse((path.parent/state['workspace']).exists())


class LifecycleAndEligibilityTests(unittest.TestCase):
    def test_failed_verification_start_cleans_only_its_created_container(self):
        import operations.docker_runtime as runtime
        cid='a'*64;image='sha256:'+'b'*64
        state={'owner':'c'*32,'images':{},'containers':{}}
        def docker(args,**kwargs):
            if args[0]=='create':return cid.encode()
            if args[0]=='start':raise runtime.DockerError('start failed')
            raise AssertionError('Unexpected lifecycle operation')
        with patch.object(runtime,'read_state',return_value=state),patch.object(runtime,'write_state'),patch.object(runtime,'image_record',return_value={'user':'10001:10001'}),patch.object(runtime,'docker',side_effect=docker),patch.object(runtime,'stop_container') as cleanup:
            with self.assertRaises(runtime.DockerError):runtime.start_demo(image,authorized=True,cleanup_failed_start=True)
            cleanup.assert_called_once_with(cid,remove=True)
    def test_failed_post_start_inspection_also_cleans_its_verification_container(self):
        import operations.docker_runtime as runtime
        cid='a'*64;image='sha256:'+'b'*64
        state={'owner':'c'*32,'images':{},'containers':{}}
        def docker(args,**kwargs):return cid.encode() if args[0]=='create' else b''
        with patch.object(runtime,'read_state',return_value=state),patch.object(runtime,'write_state'),patch.object(runtime,'image_record',return_value={'user':'10001:10001'}),patch.object(runtime,'docker',side_effect=docker),patch.object(runtime,'inspect_container',side_effect=runtime.DockerError('inspect failed')),patch.object(runtime,'stop_container') as cleanup:
            with self.assertRaises(runtime.DockerError):runtime.start_demo(image,authorized=True,cleanup_failed_start=True)
            cleanup.assert_called_once_with(cid,remove=True)
    def test_real_credential_and_deployment_findings_remain_manual(self):
        for category,expected in [('secret','manual_secret_rotation'),('configuration','manual_deployment_review')]:
            result=options({'kind':'security_finding','evidence_id':'ev_test','data':{'category':category}})
            self.assertEqual(result['proposed_recipe'],expected);self.assertEqual(result['eligibility'],'manual_remediation_required')

if __name__=='__main__':unittest.main()
