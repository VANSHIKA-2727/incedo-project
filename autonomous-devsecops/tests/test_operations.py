"""Deterministic Docker/HTTP mocks. Real Docker verification is separate and opt-in."""
from io import BytesIO
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError,URLError

from operations import docker_runtime as runtime
from operations.monitoring import quantity,parse_stats,health_check,parse_logs
from operations.incident_detection import detect_incidents
from operations.evidence import evidence
from backend.operations_scan import operations_report
from backend.security_gate import evaluate_gate
from scanners.image_scan import scan_demo_image

CID='a'*64;IMAGE='sha256:'+'b'*64


def state():
    return {'owner':'c'*32,'images':{IMAGE:{'tag':'demo:test','context_sha256':'d'*64}},
            'containers':{CID:{'name':'owned-demo','image_id':IMAGE,'run_token':'e'*32,'scenario':'healthy','expected_running':True}}}


def raw_inspection():
    return {'Id':CID,'Image':IMAGE,'Config':{'Env':['SENSITIVE_TEST_ENV=do-not-return'],
        'Labels':{runtime.LABEL+'.owner':'c'*32,runtime.LABEL+'.project':runtime.PROJECT_ID,runtime.LABEL+'.run':'e'*32}},
        'State':{'Running':True,'Status':'running','ExitCode':0,'StartedAt':'2026-01-01T00:00:00Z','Health':{'Status':'healthy'},'OOMKilled':False},
        'HostConfig':{'Memory':268435456,'NanoCpus':500000000},'RestartCount':0,
        'NetworkSettings':{'Ports':{'5000/tcp':[{'HostIp':'127.0.0.1','HostPort':'54321'}]}}}


def info():
    return {'container_id':CID,'image_id':IMAGE,'scenario':'healthy','running':True,'health_status':'healthy',
            'host_ip':'127.0.0.1','host_port':54321,'expected_running':True,'restart_count':0}


def sample(cpu=5,memory=10,health='healthy',container=None):
    return {'container':evidence('container_status','mock',CID,container or info()),
            'metrics':evidence('runtime_metrics','mock',CID,{'cpu_percent':cpu,'memory_percent':memory}),
            'health':evidence('http_health','mock',CID,{'observed_status':health,'http_status':200 if health=='healthy' else 503})}


class OperationsTests(unittest.TestCase):
    def test_authorization_and_command_hardening(self):
        with self.assertRaises(runtime.DockerError):runtime.build_demo()
        with self.assertRaises(runtime.DockerError):runtime.start_demo(IMAGE)
        with patch.object(runtime,'image_record',return_value={'user':'10001:10001'}),patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'write_state'),patch.object(runtime,'docker',return_value=CID.encode()) as call,patch.object(runtime,'inspect_container',return_value=info()):
            runtime.start_demo(IMAGE,authorized=True)
        args=call.call_args_list[0].args[0]
        self.assertEqual(args[0],'create')
        self.assertEqual(call.call_args_list[1].args[0],['start',CID])
        for value in ('127.0.0.1::5000','--cap-drop=ALL','--security-opt=no-new-privileges','--read-only','--restart=no','--user=10001:10001'):
            self.assertIn(value,args)
        self.assertNotIn('--privileged',args)
        self.assertFalse(any('docker.sock' in a for a in args))
        with self.assertRaises(runtime.DockerError):runtime.start_demo(IMAGE,authorized=True,cpus=20)

    def test_failed_start_leaves_created_id_tracked(self):
        saved=[]
        def command(args,**kwargs):
            if args[0]=='create':return CID.encode()
            if args[0]=='start':raise runtime.DockerError('start failed')
            raise AssertionError('Unexpected lifecycle command')
        with patch.object(runtime,'image_record',return_value={'user':'10001:10001'}),patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'write_state',side_effect=lambda value:saved.append(json.loads(json.dumps(value)))),patch.object(runtime,'docker',side_effect=command):
            with self.assertRaises(runtime.DockerError):runtime.start_demo(IMAGE,authorized=True)
        self.assertEqual(saved[0]['containers'][CID]['image_id'],IMAGE)

    def test_build_uses_only_trusted_four_files(self):
        observed={}
        def docker(args,**kwargs):
            observed['files']=sorted(p.name for p in kwargs['context']['target'].iterdir())
            observed['args']=args
            Path(args[args.index('--iidfile')+1]).write_text(IMAGE)
            return b''
        with patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'write_state'),patch.object(runtime,'docker',side_effect=docker),patch.object(runtime,'image_record',return_value={'image_id':IMAGE}):
            runtime.build_demo(authorized=True)
        self.assertEqual(observed['files'],['.dockerignore','Dockerfile','app.py','requirements.txt'])
        self.assertEqual(observed['args'][-1],'.')

    def test_untracked_or_mismatched_ownership_rejected(self):
        with patch.object(runtime,'read_state',return_value={'owner':'c'*32,'images':{},'containers':{}}),patch.object(runtime,'docker') as call:
            with self.assertRaises(runtime.DockerError):runtime.stop_container(CID,remove=True)
            call.assert_not_called()
        raw=raw_inspection();raw['Config']['Labels'][runtime.LABEL+'.owner']='wrong'
        with patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'docker',return_value=json.dumps([raw]).encode()):
            with self.assertRaises(runtime.DockerError):runtime.inspect_container(CID)

    def test_inspection_whitelist_and_localhost_enforced(self):
        raw=raw_inspection()
        with patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'docker',return_value=json.dumps([raw]).encode()):
            result=runtime.inspect_container(CID)
        self.assertEqual(result['host_port'],54321);self.assertEqual(result['cpu_limit'],.5)
        self.assertNotIn('SENSITIVE_TEST_ENV',json.dumps(result))
        raw['NetworkSettings']['Ports']['5000/tcp'][0]['HostIp']='0.0.0.0'
        with patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'docker',return_value=json.dumps([raw]).encode()):
            with self.assertRaises(runtime.DockerError):runtime.inspect_container(CID)

    def test_engine_failure_and_scoped_cleanup(self):
        with patch.object(runtime,'docker',side_effect=runtime.DockerError):self.assertFalse(runtime.engine_info()['available'])
        with patch.object(runtime,'inspect_container',return_value=info()),patch.object(runtime,'read_state',side_effect=state),patch.object(runtime,'write_state'),patch.object(runtime,'docker') as call:
            result=runtime.stop_container(CID,remove=True)
        self.assertTrue(result['removed'])
        self.assertEqual(call.call_args_list[0].args[0],['stop','--time=5',CID])
        self.assertEqual(call.call_args_list[1].args[0],['rm',CID])

    def test_evidence_data_is_detached_and_identifier_reproducible(self):
        original={'observed_status':'healthy'}
        record=evidence('http_health','mock',CID,original,timestamp='2026-01-01T00:00:00Z')
        original['observed_status']='changed'
        self.assertEqual(record['data']['observed_status'],'healthy')
        repeated=evidence('http_health','mock',CID,{'observed_status':'healthy'},timestamp='2026-01-01T00:00:00Z')
        self.assertEqual(record['evidence_id'],repeated['evidence_id'])

    def test_metrics_units_and_unavailable_values(self):
        self.assertEqual(quantity('1.5MiB'),1572864);self.assertEqual(quantity('2MB'),2000000)
        values=parse_stats({'CPUPerc':'125.5%','MemUsage':'20MiB / 256MiB','MemPerc':'7.81%',
                            'NetIO':'1kB / 2kB','BlockIO':'3MiB / 0B','PIDs':'3'})
        self.assertEqual(values['cpu_percent'],125.5);self.assertEqual(values['network_received_bytes'],1000)
        self.assertIsNone(parse_stats({})['cpu_percent']);self.assertIsNone(quantity('unavailable'));self.assertIsNone(quantity('9'*100+'TB'))

    def test_http_success_unhealthy_timeout_and_redirect(self):
        response=BytesIO(json.dumps({'status':'healthy','checks':{'configuration':True,'database':True}}).encode());response.code=200
        with patch('operations.monitoring.inspect_container',return_value=info()),patch('operations.monitoring.request.build_opener') as opener:
            opener.return_value.open.return_value=response
            healthy=health_check(CID)
        self.assertTrue(healthy['data']['ready']);self.assertEqual(healthy['data']['http_status'],200)
        body=BytesIO(json.dumps({'status':'unhealthy','checks':{'configuration':False,'database':True}}).encode())
        bad=HTTPError('http://127.0.0.1/health',503,'unhealthy',{},body)
        with patch('operations.monitoring.inspect_container',return_value=info()),patch('operations.monitoring.request.build_opener') as opener:
            opener.return_value.open.side_effect=bad
            self.assertEqual(health_check(CID)['data']['observed_status'],'unhealthy')
        with patch('operations.monitoring.inspect_container',return_value=info()),patch('operations.monitoring.request.build_opener') as opener:
            opener.return_value.open.side_effect=URLError(socket.timeout())
            self.assertEqual(health_check(CID)['data']['observed_status'],'timeout')
        redirect=HTTPError('http://127.0.0.1/health',302,'redirect',{'Location':'https://example.invalid/'},BytesIO(b'redirect'))
        with patch('operations.monitoring.inspect_container',return_value=info()),patch('operations.monitoring.request.build_opener') as opener:
            opener.return_value.open.side_effect=redirect
            self.assertEqual(health_check(CID)['data']['observed_status'],'invalid_response')
            self.assertEqual(opener.return_value.open.call_count,1)

    def test_transient_connection_close_is_evidence_not_an_exception(self):
        from http.client import RemoteDisconnected
        with patch('operations.monitoring.inspect_container',return_value=info()),patch('operations.monitoring.request.build_opener') as opener:
            opener.return_value.open.side_effect=RemoteDisconnected()
            result=health_check(CID)
        self.assertEqual(result['data']['observed_status'],'unreachable')
        self.assertEqual(result['collection_status'],'failed')
        self.assertFalse(result['data']['available'])

    def test_health_never_requests_arbitrary_target(self):
        bad=info();bad['host_ip']='192.0.2.1'
        with patch('operations.monitoring.inspect_container',return_value=bad),patch('operations.monitoring.request.build_opener') as opener:
            result=health_check(CID)
        opener.assert_not_called();self.assertEqual(result['data']['observed_status'],'not_collected')
        self.assertIsNone(result['data']['response_time_ms'])

    def test_logs_bounded_and_secrets_redacted(self):
        marker='gsk_'+('A'*40)
        raw=('2026-12-14T00:00:00Z 2026-12-14 00:00:00 ERROR token='+marker+' password="multiple secret words"\n').encode()
        rows=parse_logs(raw,CID,max_lines=1)
        self.assertEqual(rows[0]['level'],'ERROR')
        self.assertTrue(marker not in json.dumps(rows),'Credential redaction failed')
        self.assertNotIn('multiple secret words',json.dumps(rows))
        with self.assertRaises(ValueError):parse_logs(b'x'*(128*1024+1),CID)

    def test_incidents_require_consecutive_measurements_and_references(self):
        logs=evidence('application_logs','mock',CID,[])
        self.assertEqual(detect_incidents([sample(cpu=95),sample(cpu=1),sample(cpu=1)],logs),[])
        incidents=detect_incidents([sample(cpu=45) for _ in range(3)],logs)
        self.assertEqual([i['code'] for i in incidents],['sustained_cpu'])
        self.assertEqual(len(incidents[0]['related_evidence_ids']),3)
        self.assertFalse(incidents[0]['confirmed_root_cause'])
        with self.assertRaises(ValueError):detect_incidents([],logs,consecutive=1)
        with self.assertRaises(ValueError):detect_incidents([],logs,cpu_threshold=float('nan'))

    def test_partial_collection_report_preserves_successes(self):
        one=sample();one['metrics']=evidence('runtime_metrics','mock',CID,None,status='failed')
        monitoring={'samples':[one],'metric_summaries':{},'actual_duration_seconds':1}
        with patch('backend.operations_scan.inspect_container',return_value=info()),patch('backend.operations_scan.monitor',return_value=monitoring),patch('backend.operations_scan.collect_logs',return_value=evidence('application_logs','mock',CID,[])),patch('backend.operations_scan.engine_info',return_value={'available':True}):
            report=operations_report(CID,duration=1,interval=1)
        self.assertEqual(report['overall_status'],'partial');self.assertEqual(report['monitoring']['samples'][0]['health']['data']['http_status'],200)
        json.dumps(report,allow_nan=False)

    def test_image_scope_normalization_reuses_advisory_parser(self):
        payload={'SchemaVersion':2,'Metadata':{'ImageID':IMAGE},'Results':[
            {'Class':'os-pkgs','Target':'Example OS','Vulnerabilities':[{'VulnerabilityID':'CVE-2099-0001','PkgName':'example','InstalledVersion':'1','Severity':'HIGH'}]},
            {'Class':'lang-pkgs','Target':'python metadata','Vulnerabilities':[{'VulnerabilityID':'CVE-2099-0001','PkgName':'example','InstalledVersion':'1','Severity':'HIGH'}]}]}
        raw={'status':'exited','returncode':10,'data':json.dumps(payload).encode(),'reason':None}
        with patch('scanners.image_scan.image_record',return_value={'image_id':IMAGE}),patch('scanners.image_scan.version',return_value=('0.77.0',{})),patch('scanners.image_scan.endpoint',return_value='unix:///tmp/mock.sock'),patch('scanners.image_scan.database_metadata',return_value={'available':True,'freshness':'current'}),patch('scanners.image_scan.run_process',return_value=raw):
            result=scan_demo_image(IMAGE)
        self.assertEqual(result['finding_count'],2)
        self.assertEqual({f['scan_scope'] for f in result['findings']},{'container_os','container_application'})
        self.assertEqual(len({f['finding_id'] for f in result['findings']}),2)
        self.assertIsNone(result['findings'][0]['file_path'])

    def test_security_gate_pass_and_each_failure_class(self):
        source={'overall_status':'completed','findings':[]};image={'status':'completed_without_findings','findings':[]}
        self.assertEqual(evaluate_gate([source],image,tests_passed=True)['status'],'passed')
        self.assertIn('essential_tests_failed_or_unverified',evaluate_gate([source],image)['reasons'])
        for severity,category,reason in [('high','dependency','critical_or_high_findings'),('unknown','secret','potential_secret_exposure'),('unknown','dependency','unknown_severity_requires_review')]:
            report={'overall_status':'completed','findings':[{'finding_id':'mock','severity':severity,'category':category}]}
            self.assertIn(reason,evaluate_gate([report],image,tests_passed=True)['reasons'])
        self.assertIn('source_scanner_execution_incomplete',evaluate_gate([{'overall_status':'partial','findings':[]}],image,tests_passed=True)['reasons'])
        self.assertIn('image_scanner_execution_incomplete',evaluate_gate([source],{'status':'failed','findings':[]},tests_passed=True)['reasons'])


if __name__=='__main__':unittest.main()
