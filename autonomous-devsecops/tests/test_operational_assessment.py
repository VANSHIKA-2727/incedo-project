"""Operational contract/repair regressions; provider and runtime are mocked."""
import copy
import json
import unittest
from unittest.mock import patch
from ai.agent import run_investigation,unassessed_runtime
from ai.evidence import AgentLimits
from ai.tools import Scope,Tools
from ai.verification import scalar_claims,verify
from operations.docker_runtime import DEMO

class OperationalAssessmentTests(unittest.TestCase):
    def scope(self):return Scope(DEMO.resolve(),'project_test','operations','a'*64,'sha256:'+'b'*64,None,True)
    def execute(self,tools,name,args,healthy=False):
        if name=='inspect_project':
            tools.metadata={'status':'complete'}
            return tools.reply([tools.registry.add('project_metadata','test',{})])
        kind,data={
            'check_health':('http_health',{'http_status':200 if healthy else 503,'ready':healthy,'checks':{'configuration':healthy,'database':True}}),
            'get_logs':('log_events',{'events':[{'event':'configuration_valid' if healthy else 'missing_service_configuration','level':'INFO' if healthy else 'ERROR'}],'message_text_withheld':True}),
            'inspect_runtime':('container_status',{'running':True,'oom_killed':False}),
            'get_metrics':('runtime_metrics',{'cpu_percent':1.5})}[name]
        return tools.reply([tools.registry.add(kind,'test',data,container_id=tools.scope.container_id)])
    def test_catalog_only_has_exact_scalar_dictionary_paths(self):
        tools=Tools(self.scope());self.execute(tools,'check_health',{})
        health=next(iter(tools.registry.records.values()));claims=scalar_claims(health)
        self.assertIn({'evidence_id':health['evidence_id'],'path':['data','checks','configuration'],'value':False},claims)
        self.execute(tools,'get_logs',{});log=list(tools.registry.records.values())[-1]
        self.assertFalse(any('events' in c['path'] for c in scalar_claims(log)))
        self.assertLessEqual(len(scalar_claims(health,limit=1)),1)
    def test_repeated_samples_need_one_supported_symptom_not_duplicate_findings(self):
        tools=Tools(self.scope());refs=[]
        for elapsed in (1,2,3):
            refs.append(tools.registry.add('http_health','test',{'ready':False,'response_time_ms':elapsed},container_id=tools.scope.container_id))
        self.assertEqual(unassessed_runtime(tools.scope,tools,[]),[refs[-1]])
        proposal={'findings':[{'kind':'symptom','evidence_ids':[refs[0]],'claims':[{'evidence_id':refs[0],'path':['data','ready'],'value':False}]}],'tool_calls':[]}
        findings,errors=verify(proposal,tools);self.assertFalse(errors)
        self.assertEqual(unassessed_runtime(tools.scope,tools,findings),[])
    def test_repair_keeps_health_and_logs_visible_and_checks_exact_claims(self):
        class Provider:
            def __init__(self):self.calls=0;self.assessments=0
            def select(provider,messages,*args):
                names=('check_health','get_logs','inspect_runtime','get_metrics')
                provider.calls+=1
                if provider.calls<=4:return {'tool':names[provider.calls-1],'arguments':{}}
                context=json.loads(messages[-1]['content']);records=context['operational_assessment_evidence'];catalog=context['claim_catalog']
                health=next(r for r in records if r['kind']=='http_health');logs=next(r for r in records if r['kind']=='log_events')
                claim=next(c for c in catalog if c['path']==['data','checks','configuration'])
                finding={'kind':'missing_configuration','evidence_ids':[health['evidence_id'],logs['evidence_id']],'claims':[copy.deepcopy(claim)]}
                provider.assessments+=1
                if provider.assessments==1:finding['claims'][0]['path']=['data','events',0,'event']
                return {'report':{'findings':[finding],'tool_calls':[]}}
        provider=Provider()
        with patch.object(Tools,'execute',lambda tools,name,args:self.execute(tools,name,args)):
            report=run_investigation(self.scope(),provider=provider,authorized=True,limits=AgentLimits(iterations=8))
        self.assertEqual(report['status'],'completed');self.assertEqual(provider.assessments,2)
        self.assertEqual(report['findings'][0]['category'],'missing_configuration');self.assertEqual(report['coverage']['unassessed_findings'],0)
        self.assertEqual(len(report['tool_execution_trace']),5)
    def test_healthy_empty_report_completes_but_unhealthy_empty_is_partial(self):
        class Provider:
            def __init__(self):self.calls=0
            def select(self,*args):
                names=('check_health','get_logs','inspect_runtime','get_metrics');self.calls+=1
                return {'tool':names[self.calls-1],'arguments':{}} if self.calls<=4 else {'report':{'findings':[],'tool_calls':[]}}
        for healthy in (True,False):
            with self.subTest(healthy=healthy),patch.object(Tools,'execute',lambda tools,name,args:self.execute(tools,name,args,healthy)):
                report=run_investigation(self.scope(),provider=Provider(),authorized=True,limits=AgentLimits(iterations=10))
            self.assertEqual(report['status'],'completed' if healthy else 'partial')
            self.assertEqual(report['coverage']['unassessed_findings'],0 if healthy else 1)
    def test_invalid_claims_and_missing_corroboration_still_rejected(self):
        tools=Tools(self.scope());self.execute(tools,'check_health',{});health=next(iter(tools.registry.records.values()))
        valid=scalar_claims(health)[0]
        for path in (['data','events',0],['data','checks'],['data','checks','database','extra'],['other']):
            claim={**valid,'path':path}
            proposal={'findings':[{'kind':'symptom','evidence_ids':[health['evidence_id']],'claims':[claim]}],'tool_calls':[]}
            self.assertTrue(verify(proposal,tools)[1])
        claim=next(c for c in scalar_claims(health) if c['path']==['data','ready'])
        proposal={'findings':[{'kind':'missing_configuration','evidence_ids':[health['evidence_id']],'claims':[claim]}],'tool_calls':[]}
        self.assertIn('configuration_hypothesis_requires_health_and_logs',verify(proposal,tools)[1])
