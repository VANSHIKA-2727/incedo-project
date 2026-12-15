"""Real scanner integration with a MOCKED selector; no live AI, code execution or containers.

The selector adapts to actual scanner findings, pages them, then submits scalar claims.
This verifies adapters/reporting, not actual model decisions. May download official scanner databases.
"""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ai.agent import run_investigation
from ai.evidence import AgentLimits
from ai.investigate import save_reports
from ai.tools import Scope

class FixtureSelector:
    def __init__(self):self.categories=iter(('secret','sast','dependency','configuration'));self.findings={};self.offset=0;self.paging=False
    def select(self,messages,*_):
        observation=json.loads(messages[-1]['content']).get('observation',{})
        for item in observation.get('records',[]):
            if item['kind']=='security_finding':self.findings[item['evidence_id']]=item
        if self.paging and observation.get('has_more'):
            self.offset+=observation['returned']
            return {'tool':'list_findings','arguments':{'offset':self.offset,'limit':3}}
        if not self.paging:
            try:return {'tool':'scan_security','arguments':{'category':next(self.categories)}}
            except StopIteration:
                self.paging=True
                return {'tool':'list_findings','arguments':{'offset':0,'limit':3}}
        return {'report':{'findings':[{'kind':'security','evidence_ids':[ref],
            'claims':[{'evidence_id':ref,'path':['data','severity'],'value':item['data']['severity']}]} for ref,item in self.findings.items()], 'tool_calls':[]}}

if __name__=='__main__':
    scope=Scope.create(Path(__file__).parent/'fixtures'/'security','security')
    report=run_investigation(scope,provider=FixtureSelector(),authorized=True,limits=AgentLimits(tool_timeout=90))
    output=save_reports(report)
    print(json.dumps({'selector':'MOCKED — actual scanners','status':report['status'],'verification':report['verification'],
        'findings':len(report['findings']),'coverage':report['coverage'],
        'trace':[{k:row[k] for k in ('sequence','tool','arguments','execution_status','cached')} for row in report['tool_execution_trace']], 'reports':str(output)},indent=2))
    raise SystemExit(0 if report['status']=='completed' and len(report['findings'])>=4 else 1)
