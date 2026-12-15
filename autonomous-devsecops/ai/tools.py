"""Fixed read-only AI tool catalog. Scope is bound by Python, never supplied by the model."""
from dataclasses import dataclass
from datetime import datetime,timezone
import copy
import hashlib
import json
from pathlib import Path
import re
import time
import uuid
from collections import Counter

from backend.project_inspector import validate_project,inspect_project
from scanners.runner import ScanLimits,executable
from scanners.adapters import scan_category
from operations.docker_runtime import DEMO,ROOT,PROJECT_ID,read_state,inspect_container,image_record,DockerError
from operations.evidence import evidence as operational_evidence
from operations.monitoring import collect_metrics,health_check,collect_logs
from operations.incident_detection import detect_incidents
from ai.evidence import AgentLimits,Registry,utc,token,deadline,DeadlineExpired

CATEGORIES=('sast','dependency','configuration','secret')
RUNTIME_TOOLS=('inspect_runtime','check_health','get_metrics','get_logs','observe_runtime','get_incidents','scan_image')


@dataclass(frozen=True)
class Scope:
    root:Path
    project_id:str
    objective:str
    container_id:str|None=None
    image_id:str|None=None
    pipeline_report:Path|None=None
    runtime_verified:bool=False

    @classmethod
    def create(cls,project,objective='full',container=None,pipeline_report=None):
        root=validate_project(project)
        if objective not in ('full','security','operations'):raise ValueError('Unsupported objective')
        project_id='project_'+hashlib.sha256(__import__('os').fsencode(root)).hexdigest()[:24]
        image=None;verified=False
        if container is not None:
            if root!=DEMO.resolve() or not re.fullmatch('[0-9a-f]{64}',container):raise ValueError('Runtime must belong to the selected controlled demo')
            record=read_state()['containers'].get(container)
            if not record:raise ValueError('Runtime target is not registered')
            image=record['image_id']
            try:
                info=inspect_container(container);built=image_record(image)
                parts=[(name,hashlib.sha256((DEMO/name).read_bytes()).hexdigest()) for name in ('app.py','requirements.txt','Dockerfile','.dockerignore')]
                if built['build_context_sha256']!=hashlib.sha256(json.dumps(parts).encode()).hexdigest():raise ValueError('Deployed image does not match current demo build files')
                verified=info['image_id']==image
            except DockerError:verified=False
        pipeline=None
        if pipeline_report:
            pipeline=Path(pipeline_report).expanduser().resolve(strict=True)
            if not pipeline.is_relative_to((ROOT/'reports').resolve()) or not pipeline.is_file() or pipeline.stat().st_size>2000000:
                raise ValueError('Select an existing bounded local CI report under reports/')
        return cls(root,project_id,objective,container,image,pipeline,verified)

    def public(self):
        return {'project_id':self.project_id,'objective':self.objective,'runtime_bound':self.container_id is not None,
                'runtime_verified_at_start':self.runtime_verified,'pipeline_report_bound':self.pipeline_report is not None,
                'deployment_source_mapping':'verified_demo_build_context' if self.runtime_verified else 'unavailable'}


def schema(name,description,properties=None,required=None):
    return {'type':'function','function':{'name':name,'description':description,'parameters':{
        'type':'object','properties':properties or {},'required':required or [],'additionalProperties':False}}}


class Tools:
    def __init__(self,scope,limits=None,investigation_id=None):
        self.scope=scope;self.limits=limits or AgentLimits();self.investigation_id=investigation_id or 'investigation_'+uuid.uuid4().hex
        self.registry=Registry(scope.project_id,self.investigation_id,self.limits)
        self.trace=[];self.cache={};self.started=time.monotonic();self.metadata=None;self.completed=set();self.failed=set()
        self.latest={};self.observation=None;self.operational_refs={};self.tool_summaries={}
        self.capabilities={name:{'installed':executable(name) is not None,'execution_verified':False} for name in ('semgrep','trivy','gitleaks')}

    @property
    def remaining(self):return max(0,self.limits.duration_seconds-(time.monotonic()-self.started))

    def schemas(self):
        items=[schema('inspect_project','Retrieve bounded metadata about the bound project; no source text.'),
               schema('scan_security','Run one actual local scanner category. Repeated identical requests use investigation cache.',
                      {'category':{'type':'string','enum':list(CATEGORIES)}},['category']),
               schema('list_findings','Page collected security findings; no new scan. Use has_more and offsets.',
                      {'severity':{'type':'string','enum':['critical','high','medium','low','unknown']},
                       'component':{'type':'string'},'offset':{'type':'integer','minimum':0,'maximum':2000},
                       'limit':{'type':'integer','minimum':1,'maximum':self.limits.page_size}}),
               schema('get_evidence','Retrieve up to a few known evidence IDs from this investigation.',
                      {'evidence_ids':{'type':'array','items':{'type':'string'},'minItems':1,'maxItems':self.limits.page_size}},['evidence_ids']),
               schema('get_pipeline_evidence','Read selected historical local CI evidence if bound; never run tests or hosted CI.'),
               schema('plan_remediation','Retrieve bounded remediation eligibility for existing evidence. This never approves, writes or applies a patch.',
                      {'evidence_ids':{'type':'array','items':{'type':'string'},'minItems':1,'maxItems':self.limits.page_size}},['evidence_ids'])]
        if self.scope.container_id:
            descriptions={'inspect_runtime':'Read approved container status, exit, OOM and limits for the bound deployment.',
              'check_health':'Check only the bound container loopback /health endpoint; readiness and HTTP status are distinct.',
              'get_metrics':'Collect one actual CPU/memory sample. One sample cannot prove sustained pressure.',
              'get_logs':'Retrieve up to 30 recent logs as fixed event categories; raw text is withheld.',
              'observe_runtime':'Collect an actual short ten-second window using the existing monitor, with incidents and logs.',
              'get_incidents':'Derive/retrieve existing deterministic incidents from collected operational evidence.',
              'scan_image':'Scan the exact bound owned image; findings are not proof of an availability cause.'}
            items += [schema(name,text) for name,text in descriptions.items()]
        return items

    def validate(self,name,args):
        names={s['function']['name'] for s in self.schemas()}
        if not isinstance(name,str) or name not in names or not isinstance(args,dict):raise ValueError('unsupported_tool_or_arguments')
        if name=='scan_security':
            if set(args)!={'category'} or args['category'] not in CATEGORIES:raise ValueError('invalid_category')
        elif name in ('get_evidence','plan_remediation'):
            if set(args)!={'evidence_ids'} or not isinstance(args['evidence_ids'],list) or not 1<=len(args['evidence_ids'])<=self.limits.page_size:raise ValueError('invalid_evidence_request')
            if not all(isinstance(k,str) and re.fullmatch('ev_[0-9a-f]{32}',k) and k in self.registry.records for k in args['evidence_ids']):raise ValueError('unknown_evidence_reference')
        elif name=='list_findings':
            if set(args)-{'severity','component','offset','limit'}:raise ValueError('invalid_filter')
            if 'severity' in args and args['severity'] not in ('critical','high','medium','low','unknown'):raise ValueError('invalid_filter')
            if 'component' in args and (not isinstance(args['component'],str) or not re.fullmatch('component_[0-9a-f]{16}',args['component'])):raise ValueError('invalid_filter')
            for key,lo,hi in (('offset',0,2000),('limit',1,self.limits.page_size)):
                if key in args and (type(args[key]) is not int or not lo<=args[key]<=hi):raise ValueError('invalid_filter')
        elif args:raise ValueError('unexpected_arguments')

    def reply(self,ids,status='completed'):
        ids=[k for k in ids if k]
        selected=ids[:self.limits.page_size]
        return {'status':status,'total_evidence':len(ids),'returned':len(selected),'has_more':len(ids)>len(selected),
                'records':[self.registry.get(k) for k in selected],'registry_omitted':self.registry.omitted}

    def call(self,name,args,origin='llm'):
        started=time.monotonic();row={'sequence':len(self.trace)+1,'tool':name if isinstance(name,str) and re.fullmatch('[a-z_]{1,40}',name) else 'unsupported',
            'arguments':{},'selection_source':origin,'timestamp':utc(),'duration_seconds':0,'execution_status':'rejected',
            'evidence_ids':[],'cached':False,'error':None}
        if len(self.trace)>=self.limits.tool_calls:return {'status':'limit_reached','error':'tool_call_limit','records':[]}
        try:
            self.validate(name,args);row['arguments']=copy.deepcopy(args)
            if self.remaining<=.1:raise ValueError('investigation_time_limit')
            key=name+json.dumps(args,sort_keys=True)
            cacheable=name not in ('list_findings','get_evidence','get_incidents')
            if cacheable and key in self.cache:
                row['cached']=True;reply=copy.deepcopy(self.cache[key])
            else:
                cap=min(self.remaining,self.limits.tool_timeout)
                with deadline(cap) as clock:
                    reply=self.execute(name,args)
                if clock['expired']:raise ValueError('tool_timeout')
                if cacheable:self.cache[key]=copy.deepcopy(reply)
            row['execution_status']=reply['status'];row['evidence_ids']=[e['evidence_id'] for e in reply.get('records',[])]
            if reply['status'] in ('completed','completed_with_findings','completed_without_findings'):
                self.completed.add(name+(':'+args['category'] if name=='scan_security' else ''))
            else:self.failed.add(name+(':'+args['category'] if name=='scan_security' else ''))
            return reply
        except DeadlineExpired:
            row['execution_status']='timed_out';row['error']='tool_timeout'
            self.failed.add(row['tool']);return {'status':'timed_out','error':'tool_timeout','records':[]}
        except Exception as error:
            code=str(error) if isinstance(error,ValueError) and str(error) in ('unsupported_tool_or_arguments','invalid_category','invalid_evidence_request','unknown_evidence_reference','invalid_filter','unexpected_arguments','investigation_time_limit','tool_timeout') else 'tool_failed_or_unavailable'
            row['error']=code;row['execution_status']='timed_out' if code=='tool_timeout' else 'rejected' if code in ('unsupported_tool_or_arguments','invalid_category','invalid_evidence_request','unknown_evidence_reference','invalid_filter','unexpected_arguments') else 'failed'
            self.failed.add(row['tool']);return {'status':row['execution_status'],'error':code,'records':[]}
        finally:
            row['duration_seconds']=round(time.monotonic()-started,6);self.trace.append(row)

    def security_result(self,result,name):
        values=result.get('findings',[])
        rank={'critical':0,'high':1,'unknown':2,'medium':3,'low':4}
        values=sorted(values,key=lambda f:(f.get('category')!='secret',rank.get(f.get('severity'),2),f.get('finding_id','')))
        ids=[self.registry.security(item,result['tool'],self.scope.container_id if name=='scan_image' else None) for item in values]
        status=result['status']
        capability=self.capabilities.get(result['tool'])
        if capability is not None:
            capability['execution_verified'] |= status.startswith('completed_')
            capability['last_execution_status']=status
            capability.setdefault('checked_categories',{})[result.get('category','image')]=status
        summary=self.registry.add('scan_summary',result['tool'],{
            'category':'image' if name=='scan_image' else result['category'],'scanner_status':status,
            'finding_count':result.get('finding_count'),'severity_counts':dict(Counter(f.get('severity','unknown') for f in values)),
            'tool_version':result.get('tool_version'),'coverage_incomplete':bool(result.get('coverage_incomplete') or result.get('snapshot',{}).get('partial'))},
            status=status,container_id=self.scope.container_id if name=='scan_image' else None)
        self.tool_summaries[name+(':'+result['category'] if name=='scan_security' else '')]=summary
        return self.reply([summary,*ids],status)

    def register_operations(self,report):
        ids=[]
        for sample in report['monitoring']['samples']:
            for key,kind in (('container','container_status'),('metrics','runtime_metrics'),('health','http_health')):
                original=sample[key];ref=self.registry.runtime(original,kind,self.scope.container_id)
                if ref:self.operational_refs[original['evidence_id']]=ref;ids.append(ref)
        logs=report['logs'];ref=self.registry.logs(logs,self.scope.container_id)
        if ref:self.operational_refs[logs['evidence_id']]=ref;ids.append(ref)
        self.latest['logs']=logs
        for incident in report['incidents']:
            mapped=[self.operational_refs[r] for r in incident['related_evidence_ids'] if r in self.operational_refs]
            ids.append(self.registry.add('operational_incident','incident_detection',{
                'code':incident['code'],'severity':incident['severity'],'related_evidence_ids':mapped,'confirmed_root_cause':False},container_id=self.scope.container_id,source_reference=incident['incident_id']))
        summary=self.registry.add('runtime_window','operations_report',{'sample_count':len(report['monitoring']['samples']),
            'duration_seconds':report['monitoring']['actual_duration_seconds'],'incident_count':len(report['incidents']),
            'collection_status':report['overall_status']},status=report['overall_status'],container_id=self.scope.container_id)
        return [summary,*reversed(ids)]

    def execute(self,name,args):
        if name=='inspect_project':
            self.metadata=inspect_project(self.scope.root)
            return self.reply([self.registry.metadata(self.metadata)])
        if name=='scan_security':
            timeout=max(1,int(min(self.limits.tool_timeout,self.remaining)-2))
            result=scan_category(self.scope.root,args['category'],limits=ScanLimits(timeout=timeout))
            return self.security_result(result,name)
        if name=='scan_image':
            from scanners.image_scan import scan_demo_image
            return self.security_result(scan_demo_image(self.scope.image_id,timeout=max(1,int(min(self.remaining,self.limits.tool_timeout)-2))),name)
        if name in ('inspect_runtime','check_health','get_metrics','get_logs'):
            cid=self.scope.container_id
            if name=='inspect_runtime':
                original=operational_evidence('container_status','docker_inspect',cid,inspect_container(cid));kind='container_status'
            elif name=='check_health':original=health_check(cid);kind='http_health'
            elif name=='get_metrics':original=collect_metrics(cid);kind='runtime_metrics'
            else:original=collect_logs(cid,max_lines=self.limits.log_lines);kind='log_events'
            self.latest[name]=original
            if name=='get_logs':self.latest['logs']=original
            ref=self.registry.logs(original,cid) if kind=='log_events' else self.registry.runtime(original,kind,cid)
            if ref:self.operational_refs[original['evidence_id']]=ref
            return self.reply([ref],original['collection_status'])
        if name=='observe_runtime':
            if self.remaining<15:raise ValueError('investigation_time_limit')
            from backend.operations_scan import operations_report
            self.observation=operations_report(self.scope.container_id,duration=10,interval=3)
            return self.reply(self.register_operations(self.observation),self.observation['overall_status'])
        if name=='get_incidents':
            if self.observation:return self.reply([r['evidence_id'] for r in self.registry.records.values() if r['kind']=='operational_incident'])
            keys=('inspect_runtime','get_metrics','check_health')
            if not all(k in self.latest for k in keys) or 'logs' not in self.latest:
                ref=self.registry.add('incident_summary','incident_detection',{'sample_count':0,'assessment':'insufficient_collected_runtime_evidence'},container_id=self.scope.container_id)
                return self.reply([ref],'insufficient_evidence')
            sample={'container':self.latest[keys[0]],'metrics':self.latest[keys[1]],'health':self.latest[keys[2]]}
            incidents=detect_incidents([sample],self.latest['logs'])
            refs=[self.registry.add('operational_incident','incident_detection',{'code':item['code'],'severity':item['severity'],
                'related_evidence_ids':[self.operational_refs[k] for k in item['related_evidence_ids'] if k in self.operational_refs],
                'confirmed_root_cause':False},container_id=self.scope.container_id,source_reference=item['incident_id']) for item in incidents]
            return self.reply(refs)
        if name=='list_findings':
            page=self.registry.select(kind='security_finding',severity=args.get('severity'),component=args.get('component'),offset=args.get('offset',0),limit=args.get('limit'))
            return {'status':'completed',**page}
        if name=='plan_remediation':
            from ai.remediation import options
            return {'status':'completed','records':[self.registry.get(k) for k in args['evidence_ids']],
                    'remediation_options':[options(self.registry.get(k)) for k in args['evidence_ids']]}
        if name=='get_evidence':return {'status':'completed','records':[self.registry.get(k) for k in args['evidence_ids']]}
        if name=='get_pipeline_evidence':
            data={'workflow_configuration_in_selected_root':bool((self.metadata or {}).get('ci_cd_configs')),
                  'local_execution_status':'unavailable','hosted_execution_status':'unavailable','hosted_run_id':None,
                  'tests_passed_reported':None,'gate_status_reported':None,'historical_not_current':True}
            if self.scope.pipeline_report:
                raw=json.loads(self.scope.pipeline_report.read_text())
                matches=[r for r in raw.get('source_reports',[]) if r.get('project_id')==self.scope.project_id]
                if matches and isinstance(raw.get('tests',{}).get('passed'),bool) and raw.get('gate',{}).get('status') in ('passed','blocked'):
                    data.update(local_execution_status='imported_local_report_not_reexecuted',tests_passed_reported=raw['tests']['passed'],gate_status_reported=raw['gate']['status'])
            reference=hashlib.sha256(self.scope.pipeline_report.read_bytes()).hexdigest() if self.scope.pipeline_report else None
            return self.reply([self.registry.add('pipeline_evidence','selected_local_report',data,source_reference=reference)])
        raise ValueError('unsupported_tool_or_arguments')

    def coverage(self):
        required=set()
        metadata=self.metadata or {}
        if self.scope.objective in ('full','security'):
            required.add('scan_security:secret')
            if set(metadata.get('languages',[])) & {'Python','JavaScript','TypeScript','C','C++','C/C++'}:required.add('scan_security:sast')
            # Conservative dependency coverage also covers lockfile-only projects.
            required.add('scan_security:dependency')
            if any(c['type']=='Dockerfile' for c in metadata.get('deployment_configs',[])):required.add('scan_security:configuration')
        if self.scope.objective in ('full','operations') and self.scope.container_id:
            if 'observe_runtime' not in self.completed:required.update(('inspect_runtime','check_health','get_metrics','get_logs'))
            if self.scope.objective=='full':required.add('scan_image')
        if self.scope.pipeline_report:required.add('get_pipeline_evidence')
        return {'required_checks':sorted(required),'completed_checks':sorted(self.completed),'missing_checks':sorted(required-self.completed),
                'failed_checks':sorted(self.failed),'incomplete_evidence':any(
                    r['kind']=='scan_summary' and (r['data'] or {}).get('coverage_incomplete') for r in self.registry.records.values()) or metadata.get('status') not in (None,'complete'), 'runtime_coverage':'bound_target' if self.scope.container_id else 'unavailable_no_authorized_runtime',
                'registry_omitted':self.registry.omitted,'total_retained_evidence':len(self.registry.records),
                'truncated_model_pages':any(c.get('has_more') for c in self.cache.values())}
