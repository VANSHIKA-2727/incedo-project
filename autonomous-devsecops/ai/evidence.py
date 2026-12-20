"""Bounded investigation evidence, deadlines and provider-safe projections."""
import copy
from dataclasses import dataclass,field
from datetime import datetime,timezone
import hashlib
import json
import math
import os
import re
import signal
import threading
import time
from contextlib import contextmanager


def utc():return datetime.now(timezone.utc).isoformat()
def token(role,value):return role+'_'+hashlib.sha256(str(value).encode()).hexdigest()[:16]


@dataclass(frozen=True)
class AgentLimits:
    iterations:int=12
    tool_calls:int=20
    duration_seconds:int=300
    tool_timeout:int=field(default_factory=lambda:90 if os.getenv('SUITE_HOSTED')=='1' else 45)
    provider_timeout:int=30
    provider_retries:int=1
    page_size:int=3
    max_records:int=2000
    max_registry_bytes:int=1500000
    max_report_bytes:int=2000000
    log_lines:int=30

    def __post_init__(self):
        bounds={'iterations':(1,20),'tool_calls':(1,30),'duration_seconds':(5,600),'tool_timeout':(1,90),
                'provider_timeout':(1,60),'provider_retries':(0,1),'page_size':(1,5),'max_records':(10,3000),
                'max_registry_bytes':(10000,3000000),'max_report_bytes':(10000,5000000),'log_lines':(1,30)}
        for key,(low,high) in bounds.items():
            if type(getattr(self,key)) is not int or not low<=getattr(self,key)<=high:raise ValueError('Invalid agent limit')


class DeadlineExpired(KeyboardInterrupt):pass


@contextmanager
def deadline(seconds):
    """POSIX main-thread wall-clock cap. Backend process cleanup may add up to five seconds."""
    if threading.current_thread() is not threading.main_thread():raise ValueError('Run the bounded agent on the main thread')
    if seconds<=0:raise DeadlineExpired()
    previous=signal.getsignal(signal.SIGALRM);old_timer=signal.getitimer(signal.ITIMER_REAL)
    if old_timer[0]>0:raise ValueError('Nested process alarms are unsupported')
    flag={'expired':False}
    def expired(_signal,_frame):
        flag['expired']=True;raise DeadlineExpired()
    signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,seconds)
    try:yield flag
    finally:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)


def version_value(value):
    if value is None:return None
    return value if isinstance(value,str) and re.fullmatch(r'[0-9][0-9.+:_~-]{0,79}',value) else token('version',value)


def identifier(value,kind):
    if value is None:return None
    patterns={'vulnerability':r'(?:CVE-[0-9]{4}-[0-9]{4,10}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})',
              'rule':r'(?:python-sql-string-concat|javascript-dynamic-eval|c-cpp-unbounded-string-copy|c-cpp-unsafe-gets|devsecops-synthetic-token|DS-?[0-9]{4})'}
    return value if isinstance(value,str) and re.fullmatch(patterns[kind],value) else token(kind,value)


class Registry:
    def __init__(self,project_id,investigation_id,limits):
        self.project_id=project_id;self.investigation_id=investigation_id;self.limits=limits
        self.records={};self.display={};self.bytes=0;self.omitted=0

    def add(self,kind,source,data,*,status='completed',container_id=None,source_reference=None,display=None):
        record={'kind':kind,'source':source,'project_id':self.project_id,'target':'bound_runtime' if container_id else 'selected_project',
                'status':status,'data':copy.deepcopy(data)}
        encoded=json.dumps(record,sort_keys=True,allow_nan=False,separators=(',',':'))
        key='ev_'+hashlib.sha256((self.investigation_id+(source_reference or '')+encoded).encode()).hexdigest()[:32]
        if key in self.records:return key
        if len(encoded)>8000 or len(self.records)>=self.limits.max_records or self.bytes+len(encoded)>self.limits.max_registry_bytes:
            self.omitted+=1;return None
        record.update(evidence_id=key,collected_at=utc(),source_reference=source_reference)
        self.records[key]=record;self.display[key]=copy.deepcopy(display or {})
        self.bytes+=len(encoded)
        return key

    def get(self,key):
        if key not in self.records:raise ValueError('Unknown investigation evidence')
        return copy.deepcopy(self.records[key])

    def security(self,item,source,container_id=None):
        severity=item.get('severity') if item.get('severity') in ('critical','high','medium','low','unknown') else 'unknown'
        data={'category':item.get('category'),'severity':severity,
              'original_severity':item.get('original_severity') if item.get('original_severity') in ('ERROR','WARNING','INFO','CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN',None) else 'unknown',
              'rule_id':identifier(item.get('rule_id'),'rule'),'vulnerability_id':identifier(item.get('vulnerability_id'),'vulnerability'),
              'component_token':token('component',item.get('package_name') or item.get('file_path') or item.get('component_target') or source),
              'file_token':token('file',item.get('file_path')) if item.get('file_path') else None,
              'affected_version':version_value(item.get('affected_version')),'fixed_version':version_value(item.get('fixed_version')),
              'fixed_version_available':bool(item.get('fixed_version')),'start_line':item.get('start_line'),
              'scan_scope':item.get('scan_scope','source'),'scanner_reported_unverified':True}
        return self.add('security_finding',source,data,container_id=container_id,source_reference=item.get('finding_id'),
                        display={key:item.get(key) for key in ('file_path','package_name','affected_version','fixed_version','component_target')})

    def metadata(self,metadata):
        return self.add('project_metadata','inspect_project',{
            'languages':metadata['languages'],'frameworks':sorted({f['name'] for f in metadata['framework_indicators']}),
            'manifest_count':len(metadata['dependency_manifests']),'deployment_config_count':len(metadata['deployment_configs']),
            'workflow_config_count':len(metadata['ci_cd_configs']),'file_count':metadata['counts']['files_inspected'],
            'inspection_status':metadata['status']})

    def runtime(self,item,kind,container_id):
        source=item.get('source',kind);raw=item.get('data')
        if raw is None:return self.add(kind,source,None,status=item.get('collection_status','failed'),container_id=container_id,source_reference=item.get('evidence_id'))
        fields={'container_status':('running','status','exit_code','oom_killed','health_status','restart_count','memory_limit_bytes','cpu_limit','expected_running'),
                'http_health':('http_status','response_time_ms','available','ready','observed_status','checks'),
                'runtime_metrics':('cpu_percent','memory_usage_bytes','memory_limit_bytes','memory_percent','network_received_bytes','network_sent_bytes','block_read_bytes','block_written_bytes','process_count')}
        data={key:raw.get(key) for key in fields[kind]}
        return self.add(kind,source,data,status=item.get('collection_status','completed'),container_id=container_id,source_reference=item.get('evidence_id'))

    def logs(self,item,container_id):
        events=[]
        patterns=(('configuration_error required=APP_SERVICE_NAME','missing_service_configuration'),
                  ('database_initialization_error','database_initialization_error'),('database_health_error','database_health_error'),
                  ('application_database_error','application_database_error'),('application_error','application_error'),
                  ('health_check status=unhealthy','unhealthy_health_log'),('health_check status=healthy','healthy_health_log'),
                  ('configuration_valid','configuration_valid'),('database_initialized','database_initialized'),('application_startup','application_startup'))
        for row in (item.get('data') or [])[-self.limits.log_lines:]:
            message=row.get('message') or ''
            code=next((code for pattern,code in patterns if re.search(r'\b'+re.escape(pattern)+r'\s*$',message)), 'other_message_withheld')
            level=row.get('level') if row.get('level') in ('DEBUG','INFO','WARNING','ERROR','CRITICAL',None) else None
            events.append({'event':code,'level':level})
        return self.add('log_events','docker_logs',{'events':events,'message_text_withheld':True},
                        status=item.get('collection_status','failed'),container_id=container_id,source_reference=item.get('evidence_id'))

    def select(self,*,kind=None,severity=None,component=None,offset=0,limit=None):
        limit=limit or self.limits.page_size
        items=[record for record in self.records.values() if (kind is None or record['kind']==kind)
               and (severity is None or (record['data'] or {}).get('severity')==severity)
               and (component is None or (record['data'] or {}).get('component_token')==component)]
        page=items[offset:offset+limit]
        return {'total':len(items),'offset':offset,'returned':len(page),'has_more':offset+len(page)<len(items),
                'records':copy.deepcopy(page),'registry_omitted':self.omitted}
