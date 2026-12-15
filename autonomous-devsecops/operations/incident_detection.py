"""Deterministic symptoms only. No autonomous diagnosis or remediation."""
import hashlib
import math


def detect_incidents(samples,logs,*,cpu_threshold=40,memory_threshold=85,consecutive=3):
    # CPU threshold is on Docker's per-core percentage scale; demo default cap is 50%.
    if any(type(v) not in (int,float) or not math.isfinite(v) or v<=0 for v in (cpu_threshold,memory_threshold)):
        raise ValueError('Resource thresholds must be positive finite numbers')
    if type(consecutive) is not int or not 2<=consecutive<=20:raise ValueError('Require 2-20 consecutive samples')
    incidents=[]
    def add(code,severity,refs,message):
        refs=list(dict.fromkeys(refs))
        if any(i['code']==code for i in incidents):return
        key='incident_'+hashlib.sha256((code+'|'.join(refs)).encode()).hexdigest()[:32]
        incidents.append({'incident_id':key,'code':code,'severity':severity,'message':message,
                          'related_evidence_ids':refs,'verification_status':'observed_symptom_only','confirmed_root_cause':False})
    for sample in samples:
        state=sample['container'];data=state.get('data') or {}
        if data.get('running') is False and data.get('expected_running') is True:
            add('unexpected_container_stop','error',[state['evidence_id']],'Container is stopped while this project still expects it to run; cause is unknown.')
        if data.get('oom_killed') is True:add('oom_termination','error',[state['evidence_id']],'Docker reports an out-of-memory termination; no exhaustion test was performed.')
        if data.get('health_status')=='unhealthy':add('container_unhealthy','error',[state['evidence_id']],'Docker health check reports unhealthy.')
        if type(data.get('restart_count')) is int and data['restart_count']>0:
            add('restart_observed','warning',[state['evidence_id']],'Docker reports restart history for a demo configured without automatic restarts; cause is unknown.')
        health=sample['health'];http=health.get('data') or {};code=http.get('http_status')
        if type(code) is int and 500<=code<=599:add('application_http_5xx','error',[health['evidence_id']],'The authorized application endpoint returned HTTP 5xx.')
    for metric,threshold,code in (('cpu_percent',cpu_threshold,'sustained_cpu'),('memory_percent',memory_threshold,'sustained_memory')):
        streak=[]
        for sample in samples:
            item=sample['metrics'];value=(item.get('data') or {}).get(metric)
            if value is not None and value>=threshold:
                streak.append(item['evidence_id'])
                if len(streak)>=consecutive:add(code,'warning',streak,f'{metric} met the configured threshold in consecutive samples; this is not a confirmed cause.')
            else:streak=[]
    streak=[]
    for sample in samples:
        item=sample['health'];observed=(item.get('data') or {}).get('observed_status')
        if observed in ('unhealthy','unreachable','timeout','invalid_response'):
            streak.append(item['evidence_id'])
            if len(streak)>=consecutive:add('repeated_health_failures','error',streak,'Consecutive authorized health checks were not healthy; inspect the referenced response states.')
        else:streak=[]
    if logs.get('collection_status')=='completed' and any(row['level'] in ('ERROR','CRITICAL') for row in logs['data']):
        add('application_error_logs','warning',[logs['evidence_id']],'Application error-level log evidence was observed; inspect sanitized messages.')
    return incidents
