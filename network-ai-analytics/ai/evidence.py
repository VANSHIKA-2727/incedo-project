"""Validate source associations and select bounded, anonymized reporting facts."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
from backend import analytics as a, anomaly_detection as d, preprocessing as p

LEVELS = {'low':0,'medium':1,'high':2,'critical':3}
EVENT_STATUSES = {'recovered','ongoing_at_end_of_observation','continuity_unknown'}
AVAILABILITY = {'available','partially_available','unavailable','insufficient_data','unsupported'}
ASSESSMENTS = ('no_anomalies_detected_within_evaluated_scope','unusual_behaviour_observed','performance_concerns_observed','configured_critical_condition_observed','insufficient_measurement_coverage')

@dataclass(frozen=True)
class EvidenceConfig:
    max_facts: int = 48
    max_events: int = 5
    max_bytes: int = 16000
    def validate(self):
        for name,lo,hi in (('max_facts',8,200),('max_events',0,20),('max_bytes',4000,48000)):
            value=getattr(self,name)
            if type(value) is not int or not lo<=value<=hi:raise p.ValidationError('Invalid evidence limit: '+name)


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def load_json(path):
    try:return a.read_json(path)
    except RecursionError:raise p.ValidationError('Excessively nested report JSON') from None


def require(condition,message):
    if not condition:raise p.ValidationError(message)


def finite_tree(value):
    if isinstance(value,float):require(math.isfinite(value),'Nonfinite report value')
    elif isinstance(value,dict):
        for v in value.values():finite_tree(v)
    elif isinstance(value,list):
        for v in value:finite_tree(v)


def scope_key(scope,host=False):
    require(isinstance(scope,dict),'Malformed monitoring scope')
    keys=a.SCOPE[:3] if host else a.SCOPE
    require(all(isinstance(scope.get(k),str) and p.TOKEN.fullmatch(scope[k]) for k in keys),'Invalid scope identity')
    require(scope.get('data_source') in ('live','historical','synthetic'),'Invalid data source')
    return tuple(scope[k] for k in keys)


def load_source_reports(analytics_path, anomaly_path=None, quality_path=None, metadata_path=None):
    analytical=load_json(analytics_path);anomaly=load_json(anomaly_path) if anomaly_path else None
    quality=load_json(quality_path) if quality_path else analytical.get('quality')
    metadata=load_json(metadata_path) if metadata_path else None
    sources={'analytics':analytical,'anomaly':anomaly,'quality':quality}
    for report in sources.values():
        if report is not None:finite_tree(report)
    require(analytical.get('schema_version')=='analytics-1.0','Expected Phase 3 analytics-1.0 report')
    require(bool(re.fullmatch(r'dataset_[a-f0-9]{64}',str(analytical.get('dataset_id','')))),'Invalid dataset identifier')
    for key in ('processing_id','analytics_id'):
        require(bool(re.fullmatch('[a-f0-9]{32}',str(analytical.get(key,'')))),'Invalid analytics identity')
    require(bool(re.fullmatch('[a-f0-9]{64}',str(analytical.get('processed_sha256','')))),'Missing processed source fingerprint')
    require(analytical.get('status') in ('completed','completed_with_limitations','partial','failed'),'Invalid analytics status')
    require(type(analytical.get('input_measurement_count')) is int and analytical['input_measurement_count']>0,'Invalid analytics row count')
    try:
        require(isinstance(analytical['network_analytics'],list) and bool(analytical['network_analytics']),'Missing network analytics')
        scopes={scope_key(s['scope']) for s in analytical['network_analytics']}
        require(len(scopes)==len(analytical['network_analytics']),'Duplicate analytics scope')
        host_scopes={scope_key(s['scope'],True) for s in analytical['host_analytics']}
        require(host_scopes=={s[:3] for s in scopes},'Mismatched host analytics scope')
        for entry in (*analytical['network_analytics'],*analytical['host_analytics']):
            for metric,summary in entry['metrics'].items():
                require(metric in a.METRICS and summary['unit']==a.UNITS[metric],'Invalid analytical metric or unit')
                require(summary['availability'] in AVAILABILITY,'Invalid metric availability')
                stats=summary['statistics'];require(type(stats['count']) is int and 0<=stats['count']<=analytical['input_measurement_count'],'Invalid statistic sample count')
                require(all(stats.get(k) is None or (type(stats[k]) in (int,float) and math.isfinite(stats[k])) for k in ('minimum','maximum','mean','median','p95','p99')),'Invalid numeric analytical statistic')
                if stats['count']==0:require(all(stats.get(k) is None for k in ('minimum','maximum','mean','median','p95','p99')),'Unavailable metric has numerical statistics')
            if 'time_range' in entry:require(len(entry['time_range'])==2 and all(p.parse_timestamp(x) is not None for x in entry['time_range']),'Invalid analytic time range')
        analytical_ids=set()
        for e in analytical['evidence']:
            ident=e['evidence_id']
            require(bool(re.fullmatch('ev_[a-f0-9]{20}',ident)) and ident not in analytical_ids,'Invalid/duplicate analytical evidence identifier')
            require(e['dataset_id']==analytical['dataset_id'] and e['processing_id']==analytical['processing_id'],'Unrelated analytical evidence')
            require(e['source_reference']['processed_sha256']==analytical['processed_sha256'],'Unrelated analytical evidence fingerprint')
            require(scope_key(e['scope'],True) in host_scopes,'Unrelated analytical evidence scope');analytical_ids.add(ident)
        if quality is not None:
            require(all(quality.get(k) is None or (type(quality[k]) in (int,float) and math.isfinite(quality[k]) and quality[k]>=0) for k in ('source_session_duration_seconds','source_sampling_interval_seconds')),'Invalid monitoring timing')
            require(quality.get('schema_version')=='quality-1.0','Invalid quality schema')
            require(all(quality.get(k)==analytical[k] for k in ('dataset_id','processing_id')),'Quality dataset/processing mismatch')
            require(quality.get('processed_csv_sha256')==analytical['processed_sha256'],'Quality source fingerprint mismatch')
            require(quality.get('output_rows')==analytical['input_measurement_count'],'Quality row count mismatch')
            require({scope_key(s) for s in quality['scopes']}==scopes,'Quality scope mismatch')
            if analytical.get('quality') is not None:require(digest(quality)==digest(analytical['quality']),'Quality content differs from associated analytics')
        events=[]
        if anomaly is not None:
            require(anomaly.get('schema_version')==d.VERSION,'Expected Phase 4 anomalies-1.0 report')
            require(all(anomaly.get(k)==analytical[k] for k in ('dataset_id','processing_id','analytics_id','processed_sha256')),'Anomaly/analytics association mismatch')
            require(bool(re.fullmatch('[a-f0-9]{32}',str(anomaly.get('detection_id','')))),'Invalid anomaly detection identifier')
            require(anomaly.get('status') in ('completed','completed_with_limitations','partial','failed'),'Invalid detection status')
            require({scope_key(s) for s in anomaly['monitoring_scopes']}==scopes,'Anomaly scope mismatch')
            events=anomaly['events'];require(isinstance(events,list),'Invalid anomaly events')
            ids=set();evidence_ids={e['evidence_id'] for e in anomaly['evidence']}
            require(len(evidence_ids)==len(anomaly['evidence']),'Duplicate anomaly evidence identifiers')
            for event in events:
                require(bool(re.fullmatch('event_[a-f0-9]{24}',event['event_id'])) and event['event_id'] not in ids,'Invalid/duplicate event identifier');ids.add(event['event_id'])
                require(scope_key(event['scope'],True) in host_scopes,'Unrelated anomaly host scope')
                if event['scope'].get('scope_type')!='host':require(scope_key(event['scope']) in scopes,'Unrelated anomaly interface scope')
                require(event['metric'] in d.METRICS and event['unit']==a.UNITS[event['metric']],'Invalid anomaly metric/unit')
                require(event['severity'] in LEVELS and event['status'] in EVENT_STATUSES,'Invalid event severity/status')
                require(event.get('classification') in ('point_anomaly','sustained_anomaly') and type(event.get('sustained')) is bool,'Invalid event classification')
                require(event.get('category') in ('unusual_traffic_behaviour','host_resource_observation','interface_event_activity','probe_observation','capacity_utilization'),'Invalid anomaly category')
                require(all(type(event.get(k)) in (int,float) and math.isfinite(event[k]) and event[k]>=0 for k in ('minimum_observed_value','maximum_observed_value','observed_abnormal_duration_seconds')),'Invalid numerical event magnitude')
                require(type(event['abnormal_observations']) is int and event['abnormal_observations']>0,'Invalid anomaly observation count')
                require(all(p.parse_timestamp(event[k]) is not None for k in ('start_timestamp_utc','last_abnormal_timestamp_utc')),'Invalid event timestamp')
                require(p.parse_timestamp(event['start_timestamp_utc'])<=p.parse_timestamp(event['last_abnormal_timestamp_utc']),'Reversed event time range')
                recovery=event.get('recovery_timestamp_utc')
                require((event['status']=='recovered' and p.parse_timestamp(recovery) is not None and p.parse_timestamp(recovery)>=p.parse_timestamp(event['last_abnormal_timestamp_utc'])) or (event['status']!='recovered' and recovery is None),'Unsupported recovery status')
                require(set(event['evidence_ids'])<=evidence_ids and len(event['evidence_ids'])==event['abnormal_observations'],'Incomplete event evidence')
            evidence_index={e['evidence_id']:e for e in anomaly['evidence']}
            for event in events:
                supporting=[evidence_index[ident] for ident in event['evidence_ids']]
                require(all(e['event_id']==event['event_id'] and e['metric']==event['metric'] and e['unit']==event['unit'] and e['severity']==event['severity'] and e['scope']==event['scope'] for e in supporting),'Event and supporting evidence disagree')
                require(min(e['observed_value'] for e in supporting)==event['minimum_observed_value'] and max(e['observed_value'] for e in supporting)==event['maximum_observed_value'],'Event magnitude differs from supporting observations')
            for e in anomaly['evidence']:
                require(bool(re.fullmatch('ae_[a-f0-9]{24}',e['evidence_id'])) and e['event_id'] in ids,'Invalid anomaly evidence association')
                require(e['dataset_id']==analytical['dataset_id'] and e['processing_id']==analytical['processing_id'],'Unrelated anomaly evidence')
                require(e['source_reference']['processed_sha256']==analytical['processed_sha256'],'Unrelated anomaly source fingerprint')
                require(set(e['analytics_evidence_ids'])<=analytical_ids,'Invented analytical evidence reference')
            require(anomaly['summary']['total_events']==len(events),'Anomaly total count mismatch')
            require(anomaly['summary']['by_severity']==dict(Counter(e['severity'] for e in events)),'Anomaly severity count mismatch')
            require(anomaly['summary']['by_category']==dict(Counter(e['category'] for e in events)),'Anomaly category count mismatch')
            if quality is not None and anomaly.get('data_quality'):
                require(all(anomaly['data_quality'].get(k)==quality.get(k) for k in ('dataset_id','processing_id','status','output_rows','rejected_rows')),'Anomaly quality association mismatch')
        if metadata is not None:
            require(quality is not None and hashlib.sha256(Path(metadata_path).read_bytes()).hexdigest()==quality.get('metadata_sha256'),'Metadata fingerprint mismatch')
            require(all(s[1:]==(metadata.get('data_source'),metadata.get('session_id'),metadata.get('interface_name')) for s in scopes),'Metadata scope mismatch')
    except (KeyError,TypeError,RecursionError) as error:
        raise p.ValidationError('Incomplete or malformed source report structure') from None
    fingerprints={name:hashlib.sha256(Path(path).read_bytes()).hexdigest() for name,path in (('analytics',analytics_path),('anomaly',anomaly_path),('quality',quality_path),('metadata',metadata_path)) if path}
    return {**sources,'source_fingerprints':fingerprints,'dataset_id':analytical['dataset_id'],'processing_id':analytical['processing_id'],'analytics_id':analytical['analytics_id'],'detection_id':anomaly['detection_id'] if anomaly else None}


def prepare_evidence(sources, config=None):
    """Only allowlisted identifiers, enums, timestamps and scalar measurements leave locally."""
    config=config or EvidenceConfig();config.validate();analytical=sources['analytics'];anomaly=sources['anomaly'];quality=sources['quality']
    facts=[];scopes={}; local_provenance={};limitations=[]
    def scope_alias(scope):
        # Original aliases/addresses/paths are never inserted in the provider payload.
        key=json.dumps(scope,sort_keys=True)
        if key not in scopes:scopes[key]='scope_'+str(len(scopes)+1).zfill(3)
        return scopes[key]
    def fact(source,pointer,scope,metric,statistic,value,unit,source_id=None,count=None,coverage=None):
        if value is not None:
            require(type(value) in (str,int,float,bool),'Only scalar evidence values are supported')
            if type(value) is str:require(unit=='classification' and value in ('increasing','decreasing','approximately_stable','insufficient_data'),'Unapproved evidence string')
            else:require(type(value) in (int,float) and math.isfinite(value),'Invalid numerical evidence')
        require(isinstance(unit,str) and unit in ('Mbps','packets/s','events/s','ms','%','bytes','events','packets','seconds','observations','attempts','coefficient','classification'),'Invalid evidence unit')
        require(count is None or (type(count) is int and count>=0),'Invalid evidence sample count')
        require(coverage is None or (type(coverage) in (int,float) and math.isfinite(coverage) and 0<=coverage<=100),'Invalid evidence coverage')
        ident='fact_'+digest([sources['dataset_id'],source,pointer])[:24]
        item={'evidence_id':ident,'scope':scope_alias(scope),'metric':metric,'statistic':statistic,'value':value,'unit':unit}
        if count is not None:item['sample_count']=count
        if coverage is not None:item['coverage_percent']=coverage
        facts.append(item);local_provenance[ident]={'source_report':source,'source_pointer':pointer,'source_evidence_id':source_id,'dataset_id':sources['dataset_id'],'processing_id':sources['processing_id']}
    events=anomaly['events'] if anomaly else None
    ordered=sorted(events or [],key=lambda e:(-LEVELS[e['severity']],not e['sustained'],e['start_timestamp_utc'],e['event_id']))
    selected=ordered[:config.max_events]
    safe_events=[]
    for event in selected:
        index=events.index(event);pointer=f'/events/{index}'
        safe={'event_id':event['event_id'],'scope':scope_alias(event['scope']),'metric':event['metric'],'unit':event['unit'],'severity':event['severity'],'classification':event['classification'],'status':event['status'],
              'start_timestamp_utc':event['start_timestamp_utc'],'last_abnormal_timestamp_utc':event['last_abnormal_timestamp_utc'],'recovery_timestamp_utc':event['recovery_timestamp_utc'],
              'minimum_observed_value':event['minimum_observed_value'],'maximum_observed_value':event['maximum_observed_value'],'observed_abnormal_duration_seconds':event['observed_abnormal_duration_seconds'],'abnormal_observations':event['abnormal_observations'],'evidence_ids':[]}
        for field,unit in (('maximum_observed_value',event['unit']),('observed_abnormal_duration_seconds','seconds'),('abnormal_observations','observations')):
            fact('anomaly',pointer+'/'+field,event['scope'],event['metric'],field,event[field],unit,event['evidence_ids'][0]);safe['evidence_ids'].append(facts[-1]['evidence_id'])
        support=next(e for e in anomaly['evidence'] if e['evidence_id']==event['evidence_ids'][0])
        safe['detection_methods']=[method for method in event['detection_methods'] if method in ('threshold','rolling_z_score','constant_baseline_absolute_deviation')]
        for hit in support['detections']:
            require(hit.get('method') in ('threshold','rolling_z_score','constant_baseline_absolute_deviation'),'Invalid source detection method')
            if hit['method']=='threshold':require(type(hit.get('threshold')) in (int,float) and math.isfinite(hit['threshold']) and hit.get('direction') in ('upper','lower') and hit.get('level') in ('warning','critical'),'Invalid threshold evidence')
        safe['thresholds']=[{'value':hit['threshold'],'direction':hit['direction'],'level':hit['level']} for hit in support['detections'] if hit['method']=='threshold']
        baseline=support.get('baseline')
        if baseline:require(all(baseline.get(k) is None or (type(baseline[k]) in (int,float) and math.isfinite(baseline[k])) for k in ('baseline_mean','baseline_standard_deviation','baseline_count','z_score')),'Invalid numerical baseline')
        safe['baseline']={k:baseline.get(k) for k in ('baseline_mean','baseline_standard_deviation','baseline_count','z_score')} if baseline else None
        safe_events.append(safe)
    for index,entry in enumerate(analytical['network_analytics']):
        scope=entry['scope'];prefix=f'/network_analytics/{index}'
        for metric in a.RATES:
            summary=entry['metrics'].get(metric)
            if not summary:continue
            parent=next((e['evidence_id'] for e in analytical['evidence'] if e.get('scope')==scope and e.get('metric')==metric),None)
            for statistic in ('mean','maximum'):
                fact('analytics',prefix+'/metrics/'+metric+'/statistics/'+statistic,scope,metric,statistic,summary['statistics'].get(statistic),summary['unit'],parent,summary['statistics']['count'],summary['coverage'].get('valid_observation_percent'))
            if metric.endswith('throughput_mbps'):fact('analytics',prefix+'/metrics/'+metric+'/time_weighted_mean',scope,metric,'time_weighted_mean',summary['time_weighted_mean'],summary['unit'],parent)
        totals=entry['observed_totals']
        for metric in ('rx_bytes_delta','tx_bytes_delta','rx_packets_delta','tx_packets_delta','rx_errors_delta','tx_errors_delta','rx_drops_delta','tx_drops_delta'):
            fact('analytics',prefix+'/observed_totals/'+metric+'/total',scope,metric,'observed_total',totals[metric]['total'],totals[metric]['unit'])
        for pi,probe in enumerate(entry.get('probes',[])):
            # Scope distinguishes measurement type/target, but neither raw target nor provider-unsafe names are transmitted.
            ps={**scope,'measurement_type':probe['measurement_type'],'probe_target':probe['target_scope']}
            for field in ('mean','median','p95','p99'):
                fact('analytics',prefix+f'/probes/{pi}/latency/statistics/'+field,ps,'probe_rtt_ms',field,probe['latency']['statistics'][field],'ms',count=probe['latency']['statistics']['count'])
            for field,unit in (('overall_loss_percent','%'),('valid_attempts','attempts')):
                fact('analytics',prefix+f'/probes/{pi}/counts/'+field,ps,'probe_loss_percent',field,probe['counts'][field],unit)
        for ci,capacity in enumerate(entry.get('capacities',[])):
            cs={**scope,'capacity_mbps':capacity['capacity_mbps'],'capacity_source':capacity['source'],'capacity_scope':capacity['interpretation']}
            fact('analytics',prefix+f'/capacities/{ci}/capacity_mbps',cs,'capacity_mbps','configured_capacity',capacity['capacity_mbps'],'Mbps')
            for metric in a.UTIL:
                fact('analytics',prefix+f'/capacities/{ci}/metrics/{metric}/statistics/maximum',cs,metric,'maximum',capacity['metrics'][metric]['statistics']['maximum'],'%')
        for metric in ('rx_throughput_mbps','tx_throughput_mbps'):
            summary=entry['metrics'][metric]
            fact('analytics',prefix+'/metrics/'+metric+'/trend/classification',scope,metric,'trend',summary['trend']['classification'],'classification')
        for ci,corr in enumerate(entry.get('correlations',[])):
            fact('analytics',prefix+f'/correlations/{ci}/coefficient',scope,'relationship','pearson_coefficient',corr['coefficient'],'coefficient',count=corr['paired_count'])
    for index,entry in enumerate(analytical['host_analytics']):
        for metric in ('cpu_percent','memory_percent','storage_percent'):
            summary=entry['metrics'][metric]
            for field in ('mean','maximum'):
                fact('analytics',f'/host_analytics/{index}/metrics/{metric}/statistics/{field}',entry['scope'],metric,field,summary['statistics'][field],'%',count=summary['statistics']['count'])
    # Prioritize selected events, throughput, host resources, latency/loss, then remaining supported metrics.
    def priority(item):
        if local_provenance[item['evidence_id']]['source_report']=='anomaly':return 0
        if 'throughput' in item['metric']:return 1
        if item['metric'] in ('cpu_percent','memory_percent','storage_percent','probe_rtt_ms','probe_loss_percent'):return 2
        if item['statistic']=='observed_total':return 3
        return 4
    facts.sort(key=priority);total_facts=len(facts);facts=facts[:config.max_facts]
    if anomaly is None:assessment='insufficient_measurement_coverage'
    elif anomaly['status']=='failed' or not any(c['coverage'].get('threshold_evaluated',0)+c['coverage'].get('statistical_evaluated',0) for c in anomaly['detection_coverage']):assessment='insufficient_measurement_coverage'
    elif any(e['severity']=='critical' for e in events):assessment='configured_critical_condition_observed'
    elif any(e['severity']=='high' and e['category']!='unusual_traffic_behaviour' for e in events):assessment='performance_concerns_observed'
    elif events:assessment='unusual_behaviour_observed'
    else:assessment='no_anomalies_detected_within_evaluated_scope'
    limitations=['Local host/interface observations do not establish telecom operator or external infrastructure performance.','Demonstration thresholds are not universal standards or service agreements.','Correlation and temporal overlap do not prove cause.','Observed samples do not establish continuous service downtime or affected users.','Small-sample percentiles and statistical baselines have limited coverage.']
    if quality is None:limitations.append('Source data-quality report is unavailable.')
    else:
        if quality.get('source_session_duration_seconds') is not None and quality['source_session_duration_seconds']<300:limitations.append('Monitoring period is short; it is not a long-term operational baseline.')
        for field,text in (('unsupported_metrics','Unsupported measurements are excluded; unavailable transmit drops are not zero drops.'),('missing_measurements_by_field','Missing measurements remain unavailable and were not filled with zeros.'),('counter_discontinuities_by_counter','Counter discontinuities limit affected intervals.'),('sampling_gaps','Sampling gaps prevent complete continuous coverage.'),('invalid_measurements_by_field','Invalid values are excluded from affected calculations.')):
            if quality.get(field):limitations.append(text)
    if anomaly and any(c['coverage'].get('baseline_availability',{}).get('insufficient_baseline') for c in anomaly['detection_coverage']):limitations.append('Some observations lacked a sufficient past statistical baseline.')
    if anomaly and any(c['metric'].startswith('probe_') and not c['coverage'].get('valid_observations') for c in anomaly['detection_coverage']):limitations.append('Probe latency/loss detection is unavailable for one or more scopes; this is not healthy probe performance.')
    if anomaly and any(c['metric'] in a.UTIL and not c['coverage'].get('valid_observations') for c in anomaly['detection_coverage']):limitations.append('Bandwidth utilization could not be assessed without a compatible capacity basis.')
    labels=sorted({s['scope']['data_source'] for s in analytical['network_analytics']})
    if 'synthetic' in labels:limitations.append('Synthetic measurements are controlled fixtures, not actual network performance.')
    limitations.append('No independently established live ground truth or external infrastructure measurements were supplied.')
    context={'data_sources':labels,'measurement_count':analytical['input_measurement_count'],'scope_count':len(analytical['network_analytics']),
             'monitoring_period':[min(s['time_range'][0] for s in analytical['network_analytics']),max(s['time_range'][1] for s in analytical['network_analytics'])],
             'session_duration_seconds':quality.get('source_session_duration_seconds') if quality else None,'sampling_interval_seconds':quality.get('source_sampling_interval_seconds') if quality else None,
             'analytics_status':analytical['status'],'detection_status':anomaly['status'] if anomaly else 'not_supplied'}
    quality_summary=None
    if quality is not None:
        quality_summary={k:quality.get(k) for k in ('status','total_input_rows','output_rows','rejected_rows','invalid_timestamps','sampling_gaps')}
        require(quality_summary['status'] in ('completed','completed_with_warnings','partial','failed'),'Invalid quality status')
        require(all(type(value) is int and value>=0 for key,value in quality_summary.items() if key!='status'),'Invalid quality count')
        quality_summary['unsupported_metrics']=[metric for metric in quality.get('unsupported_metrics',[]) if metric in (*p.MEASUREMENTS,*p.DERIVED)]
        for key in ('counter_discontinuities_by_counter','missing_measurements_by_field','invalid_measurements_by_field'):
            values=quality.get(key,{})
            require(isinstance(values,dict) and all(type(v) is int and v>=0 for v in values.values()),'Invalid quality measurement count')
            quality_summary[key]={metric:value for metric,value in values.items() if metric in (*p.MEASUREMENTS,*p.DERIVED,'capacity_mbps','probe_attempts','probe_successes')}
    coverage_summary=None
    if anomaly:
        coverages=anomaly['detection_coverage']
        require(all(c.get('metric') in d.METRICS and isinstance(c.get('coverage'),dict) for c in coverages),'Malformed detection coverage')
        coverage_summary={'series_count':len(coverages),'threshold_evaluations':sum(c['coverage'].get('threshold_evaluated',0) for c in coverages),'statistical_evaluations':sum(c['coverage'].get('statistical_evaluated',0) for c in coverages),'unavailable_metrics':sorted({c['metric'] for c in coverages if c['coverage'].get('availability') in ('unavailable','insufficient_data')})}
    payload={'quality_summary':quality_summary,'detection_coverage':coverage_summary,'dataset_id':sources['dataset_id'],'assessment':assessment,'monitoring_context':context,'anomaly_summary':{'total_events':len(events) if events is not None else None,'events_by_severity':dict(Counter(e['severity'] for e in events)) if events is not None else None,'events_included':len(selected),'events_omitted':len(events)-len(selected) if events is not None else None},'events':safe_events,'facts':facts,'limitations':limitations,
             'selection':{'policy':'highest severity, sustained first, earliest event; then throughput/resources/probes and observed totals','facts_available':total_facts,'facts_included':len(facts),'facts_omitted':total_facts-len(facts)}}
    while len(json.dumps(payload,separators=(',',':'),allow_nan=False).encode())>config.max_bytes-512 and payload['facts']:
        payload['facts'].pop();payload['selection']['facts_included']-=1;payload['selection']['facts_omitted']+=1
    included={f['evidence_id'] for f in payload['facts']}
    # A selected event must retain its supporting scalar facts, otherwise shrink selected events explicitly.
    while payload['events'] and any(not set(event['evidence_ids'])<=included for event in payload['events']):
        payload['events'].pop();payload['anomaly_summary']['events_included']-=1;payload['anomaly_summary']['events_omitted']+=1
    require(len(json.dumps(payload,separators=(',',':'),allow_nan=False).encode())<=config.max_bytes,'Evidence context exceeds configured byte limit')
    if payload['selection']['facts_omitted'] or payload['anomaly_summary']['events_omitted']:payload['limitations'].append('Only a bounded selection was provided to the model; complete deterministic reports remain local.')
    payload['evidence_digest']=digest(payload)
    require(len(json.dumps(payload,separators=(',',':'),allow_nan=False).encode())<=config.max_bytes,'Evidence size limit exceeded')
    return {'payload':payload,'provenance':{key:value for key,value in local_provenance.items() if key in included},'source_fingerprints':sources['source_fingerprints']}
