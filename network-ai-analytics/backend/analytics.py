"""Deterministic, bounded analytics over Phase 2 measurements; no health verdicts."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import uuid
from backend import preprocessing as prep
from backend.collector import HOST_FIELDS
from backend.monitoring_session import ROOT, safe_directory, exclusive_file

RATES = prep.DIRECT_NETWORK
UTIL = ('rx_bandwidth_utilization_percent', 'tx_bandwidth_utilization_percent')
METRICS = (*RATES, *UTIL, *HOST_FIELDS, 'probe_rtt_ms', 'probe_loss_percent')
NUMERIC = set((*prep.INTEGER_FIELDS, *prep.FLOAT_FIELDS, *prep.DERIVED, 'interval_seconds'))
INTEGERS = set((*prep.INTEGER_FIELDS, *prep.DELTA_FIELDS))
SCOPE = ('host_id', 'data_source', 'session_id', 'interface_name')
UNITS = {m: 'Mbps' if m.endswith('_mbps') else 'packets/s' if 'packets_per_second' in m else 'events/s' if 'per_second' in m else 'ms' if m == 'probe_rtt_ms' else 'bytes' if m.endswith('_bytes') else '%' for m in METRICS}
PAIRS = (('rx_throughput_mbps','probe_rtt_ms'), ('tx_throughput_mbps','probe_rtt_ms'),
         ('rx_packets_per_second','rx_errors_per_second'), ('cpu_percent','rx_throughput_mbps'),
         ('memory_percent','probe_rtt_ms'), ('probe_loss_percent','probe_rtt_ms'))

@dataclass(frozen=True)
class AnalyticsConfig:
    window_seconds: int = 30
    min_trend_samples: int = 3
    min_correlation_pairs: int = 5
    stable_relative_change: float = .05
    stable_absolute_change: float = .01
    max_window_records: int = 20000
    probe_target_alias: str | None = None
    def validate(self):
        if self.probe_target_alias is not None and not prep.TOKEN.fullmatch(self.probe_target_alias):raise prep.ValidationError('Use an opaque probe target alias')
        for name, lo, hi in (('window_seconds',1,86400),('min_trend_samples',3,1000),('min_correlation_pairs',3,1000),('max_window_records',1,100000)):
            if type(getattr(self,name)) is not int or not lo <= getattr(self,name) <= hi: raise prep.ValidationError('Invalid analytics setting: '+name)
        for name in ('stable_relative_change','stable_absolute_change'):
            v=getattr(self,name)
            if type(v) not in (int,float) or not math.isfinite(v) or v<0: raise prep.ValidationError('Invalid trend tolerance')


def finite(value):
    return type(value) in (int,float) and math.isfinite(value)


def read_json(path):
    _,_,text=prep.read_file(path,20*1024*1024,'.json')
    try:
        value=json.loads(text,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        if not isinstance(value,dict): raise ValueError()
        return value
    except (ValueError,TypeError): raise prep.ValidationError('Invalid JSON object') from None


def load_processed(path, quality_report=None, metadata_path=None):
    """Reuse bounded Phase 2 CSV ingestion, then enforce the processed contract."""
    loaded=prep.load_dataset(path)
    frame=loaded['frame']
    if tuple(frame.columns)!=prep.FIELDS or loaded['structural_issues']: raise prep.ValidationError('Expected complete Phase 2 processed schema')
    records=frame.to_dict('records'); identities=set(); kinds=set(); seen=set()
    for row in records:
        if row['schema_version']!=prep.VERSION: raise prep.ValidationError('Unsupported processed version')
        if any(not prep.TOKEN.fullmatch(row[k]) for k in SCOPE): raise prep.ValidationError('Invalid scope identity')
        if not re.fullmatch(r'[a-f0-9]{32}',row['processing_id']) or not re.fullmatch(r'dataset_[a-f0-9]{64}',row['dataset_id']): raise prep.ValidationError('Invalid dataset identity')
        identities.add((row['dataset_id'],row['processing_id']));kinds.add(row['dataset_kind'])
        if not re.fullmatch('[0-9]{1,12}',row['input_row_number']):raise prep.ValidationError('Invalid sample reference')
        if row['data_source'] not in ('live','historical','synthetic'): raise prep.ValidationError('Invalid source')
        stamp=prep.parse_timestamp(row['timestamp_utc'])
        if stamp is None: raise prep.ValidationError('Invalid processed timestamp')
        key=tuple(row[k] for k in SCOPE)+(stamp,)
        if key in seen: raise prep.ValidationError('Conflicting processed timestamps')
        seen.add(key)
        for field in NUMERIC:
            text=row.get(field,'')
            if not text: row[field]=None;continue
            try:
                if field in INTEGERS:
                    if not re.fullmatch('[0-9]{1,100}',text): raise ValueError()
                    value=int(text)
                else: value=float(text)
                if not finite(value) or value<0: raise ValueError()
                if field in prep.PERCENT_FIELDS and value>100: raise ValueError()
                row[field]=value
            except (ValueError,OverflowError): raise prep.ValidationError('Invalid processed numerical value: '+field) from None
        try:
            row['metric_status']=json.loads(row['metric_status'])
            if not isinstance(row['metric_status'],dict) or any(not isinstance(v,str) for v in row['metric_status'].values()):raise ValueError()
        except (ValueError,TypeError): raise prep.ValidationError('Invalid metric validity map') from None
        if row['dataset_kind']=='counters' and row.get('interval_status')=='ok' and not (row.get('interval_seconds') and row['interval_seconds']>0):raise prep.ValidationError('Valid interval requires a positive duration')
        for counter,(delta,rate,factor) in prep.DERIVATION.items():
            if row['dataset_kind']=='metrics' and row.get(delta) is not None:raise prep.ValidationError('Metric-only data cannot contain counter deltas')
            if row['dataset_kind']=='counters' and row.get(rate) is not None and row.get('metric_status',{}).get(rate)=='ok':
                if row.get(delta) is None or row.get('interval_status')!='ok' or not math.isclose(row[rate],row[delta]/row['interval_seconds']*factor,rel_tol=1e-9,abs_tol=1e-12):raise prep.ValidationError('Processed rate/delta/interval mismatch')
        row['_stamp']=stamp
    if len(identities)!=1 or len(kinds)!=1 or not kinds<={'counters','metrics'}: raise prep.ValidationError('Unrelated datasets cannot be combined')
    dataset,processing=next(iter(identities))
    candidate=ROOT/'reports'/f'processing_{processing}_data_quality.json'
    quality=read_json(quality_report) if quality_report else read_json(candidate) if candidate.is_file() else None
    if quality is not None:
        if any((quality.get('schema_version')!='quality-1.0',quality.get('dataset_id')!=dataset,quality.get('processing_id')!=processing,quality.get('processed_csv_sha256')!=loaded['sha256'],quality.get('output_rows')!=len(records))): raise prep.ValidationError('Quality report does not match processed dataset')
    metadata=read_json(metadata_path) if metadata_path else None
    if metadata is not None:
        if quality is None or hashlib.sha256(Path(metadata_path).read_bytes()).hexdigest()!=quality.get('metadata_sha256'): raise prep.ValidationError('Metadata association requires matching Phase 2 fingerprint')
        if any(row['session_id']!=metadata.get('session_id') or row['interface_name']!=metadata.get('interface_name') or row['data_source']!=metadata.get('data_source') for row in records):raise prep.ValidationError('Metadata scope mismatch')
    return {'rows':records,'dataset_id':dataset,'processing_id':processing,'processed_sha256':loaded['sha256'],'input_filename':Path(path).name,'quality':quality,'metadata':metadata}


def valid_value(row, metric):
    value=row.get(metric)
    if not finite(value) or row.get('metric_status',{}).get(metric) not in ('ok','calculated_from_counts'): return None
    if metric in (*RATES,*UTIL) and row['dataset_kind']=='counters' and row.get('interval_status')!='ok':return None
    if metric=='probe_rtt_ms' and (row.get('probe_status') not in ('ok','partial') or row.get('probe_rtt_relation')!='eq'):return None
    if metric=='probe_loss_percent' and row.get('probe_status') not in ('ok','partial','no_response'):return None
    return value


def descriptive_statistics(values):
    import numpy as np
    values=[v for v in values if finite(v)]
    result={'count':len(values),'minimum':None,'maximum':None,'mean':None,'median':None,'standard_deviation':None,'p25':None,'p75':None,'p95':None,'p99':None,'percentile_reliability':'insufficient' if not values else 'small_sample_exploratory' if len(values)<100 else 'observed_sample_only'}
    if not values:return result
    a=np.asarray(values,dtype=float)
    with np.errstate(all='ignore'):
        result.update(minimum=min(values),maximum=max(values),mean=float(np.mean(a)),median=float(np.median(a)),standard_deviation=float(np.std(a,ddof=1)) if len(a)>1 else None)
        result.update(zip(('p25','p75','p95','p99'),map(float,np.percentile(a,[25,75,95,99],method='linear'))))
    return {k:None if isinstance(v,float) and not math.isfinite(v) else v for k,v in result.items()}


def identify_peak(rows,metric):
    points=[r for r in rows if valid_value(r,metric) is not None]
    if not points:return None
    row=min(points,key=lambda r:(-valid_value(r,metric),r['_stamp'],int(r['input_row_number'])))
    duration=row.get('interval_seconds') if row['dataset_kind']=='counters' and metric in (*RATES,*UTIL) else None
    return {'metric':metric,'value':valid_value(row,metric),'unit':UNITS[metric],'timestamp_utc':row['timestamp_utc'],'interval_seconds':duration,'interval_start_utc':(row['_stamp']-timedelta(seconds=duration)).isoformat() if duration else None,'input_row_number':int(row['input_row_number']),'validity':'valid'}


def trend(rows,metric,config=None):
    import numpy as np
    config=config or AnalyticsConfig(); points=[(r,valid_value(r,metric)) for r in rows if valid_value(r,metric) is not None]
    base={'classification':'insufficient_data','slope_per_second':None,'predicted_change':None,'sample_count':len(points),'method':'ordinary least squares versus actual elapsed seconds; no forecasting'}
    if len(points)<config.min_trend_samples:return base
    times=[r.get('elapsed_seconds') for r,v in points]
    if not all(finite(t) for t in times):times=[(r['_stamp']-points[0][0]['_stamp']).total_seconds() for r,v in points]
    if any(b<=a for a,b in zip(times,times[1:])):return base
    x=np.asarray(times,dtype=float);x=x-x[0];y=np.asarray([v for r,v in points],dtype=float)
    with np.errstate(all='ignore'):
        xc=x-x.mean();slope=float(np.dot(xc,y-y.mean())/np.dot(xc,xc));change=slope*float(x[-1]);tolerance=max(config.stable_absolute_change,config.stable_relative_change*abs(float(y.mean())))
    if not finite(slope) or not finite(change):return base
    base.update(classification='approximately_stable' if abs(change)<=tolerance else 'increasing' if change>0 else 'decreasing',slope_per_second=slope,predicted_change=change,tolerance=tolerance,duration_seconds=float(x[-1]))
    return base


def correlate(rows,left,right,config=None):
    import numpy as np
    config=config or AnalyticsConfig();pairs=[]
    for r in rows:
        a,b=valid_value(r,left),valid_value(r,right)
        # No nearest-neighbour matching: probe and counter/host timestamps must agree exactly.
        if 'probe_' in left+right and r.get('probe_timestamp_utc') and prep.parse_timestamp(r['probe_timestamp_utc'])!=r['_stamp']:continue
        if a is not None and b is not None:pairs.append((a,b))
    result={'metrics':[left,right],'paired_count':len(pairs),'coefficient':None,'availability':'insufficient_data','method':'Pearson, exact row/time alignment','limitation':'Exploratory association; no significance or causation claim'}
    if len(pairs)<config.min_correlation_pairs:return result
    a,b=np.asarray(pairs,dtype=float).T
    if np.ptp(a)==0 or np.ptp(b)==0:result['availability']='constant_metric';return result
    with np.errstate(all='ignore'):value=float(np.corrcoef(a,b)[0,1])
    if finite(value):result.update(coefficient=max(-1.,min(1.,value)),availability='available',evidence_strength='small_sample_exploratory' if len(pairs)<30 else 'observed_sample_only')
    return result


def metric_summary(rows,metric,config):
    eligible=[r for r in rows if not (r['dataset_kind']=='counters' and metric in (*RATES,*UTIL) and r.get('interval_status')=='first_sample')]
    values=[valid_value(r,metric) for r in eligible];good=[(r,v) for r,v in zip(eligible,values) if v is not None]
    states=[r.get('metric_status',{}).get(metric,'missing') for r,v in zip(eligible,values) if v is None]
    unsupported=bool(eligible) and all(s=='unsupported' for s in states) and not good
    invalid=sum(s not in ('missing','unsupported','warmup','first_sample','capacity_unavailable','throughput_unavailable') for s in states)
    coverage={'eligible_observations':len(eligible),'valid_observations':len(good),'missing_observations':len(states)-invalid,'invalid_observations':invalid,'valid_observation_percent':len(good)/len(eligible)*100 if eligible else None,'eligible_interval_seconds':sum(r.get('interval_seconds') or 0 for r in eligible) if metric in (*RATES,*UTIL) and eligible and eligible[0]['dataset_kind']=='counters' else None}
    duration=sum(r['interval_seconds'] for r,v in good if r['dataset_kind']=='counters' and metric in (*RATES,*UTIL) and r.get('interval_status')=='ok' and r.get('interval_seconds'))
    result={'unit':UNITS[metric],'availability':'unsupported' if unsupported else 'unavailable' if not good else 'insufficient_data' if len(good)==1 else 'partially_available' if len(good)<len(eligible) else 'available','coverage':coverage,'statistics':descriptive_statistics([v for r,v in good]),'valid_interval_seconds':duration if metric in (*RATES,*UTIL) else None,'time_weighted_mean':None,'averaging_method':'arithmetic sample mean; historical rates have unspecified interval semantics','peak':identify_peak(rows,metric),'trend':trend(rows,metric,config)}
    if duration>0:
        result['time_weighted_mean']=math.fsum(v*(r['interval_seconds']/duration) for r,v in good if r.get('interval_status')=='ok')
        result['averaging_method']='sum(valid rate * actual interval) / same valid interval duration'
    return result


def observed_totals(rows):
    result={}
    for counter,(delta,rate,factor) in prep.DERIVATION.items():
        good=[r for r in rows if r['dataset_kind']=='counters' and r.get('interval_status')=='ok' and type(r.get(delta)) is int and r.get('metric_status',{}).get(delta)=='ok']
        result[delta]={'total':sum(r[delta] for r in good) if good else None,'unit':'bytes' if 'bytes' in delta else 'packets' if 'packets' in delta else 'events','valid_intervals':len(good),'valid_interval_seconds':sum(r['interval_seconds'] for r in good),'nonzero_intervals':sum(r[delta]>0 for r in good)}
    for direction in ('rx','tx'):
        value=result[direction+'_bytes_delta']['total'];result[direction+'_decimal_MB']=value/1e6 if value is not None else None;result[direction+'_decimal_GB']=value/1e9 if value is not None else None
    rx,tx=(result[d+'_bytes_delta']['total'] for d in ('rx','tx'))
    # Bidirectional total is only comparable on common valid intervals.
    common=[r for r in rows if r.get('interval_status')=='ok' and all(type(r.get(d+'_bytes_delta')) is int and r.get('metric_status',{}).get(d+'_bytes_delta')=='ok' for d in ('rx','tx')) and r['dataset_kind']=='counters']
    result['bidirectional_bytes_common_intervals']=sum(r['rx_bytes_delta']+r['tx_bytes_delta'] for r in common) if common else None
    result['bidirectional_valid_interval_seconds']=sum(r['interval_seconds'] for r in common)
    result['limitation']='Observed valid intervals only; missing intervals and collection tail are not zero traffic. No exact traffic totals for metric-only input.'
    return result


def probe_summary(rows):
    good=[r for r in rows if r.get('probe_type')=='icmp_rtt' and r.get('probe_status') in ('ok','partial','no_response') and r.get('probe_loss_basis')=='counts' and type(r.get('probe_attempts')) is int and type(r.get('probe_successes')) is int and 0<=r['probe_successes']<=r['probe_attempts'] and r['probe_attempts']>0]
    attempts=sum(r['probe_attempts'] for r in good);successes=sum(r['probe_successes'] for r in good)
    differences=[]
    for a,b in zip(rows,rows[1:]):
        x,y=valid_value(a,'probe_rtt_ms'),valid_value(b,'probe_rtt_ms')
        if x is not None and y is not None and b.get('interval_status')=='ok' and (a.get('_scope_order') is None or b.get('_scope_order')==a['_scope_order']+1):differences.append(abs(y-x))
    return {'valid_attempts':attempts if good else None,'successful_responses':successes if good else None,'unanswered_probes':attempts-successes if good else None,'overall_loss_percent':(attempts-successes)/attempts*100 if attempts else None,'valid_count_observations':len(good),'rtt_variation_ms':math.fsum(differences)/len(differences) if differences else None,'rtt_variation_pairs':len(differences),'limitation':'RTT variation is consecutive comparable RTT difference, not standardized jitter. Unanswered ICMP probes do not prove application packet loss. Censored RTT bounds excluded.'}


def aggregate_windows(rows,metric,config):
    buckets=defaultdict(list); eligible_counts=defaultdict(int); origin=min(r['_stamp'] for r in rows)
    # End-stamped attribution: whole intervals remain in their ending window; no invented sub-interval traffic.
    for r in rows:
        v=valid_value(r,metric)
        seconds=(r['_stamp']-origin).total_seconds();index=max(0,math.ceil(seconds/config.window_seconds)-1) if r['dataset_kind']=='counters' and metric in (*RATES,*UTIL) else int(seconds//config.window_seconds)
        eligible_counts[index]+=1
        if v is not None:buckets[index].append((r,v))
        if len(buckets)>config.max_window_records:raise prep.ValidationError('Window output limit exceeded')
    output=[]
    for index,points in sorted(buckets.items()):
        duration=sum(r['interval_seconds'] for r,v in points if r['dataset_kind']=='counters' and metric in (*RATES,*UTIL) and r.get('interval_status')=='ok' and r.get('interval_seconds'))
        mean=math.fsum(v*(r['interval_seconds']/duration) for r,v in points) if duration else math.fsum(v/len(points) for r,v in points)
        start=origin+timedelta(seconds=index*config.window_seconds)
        output.append({'metric':metric,'unit':UNITS[metric],'window_start_utc':start.isoformat(),'window_end_utc':(start+timedelta(seconds=config.window_seconds)).isoformat(),'valid_sample_count':len(points),'eligible_observations':eligible_counts[index],'valid_interval_seconds':duration,'average':mean,'minimum':min(v for r,v in points),'maximum':max(v for r,v in points),'interval_coverage_ratio':duration/config.window_seconds if duration else None,'observed_bytes':sum(r[metric[:2]+'_bytes_delta'] for r,v in points) if metric in ('rx_throughput_mbps','tx_throughput_mbps') and all(r['dataset_kind']=='counters' and type(r.get(metric[:2]+'_bytes_delta')) is int for r,v in points) else None,'crossing_intervals':sum(r.get('interval_seconds',0) is not None and r['_stamp']-timedelta(seconds=r.get('interval_seconds') or 0)<start for r,v in points)})
    return output


def analyze_dataset(path,quality_report=None,metadata_path=None,config=None):
    config=config or AnalyticsConfig();config.validate();loaded=load_processed(path,quality_report,metadata_path)
    rows=loaded.pop('rows');groups=defaultdict(list);hosts=defaultdict(dict)
    for r in rows:
        # Unknown historical probe targets must never be combined: each probe row is its own conservative scope.
        groups[tuple(r[k] for k in SCOPE)].append(r)
        key=tuple(r[k] for k in SCOPE[:3]);sample=r.get('host_sample_id') or r['timestamp_utc']
        if sample not in hosts[key]:hosts[key][sample]=r
        else:
            old=dict(hosts[key][sample]);old['metric_status']=dict(old['metric_status'])
            for m in HOST_FIELDS:
                previous,current=valid_value(old,m),valid_value(r,m)
                if current is not None and previous is None and old['metric_status'].get(m)=='duplicate_host_sample':old[m]=current;old['metric_status'][m]='ok'
                elif previous is not None and current is not None and previous!=current:old[m]=None;old['metric_status'][m]='conflicting_host_sample'
            hosts[key][sample]=old
    report={'schema_version':'analytics-1.0','analytics_id':uuid.uuid4().hex,'generated_timestamp_utc':datetime.now(timezone.utc).isoformat(),**loaded,'input_measurement_count':len(rows),'network_analytics':[],'host_analytics':[],'evidence':[],'observations':[],'limitations':['Descriptive analytics only; no anomaly, health, causation or AI conclusions.','Historical rates lack interval-average semantics: no volume integration or weighted averages.','Processed schema has no probe target: historical probes isolated per observation; associated live metadata establishes one session target.','Explicit probe aliases assert compatible targets within each session/interface; unknown targets remain isolated.', 'Windows attribute whole valid intervals to their ending window; crossing intervals may extend outside nominal boundaries.','Percentiles below 100 samples are exploratory; all results describe only the observed period.'],'methods':{'standard_deviation':'sample ddof=1, at least 2 samples','percentiles':'NumPy linear interpolation; at least 1 observation','trend':'OLS actual elapsed time, minimum '+str(config.min_trend_samples)+' samples','correlation':'Pearson exact row pairing, minimum '+str(config.min_correlation_pairs)+' pairs','window_seconds':config.window_seconds},'status':'completed_with_limitations'}
    for key,scope_rows in sorted(groups.items()):
        for order,row in enumerate(scope_rows):row['_scope_order']=order
        scope=dict(zip(SCOPE,key));metrics={m:metric_summary(scope_rows,m,config) for m in RATES}
        windows=[w for m in metrics for w in aggregate_windows(scope_rows,m,config)]
        if sum(len(s['windows']) for s in report['network_analytics'])+len(windows)>config.max_window_records:raise prep.ValidationError('Window output limit exceeded; use larger windows or smaller input')
        probe_groups=defaultdict(list)
        for r in scope_rows:
            if r.get('probe_type'):
                target=config.probe_target_alias or ('associated_session_target' if loaded.get('metadata') and loaded['metadata'].get('probe',{}).get('enabled') else 'unknown_target_row_'+str(r['input_row_number']))
                probe_groups[(target,r['probe_type'])].append(r)
        probes=[{'target_scope':target,'measurement_type':kind,'latency':metric_summary(rs,'probe_rtt_ms',config),'loss_samples':metric_summary(rs,'probe_loss_percent',config),'counts':probe_summary(rs),'correlations':[correlate(rs,a,b,config) for a,b in PAIRS if 'probe_' in a+b]} for (target,kind),rs in probe_groups.items()]
        capacity_groups=defaultdict(list)
        for r in scope_rows:
            if r.get('capacity_mbps'):capacity_groups[(r['capacity_mbps'],r.get('capacity_source'),r.get('capacity_scope'))].append(r)
        # Utilization is only summarized inside an identical declared capacity basis.
        capacities=[{'capacity_mbps':k[0],'source':k[1],'interpretation':k[2],'metrics':{m:metric_summary(rs,m,config) for m in UTIL}} for k,rs in capacity_groups.items()]
        # Capacity-specific summaries retain their own windows, peaks and trends.
        for capacity,rs in zip(capacities,capacity_groups.values()):capacity['windows']=[w for m in UTIL for w in aggregate_windows(rs,m,config)]
        correlations=[correlate(scope_rows,a,b,config) for a,b in PAIRS if 'probe_' not in a+b]
        report['network_analytics'].append({'scope':scope,'time_range':[min(r['_stamp'] for r in scope_rows).isoformat(),max(r['_stamp'] for r in scope_rows).isoformat()],'observed_span_seconds':(max(r['_stamp'] for r in scope_rows)-min(r['_stamp'] for r in scope_rows)).total_seconds(),'metrics':metrics,'observed_totals':observed_totals(scope_rows),'probes':probes,'capacities':capacities,'capacity_availability':'available' if capacities else 'unavailable','windows':windows,'peak_periods':{m:max((w for w in windows if w['metric']==m),key=lambda w:w['average'],default=None) for m in metrics},'correlations':correlations,'time_series_reference':{'filename':loaded['input_filename'],'sha256':loaded['processed_sha256'],'columns':list(METRICS),'scope_filter':scope,'missing_values':'preserved; no interpolation'}})
        for m,s in metrics.items():
            evidence_id='ev_'+hashlib.sha256(json.dumps([key,m],separators=(',',':')).encode()).hexdigest()[:20]
            report['evidence'].append({'evidence_id':evidence_id,'dataset_id':loaded['dataset_id'],'processing_id':loaded['processing_id'],'scope':scope,'metric':m,'statistic_type':'descriptive_summary','value':s['statistics'],'unit':s['unit'],'supporting_sample_count':s['statistics']['count'],'valid_duration_seconds':s['valid_interval_seconds'],'coverage':s['coverage'],'availability':s['availability'],'source_reference':{'processed_sha256':loaded['processed_sha256'],'column':m},'method':s['averaging_method'],'limitations':['Observed period only; small samples are exploratory']})
            if s['peak']:report['observations'].append({'evidence_id':evidence_id,'text':f"Highest observed {m}: {s['peak']['value']} {s['unit']} at {s['peak']['timestamp_utc']}. A peak is not an anomaly."})
    for key,samples in sorted(hosts.items()):
        report['host_analytics'].append({'scope':dict(zip(SCOPE[:3],key)),'metrics':{m:metric_summary(list(samples.values()),m,config) for m in HOST_FIELDS},'windows':[w for m in HOST_FIELDS for w in aggregate_windows(list(samples.values()),m,config)],'time_series_reference':{'filename':loaded['input_filename'],'sha256':loaded['processed_sha256'],'columns':list(HOST_FIELDS),'deduplicate_by':'host_sample_id'},'deduplication':'one host_sample_id per host/source/session; conflicting values excluded'})
    # Compact evidence references also cover totals, probes, capacity, host, windows and correlations.
    for section in ('network_analytics','host_analytics'):
        for index,entry in enumerate(report[section]):
            categories=('observed_totals','probes','capacities','windows','peak_periods','correlations') if section=='network_analytics' else ('metrics',)
            for category in categories:
                reference=f'/{section}/{index}/{category}'
                ident='ev_'+hashlib.sha256((loaded['dataset_id']+reference).encode()).hexdigest()[:20]
                report['evidence'].append({'evidence_id':ident,'dataset_id':loaded['dataset_id'],'processing_id':loaded['processing_id'],'scope':entry['scope'],'statistic_type':category,'time_range':entry.get('time_range'),'method_reference':'/methods','value_reference':reference,'source_reference':{'processed_sha256':loaded['processed_sha256']},'limitations':['Descriptive observed evidence; missing coverage retained']})
    window_count=sum(len(entry['windows'])+sum(len(c['windows']) for c in entry['capacities']) for entry in report['network_analytics'])+sum(len(entry['windows']) for entry in report['host_analytics'])
    if window_count>config.max_window_records:raise prep.ValidationError('Total window output limit exceeded; increase window duration or reduce input')
    report['metadata']=None if loaded['metadata'] is None else {k:loaded['metadata'].get(k) for k in ('session_id','data_source','interface_name','elapsed_seconds','interval_seconds','status','collection_status','finalized')}
    if loaded['quality'] is None:report['limitations'].append('No associated quality report: source rejection and collection coverage are unknown.')
    return report


def export_analytics(report,output_dir=None):
    directory=safe_directory(output_dir or ROOT/'reports');ident=report.get('analytics_id','')
    if not re.fullmatch('[a-f0-9]{32}',ident):raise prep.ValidationError('Invalid analytics identifier')
    target=directory/f'analytics_{ident}.json';temp=directory/('.analytics_'+uuid.uuid4().hex+'.tmp')
    try:
        with exclusive_file(temp) as file:json.dump(report,file,indent=2,allow_nan=False);file.write('\n')
        if temp.stat().st_size>50*1024*1024:raise prep.ValidationError('Analytics report exceeds 50 MiB limit')
        os.link(temp,target)
    except (OSError,ValueError,TypeError) as error:raise prep.ValidationError('Analytics output failed; existing reports preserved') from error
    finally:temp.unlink(missing_ok=True)
    return str(target)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--input',required=True);parser.add_argument('--quality-report');parser.add_argument('--metadata');parser.add_argument('--window-seconds',type=int,default=30);parser.add_argument('--output-dir');parser.add_argument('--probe-target-alias',help='Explicit assertion that probe measurements in each session/interface share one opaque target')
    args=parser.parse_args(argv)
    try:
        report=analyze_dataset(args.input,args.quality_report,args.metadata,AnalyticsConfig(window_seconds=args.window_seconds,probe_target_alias=args.probe_target_alias));output=export_analytics(report,args.output_dir)
        print('Dataset:',report['dataset_id'],'| status:',report['status'])
        for s in report['network_analytics']:
            print('Scope:',s['scope'])
            for m in ('rx_throughput_mbps','tx_throughput_mbps'):
                v=s['metrics'][m];print(m,'sample mean:',v['statistics']['mean'],'weighted mean:',v['time_weighted_mean'],'peak:',v['statistics']['maximum'])
            print('Observed traffic:',s['observed_totals']['rx_bytes_delta']['total'],'RX bytes;',s['observed_totals']['tx_bytes_delta']['total'],'TX bytes')
            print('Available:',', '.join(m for m,v in s['metrics'].items() if v['statistics']['count']))
            print('Probe series:',len(s['probes']),'| host scopes:',len(report['host_analytics']))
            for probe in s['probes']:print('Latency mean (ms):',probe['latency']['statistics']['mean'],'| probe loss (%):',probe['counts']['overall_loss_percent'])
        for host in report['host_analytics']:print('CPU / memory / storage mean (%):',*[host['metrics'][m]['statistics']['mean'] for m in ('cpu_percent','memory_percent','storage_percent')])
        print('Limitations:',*report['limitations'],sep='\n- ');print('Analytics JSON:',output);return 0
    except (prep.ValidationError,OSError,ValueError) as error:print('Analytics rejected:',str(error) if isinstance(error,prep.ValidationError) else 'Input/output unavailable');return 2

if __name__=='__main__':raise SystemExit(main())
