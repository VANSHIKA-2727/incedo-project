"""Bounded CSV validation and interval calculations, not statistical analytics."""
from collections import Counter,defaultdict
from dataclasses import dataclass
from datetime import datetime,timezone
import argparse
import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import uuid
from backend.collector import COUNTERS,HOST_FIELDS,FIELDS as RAW_FIELDS
from backend.monitoring_session import ROOT,safe_directory,exclusive_file

VERSION='processed-1.0'
INTEGER_FIELDS=(*COUNTERS,'sample_index','memory_total_bytes','memory_available_bytes','storage_total_bytes','storage_used_bytes','storage_free_bytes','probe_attempts','probe_successes')
PERCENT_FIELDS=('cpu_percent','memory_percent','storage_percent','probe_loss_percent')
DIRECT_NETWORK=('rx_throughput_mbps','tx_throughput_mbps','rx_packets_per_second','tx_packets_per_second','rx_errors_per_second','tx_errors_per_second','rx_drops_per_second','tx_drops_per_second')
FLOAT_FIELDS=(*PERCENT_FIELDS,'elapsed_seconds','sample_duration_seconds','probe_rtt_ms',*DIRECT_NETWORK,'capacity_mbps')
MEASUREMENTS=(*COUNTERS,*HOST_FIELDS,'probe_rtt_ms','probe_loss_percent',*DIRECT_NETWORK)
DERIVATION={'bytes_recv':('rx_bytes_delta','rx_throughput_mbps',8/1_000_000),
 'bytes_sent':('tx_bytes_delta','tx_throughput_mbps',8/1_000_000),
 'packets_recv':('rx_packets_delta','rx_packets_per_second',1), 'packets_sent':('tx_packets_delta','tx_packets_per_second',1),
 'errin':('rx_errors_delta','rx_errors_per_second',1),'errout':('tx_errors_delta','tx_errors_per_second',1),
 'dropin':('rx_drops_delta','rx_drops_per_second',1),'dropout':('tx_drops_delta','tx_drops_per_second',1)}
DELTA_FIELDS=tuple(v[0] for v in DERIVATION.values())
DERIVED=(*DELTA_FIELDS,*DIRECT_NETWORK,'rx_megabytes','tx_megabytes','rx_bandwidth_utilization_percent','tx_bandwidth_utilization_percent')
FIELDS=('schema_version','input_schema_version','processing_id','dataset_id','input_row_number','host_id','session_id','sample_index',
 'timestamp_utc','elapsed_seconds','sample_duration_seconds','interval_seconds','interval_time_basis','data_source','dataset_kind','interface_name','host_sample_id',
 *COUNTERS,*DERIVED,*HOST_FIELDS,'probe_timestamp_utc','probe_type','probe_attempts','probe_successes','probe_rtt_ms','probe_rtt_relation',
 'probe_loss_percent','probe_loss_basis','probe_status','capacity_mbps','capacity_source','capacity_scope',
 'network_status','cpu_status','memory_status','storage_status','sample_status','collection_warning',
 'counter_discontinuity','discontinuous_counters','sampling_gap','interval_status','measurement_status','metric_status','processing_warning')
MISSING={'','na','n/a','null'}
TOKEN=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}')


class ValidationError(ValueError):pass

@dataclass(frozen=True)
class ProcessingConfig:
    max_file_bytes:int=20*1024*1024
    max_rows:int=50000
    expected_interval:float|None=None
    gap_factor:float=3
    max_gap_seconds:float=60
    clock_tolerance_seconds:float=1
    capacity_mbps:float|None=None
    capacity_source:str|None=None
    capacity_scope:str|None=None

    def validate(self):
        for name,low,high in (('max_file_bytes',1,100*1024*1024),('max_rows',1,100000)):
            value=getattr(self,name)
            if type(value)is not int or not low<=value<=high:raise ValidationError('Invalid processing limit: '+name)
        for name in ('gap_factor','max_gap_seconds','clock_tolerance_seconds','expected_interval','capacity_mbps'):
            value=getattr(self,name)
            if value is None and name in ('expected_interval','capacity_mbps'):continue
            if type(value) not in (int,float) or not math.isfinite(value) or value<=0:raise ValidationError('Invalid positive finite setting: '+name)
        if self.gap_factor<1:raise ValidationError('Gap factor must be at least one')
        if self.capacity_mbps is not None and (not self.capacity_source or self.capacity_scope not in ('link','internet')):
            raise ValidationError('Capacity requires a source label and link/internet scope')
        if self.capacity_mbps is None and (self.capacity_source or self.capacity_scope):raise ValidationError('Capacity provenance requires a capacity value')
        if self.capacity_source and not TOKEN.fullmatch(self.capacity_source):raise ValidationError('Use a short opaque capacity-source label')


def read_file(path,limit,suffix):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValidationError('Input must be an existing regular file, not a symlink')
    if path.suffix.lower()!=suffix:raise ValidationError('Unsupported input file extension; expected '+suffix)
    if path.stat().st_size>limit:raise ValidationError('Input exceeds the configured file-size limit')
    with path.open('rb') as file:data=file.read(limit+1)
    if len(data)>limit:raise ValidationError('Input exceeds the configured file-size limit')
    try:text=data.decode('utf-8-sig')
    except UnicodeDecodeError:raise ValidationError('Input must be UTF-8 or UTF-8 with BOM') from None
    if '\x00' in text:raise ValidationError('NUL characters are not supported')
    return path,data,text


def load_dataset(path,config=None):
    """CSV structure is checked before Pandas ingestion; no inference of numeric types."""
    import pandas as pd
    config=config or ProcessingConfig();config.validate()
    path,data,text=read_file(path,config.max_file_bytes,'.csv')
    if not text.strip():raise ValidationError('Empty CSV file')
    reader=csv.reader(io.StringIO(text,newline=''),strict=True)
    try:header=next(reader)
    except (StopIteration,csv.Error):raise ValidationError('Missing or malformed CSV header') from None
    if not header or len(header)>100 or any(not re.fullmatch(r'[a-z][a-z0-9_]{0,63}',x) for x in header):raise ValidationError('Missing or unsupported CSV header names')
    if len(set(header))!=len(header):raise ValidationError('Duplicate column names')
    records=[];lines=[];issues=[];total=0
    try:
        for row in reader:
            total+=1
            if total>config.max_rows:raise ValidationError('Input exceeds the configured row-count limit')
            if len(row)!=len(header) or any(len(value)>8192 for value in row):
                issues.append({'input_row_number':reader.line_num,'reason':'malformed_row_width_or_field_size'});continue
            records.append(row);lines.append(reader.line_num)
    except csv.Error:raise ValidationError('Malformed CSV quoting or oversized field; input rejected without guessing record boundaries') from None
    if not total:raise ValidationError('CSV contains a header but no measurements')
    frame=pd.DataFrame(records,columns=header,dtype=object)
    return {'frame':frame,'row_numbers':lines,'structural_issues':issues,'total_rows':total,'filename':path.name,
            'dataset_id':'dataset_'+hashlib.sha256(data).hexdigest(),'sha256':hashlib.sha256(data).hexdigest()}


def validate_schema(frame):
    required={'schema_version','session_id','timestamp_utc','data_source','interface_name'}
    if not required.issubset(frame.columns):raise ValidationError('Missing required columns: '+', '.join(sorted(required-set(frame.columns))))
    if frame.empty:raise ValidationError('CSV has no structurally valid measurement rows')
    if 'dataset_kind' in frame:
        if 'host_id' not in frame:raise ValidationError('Historical datasets require an explicit host_id alias')
        kinds=set(frame['dataset_kind'].str.strip())
        if len(kinds)!=1 or not kinds<= {'counters','metrics'}:raise ValidationError('Declare one dataset_kind: counters or metrics')
        kind=next(iter(kinds));version='historical-1.0'
        if kind=='counters' and not set(COUNTERS)&set(frame.columns):raise ValidationError('Counter dataset has no supported cumulative counter columns')
        if kind=='counters' and set(DIRECT_NETWORK)&set(frame.columns):raise ValidationError('Counter datasets cannot also supply derived rate columns; declare a metric-only dataset separately')
        if kind=='metrics' and set(COUNTERS)&set(frame.columns):raise ValidationError('Metric-only datasets cannot contain ambiguous cumulative counter columns')
        if kind=='metrics' and not (set(DIRECT_NETWORK)|set(HOST_FIELDS)|{'probe_rtt_ms','probe_loss_percent'})&set(frame.columns):raise ValidationError('Metric dataset has no supported measurement columns')
    else:
        if not set(RAW_FIELDS).issubset(frame.columns):raise ValidationError('Use the complete Phase 1 schema, or declare historical-1.0 with dataset_kind and host_id')
        if set(DIRECT_NETWORK)&set(frame.columns):raise ValidationError('Phase 1 counter inputs cannot also contain supplied rate columns')
        kind='counters';version='1.0'
    return kind,version


def parse_timestamp(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})',value):return None
    try:
        stamp=datetime.fromisoformat(value)
        if stamp.tzinfo is None or stamp.utcoffset() is None:return None
        return stamp.astimezone(timezone.utc)
    except (ValueError,OverflowError,TypeError):return None


def validate_measurements(raw,version,kind='counters'):
    """Return validated Python numbers and per-field reasons, with unrelated data intact."""
    row=dict(raw);row['_invalid']=set();row['_missing']=set();row['_warn']=[];row['_status']={}
    def invalidate(field,reason):
        row[field]=None;row['_invalid'].add(field);row['_status'][field]=reason
    for field in (*INTEGER_FIELDS,*FLOAT_FIELDS):
        text=raw.get(field,'').strip()
        if text.casefold() in MISSING:
            row[field]=None;row['_status'][field]='missing'
            if (kind=='metrics' or field not in DIRECT_NETWORK) and (kind=='counters' or field not in COUNTERS):row['_missing'].add(field)
            continue
        try:
            if field in INTEGER_FIELDS:
                if not re.fullmatch(r'[0-9]+',text) or len(text)>100:raise ValueError
                value=int(text)
            else:
                value=float(text)
                if not math.isfinite(value) or value<0 or (field in PERCENT_FIELDS and value>100):raise ValueError
            row[field]=value;row['_status'][field]='ok'
        except (ValueError,OverflowError):invalidate(field,'invalid_value')
    for total,parts in (('memory_total_bytes',('memory_available_bytes',)),('storage_total_bytes',('storage_used_bytes','storage_free_bytes'))):
        for part in parts:
            if row[total] is not None and row[part] is not None and row[part]>row[total]:invalidate(part,'capacity_inconsistent')
    field_status={}
    if raw.get('field_status'):
        try:
            field_status=json.loads(raw['field_status'])
            if not isinstance(field_status,dict) or any(k not in (*COUNTERS,*HOST_FIELDS) or v not in ('ok','missing','unsupported','warmup','failed') for k,v in field_status.items()):raise ValueError
        except (ValueError,TypeError):
            row['_invalid'].add('field_status');row['_warn'].append('invalid_field_status')
            field_status={k:'failed' for k in (*COUNTERS,*HOST_FIELDS)}
    for field,state in field_status.items():
        if state!='ok':
            if row[field] is not None:row['_invalid'].add(field)
            row[field]=None;row['_status'][field]=state
        elif row[field] is None:row['_invalid'].add(field);row['_status'][field]='claimed_ok_but_unavailable'
    groups=(('network_status',(*COUNTERS,*DIRECT_NETWORK),{'ok','partial'}),('cpu_status',('cpu_percent',),{'ok'}),
            ('memory_status',('memory_total_bytes','memory_available_bytes','memory_percent'),{'ok'}),
            ('storage_status',('storage_total_bytes','storage_used_bytes','storage_free_bytes','storage_percent'),{'ok'}))
    for status_field,fields,good in groups:
        status=raw.get(status_field,'')
        if status and status not in good:
            for field in fields:
                if row[field] is not None:row['_invalid'].add(field)
                row[field]=None
                if row['_status'].get(field)!='unsupported':row['_status'][field]=status
    for name,allowed in (('sample_status',{'complete','partial','failed'}),('network_status',{'ok','partial','failed','interface_down','interface_disappeared','counters_unavailable'}),('cpu_status',{'ok','warmup','failed'}),('memory_status',{'ok','failed'}),('storage_status',{'ok','failed'})):
        if raw.get(name) and raw[name] not in allowed:row['_invalid'].add(name);row[name]='unknown'
    attempts,successes=row['probe_attempts'],row['probe_successes']
    method=raw.get('probe_type','');state=raw.get('probe_status','')
    row['probe_loss_basis']=None
    if method not in ('','icmp_rtt','tcp_connect','http_response'):
        invalidate('probe_rtt_ms','unsupported_probe_type');invalidate('probe_loss_percent','unsupported_probe_type')
    if row['probe_rtt_ms'] is not None:
        if not method:invalidate('probe_rtt_ms','missing_probe_type')
        relation=raw.get('probe_rtt_relation') or ('eq' if version=='historical-1.0' else '')
        if relation not in ('eq','lt'):invalidate('probe_rtt_ms','invalid_rtt_relation')
        row['probe_rtt_relation']=relation or None
    if attempts is not None and successes is not None and successes>attempts:
        invalidate('probe_attempts','invalid_probe_counts');invalidate('probe_successes','invalid_probe_counts')
        invalidate('probe_loss_percent','invalid_probe_counts');invalidate('probe_rtt_ms','invalid_probe_counts')
        attempts=successes=None
    inactive={'disabled','not_due','limit_reached','unavailable','timeout','cancelled','parse_error'}
    if {'probe_attempts','probe_successes'}&row['_invalid']:
        invalidate('probe_loss_percent','invalid_probe_counts')
    elif attempts==0:
        row['probe_loss_percent']=None;row['_status']['probe_loss_percent']='zero_attempts'
        if row['probe_rtt_ms'] is not None:invalidate('probe_rtt_ms','no_successful_response')
    elif state in inactive or (state and state not in ('ok','partial','no_response')):
        for field in ('probe_rtt_ms','probe_loss_percent'):
            if row[field] is not None and state in ('disabled','not_due','limit_reached'):row['_invalid'].add(field)
            row[field]=None;row['_status'][field]=state
    elif method=='icmp_rtt' and attempts is not None and successes is not None:
        if attempts>0:
            computed=(attempts-successes)/attempts*100
            if row['probe_loss_percent'] is not None and abs(row['probe_loss_percent']-computed)>1e-6:
                row['_invalid'].add('probe_loss_percent');row['_warn'].append('supplied_probe_loss_inconsistent')
            row['probe_loss_percent']=computed;row['_status']['probe_loss_percent']='calculated_from_counts';row['probe_loss_basis']='counts'
        else:row['probe_loss_percent']=None;row['_status']['probe_loss_percent']='zero_attempts'
        if successes==0 and row['probe_rtt_ms'] is not None:invalidate('probe_rtt_ms','no_successful_response')
    elif row['probe_loss_percent'] is not None:
        if method!='icmp_rtt':invalidate('probe_loss_percent','loss_not_icmp')
        elif version=='historical-1.0':row['probe_loss_basis']='provided_counts_unverified';row['_warn'].append('probe_loss_counts_unavailable')
        else:invalidate('probe_loss_percent','probe_counts_unavailable')
    if raw.get('probe_timestamp_utc'):
        stamp=parse_timestamp(raw['probe_timestamp_utc'])
        if stamp:row['probe_timestamp_utc']=stamp.isoformat()
        else:row['probe_timestamp_utc']=None;row['_invalid'].add('probe_timestamp_utc');row['_status']['probe_timestamp_utc']='invalid_timestamp'
    return row


def counter_difference(previous,current):
    if previous is None or current is None:return None,'missing_or_invalid_counter'
    if type(previous)is not int or type(current)is not int or previous<0 or current<0:return None,'invalid_counter'
    if current<previous:return None,'counter_discontinuity'
    return current-previous,'ok'


def calculate_derived(previous,current,seconds):
    if type(seconds) not in (int,float) or not math.isfinite(seconds) or seconds<=0:seconds=None
    values={k:None for k in DERIVED};states={k:'unavailable_interval' for k in DERIVED};discontinuous=[]
    for field,(delta_name,rate_name,factor) in DERIVATION.items():
        delta,reason=counter_difference(previous.get(field) if previous else None,current.get(field))
        if reason=='counter_discontinuity':discontinuous.append(field)
        unsupported=current.get('_status',{}).get(field)=='unsupported' or (previous and previous.get('_status',{}).get(field)=='unsupported')
        if unsupported:reason='unsupported';delta=None
        elif previous is None:reason='first_sample'
        elif seconds is None:reason='unavailable_interval'
        elif delta is not None:
            values[delta_name]=delta;states[delta_name]='ok'
            try:
                rate=delta/seconds*factor
                if not math.isfinite(rate):raise OverflowError
                values[rate_name]=rate;states[rate_name]='ok'
            except (OverflowError,ZeroDivisionError):states[rate_name]='derived_value_overflow'
            continue
        states[delta_name]=states[rate_name]=reason
    for direction in ('rx','tx'):
        delta=values[direction+'_bytes_delta'];name=direction+'_megabytes'
        if delta is not None:values[name]=delta/1_000_000;states[name]='ok'
    return values,states,discontinuous


def _reject_json_constant(value):
    raise ValueError('Non-finite JSON values are not supported')


def _metadata(path):
    if path is None:return {},None,None
    p,data,text=read_file(path,256*1024,'.json')
    try:value=json.loads(text,parse_constant=_reject_json_constant)
    except ValueError:raise ValidationError('Metadata is not valid JSON') from None
    if not isinstance(value,dict):raise ValidationError('Metadata must be a JSON object')
    for name,allowed in (('status',('created','running','stopping','completed','cancelled','failed')),('collection_status',('not_started','collecting','complete','partial','failed'))):
        if name in value and value[name] not in allowed:raise ValidationError('Invalid source metadata status: '+name)
    if 'elapsed_seconds' in value and (type(value['elapsed_seconds'])not in (int,float) or not math.isfinite(value['elapsed_seconds']) or value['elapsed_seconds']<0):raise ValidationError('Invalid source session duration')
    for field in ('start_timestamp_utc','end_timestamp_utc'):
        if value.get(field) is not None:
            stamp=parse_timestamp(value[field])
            if stamp is None:raise ValidationError('Invalid source session timestamp')
            value[field]=stamp.isoformat()
    if 'probe' in value and (not isinstance(value['probe'],dict) or type(value['probe'].get('enabled'))is not bool):raise ValidationError('Invalid source probe metadata')
    if 'traffic_scope' in value and (not isinstance(value['traffic_scope'],str) or len(value['traffic_scope'])>400):raise ValidationError('Invalid monitoring scope metadata')
    if 'finalized' in value and type(value['finalized'])is not bool:raise ValidationError('Metadata finalized flag must be boolean')
    if 'sample_count' in value and (type(value['sample_count'])is not int or value['sample_count']<0):raise ValidationError('Metadata sample count must be a nonnegative integer')
    if 'unsupported_measurements' in value and (not isinstance(value['unsupported_measurements'],list) or any(x not in (*COUNTERS,*HOST_FIELDS) for x in value['unsupported_measurements'])):raise ValidationError('Invalid unsupported-measurement metadata')
    return value,p.name,hashlib.sha256(data).hexdigest()


def process_dataset(input_path,*,metadata_path=None,config=None):
    """Reusable engine. Returns object-typed Pandas frame and bounded quality evidence."""
    import pandas as pd
    config=config or ProcessingConfig();config.validate();loaded=load_dataset(input_path,config)
    frame=loaded['frame'];kind,version=validate_schema(frame)
    if version=='1.0' and config.capacity_scope=='internet':raise ValidationError('Phase 1 counters include LAN traffic; Internet-service capacity does not match this aggregate interface scope')
    if metadata_path is None and str(input_path).endswith('_raw.csv'):
        candidate=Path(str(input_path)[:-8]+'_metadata.json')
        if candidate.exists():metadata_path=candidate
    metadata,metadata_name,metadata_sha=_metadata(metadata_path)
    if metadata:
        if metadata.get('schema_version')!='1.0':raise ValidationError('Unsupported metadata schema')
        for key in ('session_id','interface_name','data_source'):
            if key not in metadata or set(frame[key].str.strip())!={str(metadata[key])}:raise ValidationError('Metadata scope does not match the current input: '+key)
    ident=uuid.uuid4().hex
    report={'schema_version':'quality-1.0','processing_id':ident,'dataset_id':loaded['dataset_id'],'input_filename':loaded['filename'],
            'input_sha256':loaded['sha256'],'metadata_filename':metadata_name,'metadata_sha256':metadata_sha,
            'processing_timestamp_utc':datetime.now(timezone.utc).isoformat(),'input_schema_version':version,'dataset_kind':kind,
            'total_input_rows':loaded['total_rows'],'output_rows':0,'rejected_rows':len(loaded['structural_issues']),
            'exact_duplicate_rows':0,'conflicting_duplicate_rows':0,'duplicate_sample_identifiers':0,'duplicate_timestamp_rows':0,
            'invalid_timestamps':0,'out_of_order_samples':0,'clock_inconsistencies':0,'sampling_gaps':0,
            'missing_measurements_by_field':{},'invalid_measurements_by_field':{},'counter_discontinuities_by_counter':{},
            'valid_derived_intervals_by_metric':{},'unavailable_derived_intervals_by_metric':{},'available_metrics':[],'unsupported_metrics':[],
            'row_issues':loaded['structural_issues'][:100],'row_issue_details_omitted':max(0,len(loaded['structural_issues'])-100),
            'warnings':[],'source_collection_status':metadata.get('collection_status'),'source_session_status':metadata.get('status'),
            'source_finalized':metadata.get('finalized'),'monitoring_scope':metadata.get('traffic_scope'),
            'source_session_duration_seconds':metadata.get('elapsed_seconds'),'source_start_timestamp_utc':metadata.get('start_timestamp_utc'),
            'source_end_timestamp_utc':metadata.get('end_timestamp_utc'),'source_sampling_interval_seconds':metadata.get('interval_seconds'),
            'sampling_policy':{'expected_interval_seconds':None,'gap_factor':config.gap_factor,'max_gap_seconds':config.max_gap_seconds,
                               'clock_tolerance_seconds':config.clock_tolerance_seconds,'order':'original input order; never sorted'},'status':'failed','processed_columns':list(FIELDS)}
    def warn(code):
        if code not in report['warnings']:report['warnings'].append(code)
    def issue(number,reason):
        if len(report['row_issues'])<100:report['row_issues'].append({'input_row_number':number,'reason':reason})
        else:report['row_issue_details_omitted']+=1
    source_incomplete=bool(metadata and (metadata.get('finalized') is not True or metadata.get('status') not in ('completed','cancelled',None)))
    if metadata and (source_incomplete or metadata.get('collection_status') not in ('complete',None)):warn('source_collection_incomplete_or_partial')
    if metadata and metadata.get('sample_count')!=loaded['total_rows']:warn('metadata_sample_count_mismatch')
    expected=config.expected_interval
    if expected is None and metadata.get('interval_seconds') is not None:
        value=metadata['interval_seconds']
        if type(value) not in (int,float) or not math.isfinite(value) or value<=0:raise ValidationError('Metadata sampling interval must be positive and finite')
        expected=value
    report['sampling_policy']['expected_interval_seconds']=expected
    known=set(RAW_FIELDS)|{'host_id','dataset_kind','capacity_mbps','capacity_source','capacity_scope',*DIRECT_NETWORK}
    if set(frame.columns)-known:warn('unrecognized_columns_not_processed')
    duplicate_mask=frame.duplicated(keep='first');report['exact_duplicate_rows']=int(duplicate_mask.sum())
    records=[];events=[]
    for index,raw in enumerate(frame.to_dict('records')):
        number=loaded['row_numbers'][index]
        if duplicate_mask.iloc[index]:continue
        raw={k:v.strip() for k,v in raw.items()}
        key=None
        identity=(raw.get('host_id') or ('collector:'+raw.get('session_id','')) if version=='1.0' else raw.get('host_id',''),raw.get('data_source',''),raw.get('session_id',''),raw.get('interface_name',''))
        valid_identity=all(isinstance(x,str) and TOKEN.fullmatch(x) for x in identity)
        if valid_identity:key=identity
        if not valid_identity or raw.get('schema_version')!=version or raw.get('data_source') not in ('live','historical','synthetic') or (version=='historical-1.0' and raw.get('data_source')=='live'):
            report['rejected_rows']+=1;issue(number,'invalid_identity_source_or_schema');events.append((key,None));continue
        if version=='1.0' and raw['data_source']!='live':
            report['rejected_rows']+=1;issue(number,'phase1_requires_live_source_use_historical_schema_for_imports');events.append((key,None));continue
        stamp=parse_timestamp(raw.get('timestamp_utc'))
        if stamp is None:
            report['invalid_timestamps']+=1;report['rejected_rows']+=1;issue(number,'invalid_or_timezone_ambiguous_timestamp');events.append((key,None));continue
        row=validate_measurements(raw,version,kind)
        for field in metadata.get('unsupported_measurements',[]):
            if field in (*COUNTERS,*HOST_FIELDS):
                if row[field] is not None:row['_invalid'].add(field)
                row[field]=None;row['_status'][field]='unsupported'
        probe_config=metadata.get('probe',{})
        if probe_config and not probe_config['enabled']:
            for field in ('probe_rtt_ms','probe_loss_percent','probe_attempts','probe_successes'):
                if row[field] is not None:row['_invalid'].add(field);row['_warn'].append('probe_conflicts_with_disabled_metadata')
                row[field]=None;row['_status'][field]='disabled'
            row['probe_status']='disabled';row['probe_loss_basis']=None
        elif probe_config.get('type') and row.get('probe_type') and probe_config['type']!=row['probe_type']:
            for field in ('probe_rtt_ms','probe_loss_percent'):row[field]=None;row['_invalid'].add(field);row['_status'][field]='probe_type_metadata_mismatch'
        if 'sample_index' in frame and row['sample_index'] is None:
            report['rejected_rows']+=1;issue(number,'invalid_sample_identifier');events.append((key,None));continue
        row.update(host_id=identity[0],timestamp_utc=stamp.isoformat(),_stamp=stamp,_key=key,_number=number,_conflict=False)
        records.append(row);events.append((key,row))
    sample_keys=defaultdict(list);time_keys=defaultdict(list)
    for row in records:
        if row['sample_index'] is not None:sample_keys[(row['_key'],row['sample_index'])].append(row)
        time_keys[(row['_key'],row['timestamp_utc'])].append(row)
    for group in sample_keys.values():
        if len(group)>1:
            report['duplicate_sample_identifiers']+=len(group)
            for row in group:row['_conflict']=True
    for group in time_keys.values():
        if len(group)>1:
            report['duplicate_timestamp_rows']+=len(group)
            for row in group:row['_conflict']=True
    conflicts=[r for r in records if r['_conflict']]
    report['conflicting_duplicate_rows']=len(conflicts);report['rejected_rows']+=len(conflicts)
    for row in conflicts:issue(row['_number'],'conflicting_duplicate_sample_or_timestamp')
    active=[r for r in records if not r['_conflict']]
    scopes={r['_key'] for r in active}
    if config.capacity_mbps is not None and len({(k[0],k[3]) for k in scopes})>1:raise ValidationError('Global capacity is ambiguous across hosts/interfaces; use per-row capacity provenance')
    # Host metrics appear once per identified host sample, never once per interface.
    host_groups=defaultdict(list)
    for row in active:host_groups[(row['host_id'],row['data_source'],row['session_id'],row['timestamp_utc'])].append(row)
    for host_key,group in host_groups.items():
        alias='hostsample_'+hashlib.sha256(json.dumps(host_key).encode()).hexdigest()[:20]
        for row in group:row['host_sample_id']=alias
        if len(group)>1:
            for field in HOST_FIELDS:
                values={r[field] for r in group if r[field] is not None}
                if len(values)>1:
                    for row in group:row[field]=None;row['_invalid'].add(field);row['_status'][field]='conflicting_host_sample'
                else:
                    owner=next((r for r in group if r[field] is not None),None)
                    for row in group:
                        if row is not owner:row[field]=None;row['_status'][field]='duplicate_host_sample'
    output=[];previous={};last_stamp={};missing=Counter();invalid=Counter();resets=Counter();valid_rates=Counter();unavailable_rates=Counter();unsupported=set()
    # Malformed rows have unknown identity: break every chain at that source position.
    structural_lines=sorted(x['input_row_number'] for x in loaded['structural_issues']);structural_cursor=0
    for key,row in events:
        number=row['_number'] if row else None
        if number is not None and structural_cursor<len(structural_lines) and structural_lines[structural_cursor]<number:
            previous.clear()
            while structural_cursor<len(structural_lines) and structural_lines[structural_cursor]<number:structural_cursor+=1
        if row is None or row['_conflict']:
            if key is None:previous.clear()
            else:previous.pop(key,None)
            continue
        prev=previous.get(key);seconds=None;time_basis=None;interval_status='first_sample';can_baseline=True;gap=False
        older=last_stamp.get(key)
        if older and row['_stamp']<older:report['out_of_order_samples']+=1;row['_warn'].append('timestamp_out_of_order')
        last_stamp[key]=max(older,row['_stamp']) if older else row['_stamp']
        if prev:
            wall=(row['_stamp']-prev['_stamp']).total_seconds()
            monotonic='elapsed_seconds' in frame and (version=='1.0' or row['elapsed_seconds'] is not None or prev['elapsed_seconds'] is not None or 'elapsed_seconds' in row['_invalid'] or 'elapsed_seconds' in prev['_invalid'])
            if monotonic:
                time_basis='session_monotonic'
                if row['elapsed_seconds'] is None or prev['elapsed_seconds'] is None:interval_status='invalid_elapsed_time';can_baseline=False
                else:
                    seconds=row['elapsed_seconds']-prev['elapsed_seconds']
                    interval_status='ok' if seconds>0 else 'nonpositive_interval';can_baseline=seconds>0
                    if abs(wall-seconds)>config.clock_tolerance_seconds:report['clock_inconsistencies']+=1;row['_warn'].append('wall_clock_monotonic_mismatch')
            else:
                time_basis='utc_timestamp';seconds=wall;interval_status='ok' if seconds>0 else 'nonpositive_interval';can_baseline=seconds>0
            if interval_status!='ok':seconds=None;row['_warn'].append(interval_status)
            elif seconds>config.max_gap_seconds or (expected is not None and seconds>expected*config.gap_factor):
                gap=True;report['sampling_gaps']+=1;interval_status='sampling_gap';row['_warn'].append('sampling_gap')
        if older and row['_stamp']<older:
            usable_monotonic=row['elapsed_seconds'] is not None and (prev is None or (time_basis=='session_monotonic' and seconds is not None and seconds>0))
            if not usable_monotonic:interval_status='out_of_order_timestamp';seconds=None;can_baseline=False
        if prev and row['sample_index'] is not None and prev['sample_index'] is not None and row['sample_index']<prev['sample_index']:
            if 'timestamp_out_of_order' not in row['_warn']:report['out_of_order_samples']+=1
            row['_warn'].append('sample_identifier_out_of_order');interval_status='invalid_sample_order';seconds=None;can_baseline=False
        values,states,discontinuous=calculate_derived(prev,row,seconds if interval_status=='ok' else None)
        if kind=='metrics':
            values={k:row.get(k) if k in DIRECT_NETWORK else None for k in DERIVED}
            states={k:row['_status'].get(k,'not_applicable_metric_only') if k in DIRECT_NETWORK else 'not_applicable_metric_only' for k in DERIVED}
            discontinuous=[]
        for counter in discontinuous:resets[counter]+=1
        if discontinuous:row['_warn'].append('counter_discontinuity')
        capacity=config.capacity_mbps if config.capacity_mbps is not None else row.get('capacity_mbps')
        capacity_source=config.capacity_source if config.capacity_mbps is not None else row.get('capacity_source')
        capacity_scope=config.capacity_scope if config.capacity_mbps is not None else row.get('capacity_scope')
        if version=='1.0' and capacity is not None and capacity_scope=='internet':
            row['_invalid'].add('capacity_mbps');row['_warn'].append('capacity_scope_mismatch');capacity=None
        if capacity is not None and (capacity<=0 or not capacity_source or not TOKEN.fullmatch(str(capacity_source)) or capacity_scope not in ('link','internet')):
            row['_invalid'].add('capacity_mbps');row['_warn'].append('invalid_capacity_provenance');capacity=None
        for direction in ('rx','tx'):
            field=direction+'_bandwidth_utilization_percent';throughput=values[direction+'_throughput_mbps']
            if capacity is not None and throughput is not None:
                result=throughput/capacity*100
                if math.isfinite(result):
                    values[field]=result;states[field]='ok'
                    if result>100:row['_warn'].append('utilization_exceeds_declared_capacity')
                else:states[field]='derived_value_overflow'
            else:states[field]='capacity_unavailable' if capacity is None else 'throughput_unavailable'
        if any(value=='derived_value_overflow' for value in states.values()):
            row['_warn'].append('derived_metric_overflow');warn('numeric_derivation_failed')
        for field in DERIVED:
            if values[field] is not None:valid_rates[field]+=1
            else:unavailable_rates[field]+=1
        for field in row['_missing']:missing[field]+=1
        for field in row['_invalid']:invalid[field]+=1
        unsupported.update(field for field,state in row['_status'].items() if state=='unsupported')
        unsupported.update(field for field,state in states.items() if state=='unsupported')
        result={k:row.get(k) for k in FIELDS};result.update(values)
        result.update(schema_version=VERSION,input_schema_version=version,processing_id=ident,dataset_id=loaded['dataset_id'],
            input_row_number=row['_number'],dataset_kind=kind,interval_seconds=seconds,interval_time_basis=time_basis,
            capacity_mbps=capacity,capacity_source=capacity_source if capacity is not None else None,capacity_scope=capacity_scope if capacity is not None else None,
            counter_discontinuity=bool(discontinuous),discontinuous_counters=discontinuous,sampling_gap=gap,interval_status=interval_status,
            measurement_status='partial' if row['_invalid'] or row['_warn'] else 'validated',metric_status={**row['_status'],**states},processing_warning=sorted(set(row['_warn'])))
        output.append(result)
        if can_baseline:previous[key]=row
        else:previous.pop(key,None)
    processed=pd.DataFrame(output,columns=FIELDS,dtype=object)
    available=[field for field in (*MEASUREMENTS,*DERIVED) if output and any(r.get(field) is not None for r in output)]
    available=list(dict.fromkeys(available))
    report.update(output_rows=len(output),data_sources=sorted({r['data_source'] for r in output}),
        scopes=[{'host_id':k[0],'data_source':k[1],'session_id':k[2],'interface_name':k[3]} for k in sorted(scopes)],
        missing_measurements_by_field=dict(missing),invalid_measurements_by_field=dict(invalid),counter_discontinuities_by_counter=dict(resets),
        valid_derived_intervals_by_metric={k:valid_rates[k] for k in DERIVED},unavailable_derived_intervals_by_metric={k:unavailable_rates[k] for k in DERIVED},
        available_metrics=available,unsupported_metrics=sorted(unsupported))
    if any(missing.get(field,0) and any(r.get(field) is not None for r in output) for field in MEASUREMENTS if field in frame.columns):warn('missing_measurements_retained_no_imputation')
    if report['exact_duplicate_rows']:warn('exact_duplicates_removed_keep_first')
    if report['rejected_rows']:warn('invalid_or_conflicting_rows_rejected_chains_broken')
    if invalid:warn('invalid_measurements_masked_independently')
    if resets:warn('counter_decreases_not_corrected')
    if report['sampling_gaps']:warn('long_intervals_excluded_from_rates')
    if report['out_of_order_samples'] or report['clock_inconsistencies']:warn('timing_inconsistencies')
    if any(r['processing_warning'] for r in output):warn('per_row_processing_warnings')
    if not output or not available:report['status']='failed';warn('no_valid_supported_measurement_series')
    elif 'numeric_derivation_failed' in report['warnings'] or source_incomplete or 'metadata_sample_count_mismatch' in report['warnings'] or report['rejected_rows'] or invalid or resets or report['sampling_gaps'] or report['out_of_order_samples'] or report['clock_inconsistencies']:report['status']='partial'
    else:report['status']='completed_with_warnings' if report['warnings'] else 'completed'
    return {'data':processed,'quality':report}


def export_processed(result,output_dir=None,report_dir=None):
    """Stage both outputs and publish exclusively; roll back our files on write failure."""
    quality=dict(result['quality']);ident=quality['processing_id'];made=[];temps=[]
    if not re.fullmatch('[a-f0-9]{32}',ident):raise ValidationError('Invalid processing identifier')
    outputs=safe_directory(output_dir or ROOT/'data/processed');reports=safe_directory(report_dir or ROOT/'reports')
    csv_path=outputs/f'processing_{ident}_processed.csv';json_path=reports/f'processing_{ident}_data_quality.json'
    try:
        staged=[]
        if quality['status']!='failed':
            temp=outputs/('.processing_'+uuid.uuid4().hex+'.tmp');temps.append(temp)
            with exclusive_file(temp) as file:
                writer=csv.DictWriter(file,fieldnames=FIELDS);writer.writeheader()
                for row in result['data'].to_dict('records'):
                    clean={k:json.dumps(v,separators=(',',':'),allow_nan=False) if isinstance(v,(dict,list)) else '' if v is None else v for k,v in row.items()}
                    clean={k:("'"+v if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r')) else v) for k,v in clean.items()}
                    writer.writerow(clean)
                file.flush()
            quality['processed_csv_filename']=csv_path.name;quality['processed_csv_sha256']=hashlib.sha256(temp.read_bytes()).hexdigest();staged.append((temp,csv_path))
        else:quality['processed_csv_filename']=None
        temp=reports/('.quality_'+uuid.uuid4().hex+'.tmp');temps.append(temp)
        with exclusive_file(temp) as file:json.dump(quality,file,indent=2,allow_nan=False);file.write('\n');file.flush()
        staged.append((temp,json_path))
        for source,target in staged:
            os.link(source,target);made.append(target)
        return {'processed_csv':str(csv_path) if quality['status']!='failed' else None,'data_quality_json':str(json_path)}
    except (OSError,ValueError,TypeError):
        for path in made:path.unlink(missing_ok=True)
        raise ValidationError('Output write failed; no new partial output pair was retained') from None
    finally:
        for path in temps:path.unlink(missing_ok=True)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',required=True);parser.add_argument('--metadata');parser.add_argument('--output-dir');parser.add_argument('--report-dir')
    parser.add_argument('--expected-interval',type=float);parser.add_argument('--gap-factor',type=float,default=3);parser.add_argument('--max-gap-seconds',type=float,default=60)
    parser.add_argument('--capacity-mbps',type=float);parser.add_argument('--capacity-source');parser.add_argument('--capacity-scope',choices=('link','internet'))
    args=parser.parse_args(argv)
    try:
        config=ProcessingConfig(expected_interval=args.expected_interval,gap_factor=args.gap_factor,max_gap_seconds=args.max_gap_seconds,
            capacity_mbps=args.capacity_mbps,capacity_source=args.capacity_source,capacity_scope=args.capacity_scope)
        result=process_dataset(args.input,metadata_path=args.metadata,config=config);paths=export_processed(result,args.output_dir,args.report_dir);q=result['quality']
        print('Input:',q['input_filename'],'| sources:',','.join(q['data_sources']),'| status:',q['status'])
        print('Rows:',q['total_input_rows'],'input,',q['output_rows'],'output,',q['rejected_rows'],'rejected')
        print('Available metrics:',', '.join(q['available_metrics']))
        print('Missing:',q['missing_measurements_by_field']);print('Invalid:',q['invalid_measurements_by_field']);print('Discontinuities:',q['counter_discontinuities_by_counter'])
        print('Warnings:',', '.join(q['warnings']) or 'none');print('Processed CSV:',paths['processed_csv']);print('Data quality JSON:',paths['data_quality_json'])
        return 2 if q['status']=='failed' else 0
    except (ValidationError,OSError,ValueError) as error:
        print('Processing rejected:',str(error) if isinstance(error,ValidationError) else 'Input/output unavailable');return 2

if __name__=='__main__':raise SystemExit(main())
