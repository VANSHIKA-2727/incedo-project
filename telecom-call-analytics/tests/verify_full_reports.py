"""Independent source-to-report verifier, using only Python's standard library.
JSON groups are decoded one at a time to avoid materializing a 185k-group report.
Usage: python3 tests/verify_full_reports.py [--sanitized] [--directory EXISTING]
"""
import argparse
import collections
import csv
import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile

DIMS=['operator','city','tower','network','reason','hour','date','operator_city','operator_network','tower_network','reason_network']
FILES=['operator_analytics','city_analytics','tower_analytics','network_analytics','drop_reason_analytics','hourly_analytics','daily_analytics',
       'operator_city_analytics','operator_network_analytics','tower_network_analytics','reason_network_analytics']
SOURCE=Path('data/dropped_call_records.csv')
EXPECTED_HASH='2d5bc303e966cc283f727c6636d6550410c39cada36741b9c10d7ba5e9d34544'
def check(ok,message='Report verification failed'):
    if not ok: raise AssertionError(message)
def close(a,b):
    check(a is not None and math.isfinite(float(a)) and math.isclose(float(a),b,rel_tol=1e-10,abs_tol=1e-9),'Numeric discrepancy (values withheld)')
def reject_constant(_):raise ValueError('Nonstandard JSON constant')
def unique(pairs):
    d={}
    for k,v in pairs:
        check(k not in d,'Duplicate JSON object key');d[k]=v
    return d

class StreamJSON:
    """Incremental standard JSONDecoder, with object traversal for group arrays."""
    def __init__(self,file,callback):
        self.file=file;self.buf='';self.pos=0;self.eof=False;self.callback=callback
        self.decoder=json.JSONDecoder(parse_constant=reject_constant,object_pairs_hook=unique)
    def fill(self):
        self.buf=self.buf[self.pos:];self.pos=0
        data=self.file.read(65536)
        if not data:self.eof=True
        self.buf+=data
    def peek(self):
        while True:
            while self.pos<len(self.buf) and self.buf[self.pos] in ' \r\n\t':self.pos+=1
            if self.pos<len(self.buf):return self.buf[self.pos]
            if self.eof:return ''
            self.fill()
    def take(self,c):
        check(self.peek()==c,'JSON punctuation mismatch');self.pos+=1
    def atom(self):
        self.peek()
        while True:
            try:v,end=self.decoder.raw_decode(self.buf,self.pos)
            except json.JSONDecodeError:
                if self.eof:raise
                self.fill();continue
            if end==len(self.buf) and not self.eof:self.fill();continue
            self.pos=end;return v
    def value(self,path=()):
        char=self.peek()
        if char=='{':
            self.take('{');d={}
            if self.peek()=='}':self.take('}');return d
            while True:
                key=self.atom();check(isinstance(key,str) and key not in d,'Invalid JSON key')
                self.take(':');d[key]=self.value(path+(key,))
                if self.peek()=='}':self.take('}');return d
                self.take(',')
        if char=='[':
            self.take('[');result=[];count=0
            if self.peek()==']':self.take(']');return {'streamed_count':0} if path and path[-1]=='groups' else []
            while True:
                if path and path[-1]=='groups':
                    self.callback(path[-2],self.atom(),count);count+=1
                else:result.append(self.value(path))
                if self.peek()==']':self.take(']');return {'streamed_count':count} if path and path[-1]=='groups' else result
                self.take(',')
        return self.atom()

def reference():
    groups={d:{} for d in DIMS};phones=set();ids=set();stamps=[];n=0
    overall=[0,0.0,0.0,math.inf,-math.inf,math.inf,-math.inf]
    def add(a,d,s):
        a[0]+=1;a[1]+=d;a[2]+=s;a[3]=min(a[3],d);a[4]=max(a[4],d);a[5]=min(a[5],s);a[6]=max(a[6],s)
    with SOURCE.open(newline='',encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            check(None not in r and all(v and v.strip() for v in r.values()),'Unexpected rejected source row')
            check(r['drop_id'] not in ids,'Duplicate source ID');ids.add(r['drop_id'])
            check(re.fullmatch(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}',r['timestamp']),'Timestamp syntax')
            datetime.datetime.strptime(r['timestamp'],'%Y-%m-%d %H:%M:%S')
            limits={'drop_id':64,'timestamp':19,'operator':32,'calling_number':32,'called_number':32,'tower_id':64,'city':128,'drop_reason':64,'network_type':16}
            check(all(len(r[k].encode())<=limit for k,limit in limits.items()),'Capacity rejection')
            op,city,tower,net,reason=(r[k] for k in ['operator','city','tower_id','network_type','drop_reason'])
            check(op in {'MTN','Airtel','Glo','9mobile'} and net in {'2G','3G','4G','5G'} and
                  reason in {'weak_signal','network_congestion','tower_overload','equipment_failure','interference','handover_failure'},'Unexpected source warning')
            d=float(r['call_duration_before_drop']);s=float(r['signal_strength_dbm'])
            check(math.isfinite(d) and 0<=d<=86400 and math.isfinite(s) and -150<=s<=0,'Source range warning')
            n+=1;add(overall,d,s);stamps.append(r['timestamp']);phones.update([r['calling_number'],r['called_number']])
            keys=[(op,),(city,),(tower,op,city),(net,),(reason,),(r['timestamp'][11:13],),(r['timestamp'][:10],),
                  (op,city),(op,net),(tower,op,city,net),(reason,net)]
            for name,key in zip(DIMS,keys):
                if key not in groups[name]:groups[name][key]=[0,0.,0.,math.inf,-math.inf,math.inf,-math.inf]
                add(groups[name][key],d,s)
    ordered={name:sorted(values,key=lambda key:(-values[key][0],key)) for name,values in groups.items()}
    return n,overall,groups,ordered,phones,stamps

def privacy(value,phones):
    if isinstance(value,str):check(value not in phones,'Phone value found (withheld)')
    elif isinstance(value,dict):
        check('calling_number' not in value and 'called_number' not in value,'Phone field found')
        for item in value.values():privacy(item,phones)
    elif isinstance(value,list):
        for item in value:privacy(item,phones)
def metric(m,expected,unit):
    check(m['unit']==unit and isinstance(m['available'],bool),'Metric schema')
    check(m['available']==(expected is not None),'Metric availability')
    if expected is None:check(m['value'] is None and isinstance(m.get('reason'),str),'Unavailable metric')
    else:close(m['value'],expected)
def measurement(m,a,signal=False):
    check(m['observations']==a[0],'Observation count')
    unit='dBm' if signal else 'seconds'
    values=(a[5],a[6],a[2]/a[0]) if signal else (a[3],a[4],a[1]/a[0])
    for key,v in zip(['minimum','maximum','mean'],values):metric(m[key],v,unit)
def csv_measurement(row,prefix,a,signal=False):
    check(int(row[prefix+'_observations'])==a[0],'CSV observations')
    values=(a[5],a[6],a[2]/a[0]) if signal else (a[3],a[4],a[1]/a[0])
    for key,value in zip(['minimum','maximum','mean'],values):
        close(row[prefix+'_'+key],value);check(row[prefix+'_'+key+'_available']=='true')

def verify(directory):
    n,overall,groups,ordered,phones,stamps=reference();seen=collections.Counter()
    def group(name,g,index):
        check(name in groups and index<len(ordered[name]),'Unknown/excess group')
        key=ordered[name][index];a=groups[name][key];count=a[0]
        check(g['identity']==list(key),'Identity/ranking discrepancy')
        check(g['counts']=={'total_records':count,'observed_success':0,'observed_dropped':count,'observed_failed':0},'Group status counts')
        metric(g['incident_share'],100*count/n,'percent');check(g['incident_share_denominator']==n)
        measurement(g['duration_before_drop'],a);measurement(g['duration_all_status_recorded'],a);measurement(g['signal_reported_dbm'],a,True)
        for rate in g['attempt_rates'].values():metric(rate,None,'percent')
        check(g['rate_denominator_attempts'] is None);privacy(g,phones);seen[name]+=1
    with (directory/'analysis.json').open(encoding='utf8') as f:
        decoder=StreamJSON(f,group);j=decoder.value();check(decoder.peek()=='','Trailing JSON content')
    check(j['schema_version']=='1.0.0' and j['dataset']['type']=='dropped_only')
    check(j['dataset']['source_name']==SOURCE.name and j['dataset']['data_origin']=='synthetic_telecom_incident_dataset')
    check(not j['dataset']['attempts_complete'] and not j['dataset']['rates_eligible'] and j['dataset']['accepted_records']==n)
    check(j['import_statistics']==dict(total_rows=n,valid_records=n,invalid_records=0,malformed_records=0,duplicate_ids=0,
                                     missing_required_fields=0,warning_records=0,file_io_errors=0))
    check(j['overall_analytics']['counts']==dict(total_records=n,observed_success=0,observed_dropped=n,observed_failed=0))
    for m in j['overall_analytics']['attempt_rates'].values():metric(m,None,'percent')
    check(j['overall_analytics']['rate_denominator_attempts'] is None)
    measurement(j['duration_analytics']['before_drop'],overall);measurement(j['duration_analytics']['all_status_recorded'],overall)
    for label in ['successful_call','failed_attempt_recorded']:
        check(j['duration_analytics'][label]['observations']==0)
        for key in ['minimum','maximum','mean']:metric(j['duration_analytics'][label][key],None,'seconds')
    measurement(j['signal_analytics'],overall,True)
    temporal=j['temporal_analytics'];check(temporal['earliest_timestamp']==min(stamps) and temporal['latest_timestamp']==max(stamps))
    check(temporal['peak_incident_hour']==ordered['hour'][0][0] and temporal['peak_incident_date']==ordered['date'][0][0])
    all_tables={**j['grouped_analytics'],**{k:temporal[k] for k in ['hour','date']},**j['composite_analytics']}
    check(set(all_tables)==set(DIMS))
    for name,t in all_tables.items():
        check(t['total_groups']==t['included_groups']==t['groups']['streamed_count']==seen[name]==len(groups[name]) and not t['truncated'])
    required={'complete_attempted_call_denominator_unavailable','source_is_synthetic_not_verified_production_telemetry',
              'recorded_reasons_are_dataset_labels_not_confirmed_root_causes','incident_counts_do_not_establish_comparative_network_reliability',
              'network_counters_traffic_exposure_and_infrastructure_logs_not_included','timestamp_timezone_unspecified_and_missing_periods_have_unknown_coverage',
              'incident_shares_are_not_attempt_based_rates','dropped_incidents_only_success_failure_and_drop_rates_unavailable'}
    check(required<=set(j['limitations']));check(j['report_metadata']['canonical_full_report']);privacy(j,phones)
    for name,stem in zip(DIMS,FILES):
        with (directory/(stem+'.csv')).open(newline='',encoding='utf8') as f:
            reader=csv.DictReader(f);check(len(reader.fieldnames)==len(set(reader.fieldnames)))
            count=0
            for i,r in enumerate(reader):
                check(None not in r and all(v is not None for v in r.values()),'CSV column consistency')
                key=ordered[name][i];a=groups[name][key];count+=1
                check([r[f'identity_{j}'] for j in range(1,5)]==list(key)+['']*(4-len(key)))
                check(int(r['identity_part_count'])==len(key))
                check([int(r[k]) for k in ['total_records','observed_success','observed_dropped','observed_failed']]==[a[0],0,a[0],0])
                close(r['incident_share_percent'],100*a[0]/n);check(r['incident_share_available']=='true')
                csv_measurement(r,'duration_before_drop_seconds',a);csv_measurement(r,'duration_all_status_seconds',a);csv_measurement(r,'signal_reported_dbm',a,True)
                for rate in ['success','drop','failure']:check(r[rate+'_rate_percent']=='' and r[rate+'_rate_available']=='false')
                privacy(list(r.values()),phones)
            check(count==len(groups[name]),'CSV incomplete group set')
    with (directory/'overall_summary.csv').open(newline='',encoding='utf8') as f:
        reader=csv.DictReader(f);rows=list(reader);check(len(rows)==1);r=rows[0]
        check([int(r[k]) for k in ['total_records','observed_success','observed_dropped','observed_failed']]==[n,0,n,0])
        csv_measurement(r,'duration_before_drop_seconds',overall);csv_measurement(r,'signal_reported_dbm',overall,True)
        check(r['attempts_complete']=='false' and r['rates_eligible']=='false')
        for rate in ['success','drop','failure']:check(r[rate+'_rate_percent']=='' and r[rate+'_rate_available']=='false')
        privacy(list(r.values()),phones)
    terminal=(directory/'summary.txt').read_text(encoding='utf8')
    check(f'Analysed: {n}' in terminal and f'Observed DROPPED: {n}' in terminal)
    for label,a,signal in [('Duration before drop (seconds)',overall,False),('Mean reported signal dBm (not linear power)',overall,True)]:
        line=next(line for line in terminal.splitlines() if line.startswith(label+':'))
        values=re.search(r'observations=(\d+) min=(\S+) max=(\S+) mean=(\S+)',line).groups()
        check(int(values[0])==a[0])
        expected=(a[5],a[6],a[2]/a[0]) if signal else (a[3],a[4],a[1]/a[0])
        for actual,wanted in zip(values[1:],expected):close(actual,wanted)
    terminal_lines=terminal.splitlines()
    for name in DIMS:
        heading=f'{name}: displayed={min(10,len(groups[name]))} total_groups={len(groups[name])}'
        start=next(i for i,line in enumerate(terminal_lines) if line.startswith(heading))
        for index,key in enumerate(ordered[name][:10]):
            identity=' / '.join(json.dumps(part,ensure_ascii=False) for part in key)
            line=terminal_lines[start+1+index]
            check(line.startswith(identity+' records='),'Terminal ranking/identity mismatch')
            values=re.search(r'records=(\d+) success=(\d+) drops=(\d+) failed=(\d+) incident_share_percent=(\S+) duration_before_drop_mean_seconds=(\S+) mean_reported_dbm=(\S+) success/drop/failure_rate_percent=(\S+)',line).groups()
            a=groups[name][key]
            check(list(map(int,values[:4]))==[a[0],0,a[0],0])
            close(values[4],100*a[0]/n);close(values[5],a[1]/a[0]);close(values[6],a[2]/a[0])
            check(values[7]=='unavailable/unavailable/unavailable')
    tokens=re.findall(r'\+?\d{10,16}(?!\d)',terminal)
    check(not (set(tokens)&phones),'Phone value found in terminal (withheld)')
    check('/Users/' not in terminal and '/Users/' not in json.dumps(j))
    check(not list(directory.glob('*.tmp')))
    print(f'PASS: full reports independently verified: {n} records; {sum(seen.values())} groups / 11 dimensions; JSON, CSV, terminal, metrics, ranks, availability and privacy agree')
    return {str(p):p.stat().st_size for p in sorted(directory.iterdir())}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--sanitized',action='store_true');parser.add_argument('--directory',type=Path)
    args=parser.parse_args();before=hashlib.sha256(SOURCE.read_bytes()).hexdigest();check(before==EXPECTED_HASH,'Source hash differs; no modification attempted')
    if args.directory:directory=args.directory
    else:
        parent=Path(tempfile.mkdtemp(prefix='phase5-sanitized-' if args.sanitized else 'phase5-regular-',dir='reports'))
        directory=parent/'all';executable='build/call_analytics_sanitize' if args.sanitized else 'build/call_analytics'
        p=subprocess.run([executable,'--input',str(SOURCE),'--format','all','--output-dir',str(directory)],capture_output=True)
        check(p.returncode==0 and not p.stdout and not p.stderr,'Production full CLI failed')
    sizes=verify(directory)
    executable='build/call_analytics_sanitize' if args.sanitized else 'build/call_analytics'
    collision=subprocess.run([executable,'--input',str(SOURCE),'--format','terminal','--top','0','--output',str(SOURCE)],capture_output=True)
    check(collision.returncode==5 and not collision.stdout,'Original input collision was not refused')
    check(not list(SOURCE.parent.glob('.call-report-*.tmp')),'Collision left a temporary file')
    print('PASS: CLI refused output onto original input')
    after=hashlib.sha256(SOURCE.read_bytes()).hexdigest();check(before==after,'Source integrity mismatch')
    metadata={'directory':str(directory),'sanitized':args.sanitized,'files':sizes,'sha256':after}
    target=Path('build/phase5_reports_sanitized.json' if args.sanitized else 'build/phase5_reports_regular.json');target.write_text(json.dumps(metadata,indent=2)+'\n')
    print(json.dumps(metadata,indent=2));print('PASS: original SHA-256 unchanged')
if __name__=='__main__':main()
