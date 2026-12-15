"""Actual CLI subprocess tests. All generated fixtures and outputs are temporary."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

EXE=Path(sys.argv[1] if len(sys.argv)>1 else 'build/call_analytics').resolve()
FAULT=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
checks=0

def check(ok,message='CLI assertion failed'):
    if not ok: raise AssertionError(message)

def run(*args,code=0,exe=EXE,env=None):
    global checks
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,env=env)
    check(p.returncode==code,f'Exit {p.returncode} != {code}; stderr={p.stderr.decode(errors="replace")}')
    check(b'PRIVATE_' not in p.stdout+p.stderr,'Privacy failure (values withheld)')
    check(b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr,'Sanitizer failure')
    checks+=1
    return p

def strict(data):
    return json.loads(data,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Nonstandard constant')))

header=['drop_id','timestamp','operator','calling_number','called_number','tower_id','city',
        'call_duration_before_drop','drop_reason','signal_strength_dbm','network_type']
def records():
    return [[f'SIM{i}','2024-02-29 23:59:59',op,'PRIVATE_CALLER','PRIVATE_CALLEE','T1',city,duration,reason,signal,'4G']
            for i,(op,city,duration,reason,signal) in enumerate([
                ('MTN','Lagos',120,'weak_signal',-105),('Airtel','Abuja',80,'network_congestion',-85),
                ('MTN','Lagos',100,'weak_signal',-100),('Glo','Kano',200,'equipment_failure',-90),
                ('MTN','Lagos',150,'tower_overload',-95)])]
def fixture(path,rows,synthetic=False):
    with path.open('w',newline='',encoding='utf8') as f:
        writer=csv.writer(f);writer.writerow(header+(['call_status'] if synthetic else []));writer.writerows(rows)

def tables(j):
    return {**j['grouped_analytics'],**{k:j['temporal_analytics'][k] for k in ['hour','date']},**j['composite_analytics']}

with tempfile.TemporaryDirectory(prefix='telecom-cli-') as tmp:
    base=Path(tmp);source=base/'input.csv';fixture(source,records());before=hashlib.sha256(source.read_bytes()).hexdigest()
    run('--help');run('--version')
    for args in [[],['--input'],['--unknown'],['--input',source,'--format','xml'],
                 ['--input',source,'--dataset-type','other'],['--input',source,'--complete-attempts'],
                 ['--input',source,'--format','csv'],['--input',source,'--format','all'],
                 ['--input',source,'--format','json','--output-dir',base/'bad'],
                 ['--input',source,'--output',base/'x','--output-dir',base/'y'],
                 ['--input',source,'--input',source],['--help','--input',source],['--input',source,'--force']]:
        run(*args,code=2)
    for top in ['-1','+1','x','1.2','999999999999999999999999999999999999999999','']:
        run('--input',source,'--top',top,code=2)
    run('--input',base/'absent',code=3)
    run('--input',source,'--output',base/'missing'/'report.json','--format','json',code=5)
    run('--input',source,'--output-dir',base/'missing'/'set','--format','csv',code=5)
    p=run('--input',source,'--no-color');terminal=p.stdout.decode();check(not p.stderr)
    check('Analysed: 5' in terminal and 'Observed DROPPED: 5' in terminal)
    check('observations=5 min=80 max=200 mean=130' in terminal and 'mean=-95' in terminal)
    j=strict(run('--input',source,'--format','json').stdout)
    check(j['schema_version']=='1.0.0' and j['duration_analytics']['before_drop']['mean']['value']==130)
    check(j['signal_analytics']['mean']['value']==-95 and len(tables(j))==11)
    check(tables(j)['operator']['groups'][0]['counts']['observed_dropped']==3)
    check(tables(j)['operator']['groups'][0]['incident_share']['value']==60)
    check(not j['overall_analytics']['attempt_rates']['drop']['available'])
    check(j['dataset']['source_name']=='input.csv' and str(base) not in json.dumps(j))
    check(run('--input',source,'--format','json').stdout==run('--input',source,'--format','json','--top','0').stdout)
    for top in ['0','1','999']:
        text=run('--input',source,'--top',top).stdout.decode()
        check(f'displayed={min(int(top),3)} total_groups=3' in text)
    out=base/'one.json';run('--input',source,'--format','json','--output',out)
    check(strict(out.read_bytes())==j)
    run('--input',source,'--format','json','--output',out,code=5)
    for alias in [source,base/'symlink',base/'hardlink']:
        if alias.name=='symlink':alias.symlink_to(source)
        if alias.name=='hardlink':os.link(source,alias)
        run('--input',source,'--format','json','--output',alias,code=5)
    run('--input',source,'--format','json','--output',source.parent/'.'/source.name,code=5)
    for mode in ['csv','all']:
        directory=base/mode;run('--input',source,'--format',mode,'--output-dir',directory)
        check(len(list(directory.glob('*.csv')))==12)
        for file in directory.glob('*.csv'):
            with file.open(newline='') as f:
                rows=list(csv.reader(f));check(all(len(r)==len(rows[0]) for r in rows))
        overall=next(csv.DictReader((directory/'overall_summary.csv').open()))
        check(overall['total_records']=='5' and float(overall['duration_before_drop_seconds_mean'])==130)
        check(overall['drop_rate_percent']=='' and overall['drop_rate_available']=='false')
        if mode=='all':check(strict((directory/'analysis.json').read_bytes())==j and (directory/'summary.txt').read_text()==terminal)
        run('--input',source,'--format',mode,'--output-dir',directory,code=5)
    empty=base/'empty.csv';fixture(empty,[])
    for mode in ['terminal','json']:run('--input',empty,'--format',mode)
    ej=strict(run('--input',empty,'--format','json').stdout)
    check(ej['signal_analytics']['mean']['value'] is None and all(not t['groups'] for t in tables(ej).values()))
    run('--input',empty,'--format','csv','--output-dir',base/'emptyset')
    for file in (base/'emptyset').glob('*.csv'):
        with file.open(newline='') as f:rows=list(csv.DictReader(f))
        check(len(rows)==(1 if file.name=='overall_summary.csv' else 0))
    sim=base/'sim.csv';rows=records();statuses=['SUCCESS','SUCCESS','DROPPED','DROPPED','FAILED']
    for r,status in zip(rows,statuses):
        if status!='DROPPED':r[8]=''
        r.append(status)
    fixture(sim,rows,True)
    for complete in [False,True]:
        args=['--input',sim,'--dataset-type','synthetic-attempts','--format','json']+(['--complete-attempts'] if complete else [])
        sj=strict(run(*args).stdout);rates=sj['overall_analytics']['attempt_rates']
        check(sj['dataset']['rates_eligible']==complete)
        for key,expected in [('success',40),('drop',40),('failure',20)]:check(rates[key]['value']==(expected if complete else None))
        dest=base/('sim-complete' if complete else 'sim-incomplete')
        report_args=['--input',sim,'--dataset-type','synthetic-attempts','--format','all','--output-dir',dest]+(['--complete-attempts'] if complete else [])
        run(*report_args)
        check(strict((dest/'analysis.json').read_bytes())==sj)
        with (dest/'overall_summary.csv').open(newline='') as f:summary=next(csv.DictReader(f))
        for key,wanted in [('success',40),('drop',40),('failure',20)]:
            check(summary[key+'_rate_available']==('true' if complete else 'false'))
            check(float(summary[key+'_rate_percent'])==wanted if complete else summary[key+'_rate_percent']=='')
        check(('Success rate (%): 40' if complete else 'Success rate (%): unavailable') in (dest/'summary.txt').read_text())
    for name in ['semantic_mixed','semantic_warnings']:
        p=run('--input',Path('tests/fixtures')/(name+'.csv'),'--format','json',code=6)
        check(p.stderr and strict(p.stdout)['import_statistics']['invalid_records']==(4 if name=='semantic_mixed' else 0))
    special=base/'special.csv';rows=records()[:1];rows[0][2]='=SUM(1,2)';rows[0][6]='\t@evil\r\n"\\é';fixture(special,rows)
    sj=strict(run('--input',special,'--format','json',code=6).stdout)
    check(sj['grouped_analytics']['operator']['groups'][0]['identity']==['=SUM(1,2)'])
    check(sj['grouped_analytics']['city']['groups'][0]['identity']==[rows[0][6]])
    run('--input',special,'--format','all','--output-dir',base/'specialset',code=6)
    with (base/'specialset'/'operator_analytics.csv').open(newline='') as f:
        check(next(csv.DictReader(f))['identity_1']=="'=SUM(1,2)")
    with (base/'specialset'/'city_analytics.csv').open(newline='') as f:
        check(next(csv.DictReader(f))['identity_1']=="'"+rows[0][6])
    for label in ['+formula','-formula','@formula',' =formula','\x01formula','éclair','\u00a0=formula']:
        rows=records()[:1];rows[0][2]=label;fixture(special,rows)
        dest=base/('escape'+str(checks));run('--input',special,'--format','csv','--output-dir',dest,code=6)
        with (dest/'operator_analytics.csv').open(newline='') as f:check(next(csv.DictReader(f))['identity_1']=="'"+label)
    invalid=base/'encoding.csv';fixture(invalid,records()[:1]);invalid.write_bytes(invalid.read_bytes().replace(b'MTN',b'\xffTN'))
    p=run('--input',invalid,'--format','json',code=5);check(not p.stdout and b'UTF-8' in p.stderr)
    run('--input',invalid,'--format','all','--output-dir',base/'encoding-output',code=5)
    check(not (base/'encoding-output').exists())
    # A real failed stdout write, independent of filesystem permission/root behavior.
    with source.open('rb') as readonly:
        p=subprocess.run([str(EXE),'--input',str(source),'--format','json'],stdout=readonly,stderr=subprocess.PIPE)
        check(p.returncode==5);checks+=1
    # Dataset independence: arbitrary compatible input path and categories, no
    # Nigerian identifiers/phone syntax, and values outside observed sample ranges.
    user=base/'user-upload.csv'
    user_row=['USER-X','2026-12-01 00:00:00','NorthstarTel','PRIVATE_CALLER','PRIVATE_CALLEE',
              'SITE-ALPHA','Reykjavík',901,'radio_link_timeout',-55,'NR-SA']
    fixture(user,[user_row])
    uploaded=strict(run('--input',user,'--format','json',code=6).stdout)
    check(uploaded['import_statistics']['valid_records']==1 and uploaded['import_statistics']['invalid_records']==0)
    check(uploaded['grouped_analytics']['operator']['groups'][0]['identity']==['NorthstarTel'])
    check(uploaded['grouped_analytics']['city']['groups'][0]['identity']==['Reykjavík'])
    check(uploaded['grouped_analytics']['network']['groups'][0]['identity']==['NR-SA'])
    check(uploaded['duration_analytics']['before_drop']['mean']['value']==901)
    check(uploaded['signal_analytics']['mean']['value']==-55)
    check(not uploaded['overall_analytics']['attempt_rates']['drop']['available'])
    success=user_row.copy();success[0]='USER-Y';success[8]=''
    fixture(user,[success+['SUCCESS'],user_row+['DROPPED']],True)
    for complete in [False,True]:
        arguments=['--input',user,'--dataset-type','synthetic-attempts','--format','json']
        if complete:arguments.append('--complete-attempts')
        uploaded=strict(run(*arguments,code=6).stdout)
        check(uploaded['dataset']['rates_eligible']==complete)
        check(uploaded['overall_analytics']['attempt_rates']['success']['value']==(50 if complete else None))
        check(uploaded['overall_analytics']['attempt_rates']['drop']['value']==(50 if complete else None))
    check(hashlib.sha256(source.read_bytes()).hexdigest()==before,'Input changed')
    check(not list(base.rglob('*.tmp')),'Leaked temporary file')
    if FAULT:
        for kind,count in [('malloc',1),('open',14),('flush',14),('close',14),('link',14),('unlink',14)]:
            for at in range(count):
                dest=base/f'fault-{kind}-{at}'
                env=dict(os.environ,TELECOM_TEST_FAIL_KIND=kind,TELECOM_TEST_FAIL_AT=str(at))
                run('--input',source,'--format','all','--output-dir',dest,code=5,exe=FAULT,env=env)
                check(not dest.exists(),'Failed report set left behind')
                check(not list(base.rglob('*.tmp')),'Temporary file leaked')
            print(f'CLI injected {kind} failure positions: {count}')
        check(hashlib.sha256(source.read_bytes()).hexdigest()==before)
print(f'PASS: {checks} CLI subprocess cases (plus schema/numeric/privacy assertions)')
