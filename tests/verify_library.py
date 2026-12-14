"""Focused archive/external-client checks; existing suites cover analytics semantics."""
import argparse
import csv
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent.parent

def command(args,**kwargs):
    return subprocess.run(args,check=True,capture_output=True,text=True,**kwargs)

def check(ok,message):
    if not ok:raise AssertionError(message)

def symbols(path):
    defined=set()
    for line in command(['nm','-g',str(path)]).stdout.splitlines():
        match=re.search(r'\b([A-Za-z])\s+(\S+)$',line)
        if match and match[1].upper()!='U':
            defined.add(match[2][1:] if match[2].startswith('_') else match[2])
    return defined

def run_example(executable,path,expected,code=0):
    result=subprocess.run([str(executable),str(path)],capture_output=True,text=True)
    check(result.returncode==code,'External example exit mismatch')
    check(expected in result.stdout if code==0 else bool(result.stderr),'External example result mismatch')
    check('runtime error:' not in result.stderr and 'AddressSanitizer' not in result.stderr,'Sanitizer finding')
    check('PRIVATE_' not in result.stdout+result.stderr,'Private identifier exposed')
    if code==0:check('Drop rate (percent): unavailable' in result.stdout,'Incident-only rate changed')
    return result

def verify(sanitized=False):
    library=ROOT/('build/sanitize/libcallanalytics.a' if sanitized else 'build/libcallanalytics.a')
    members=[name for name in command(['ar','-t',str(library)]).stdout.splitlines() if not name.startswith('__.SYMDEF')]
    check(sorted(members)==sorted(['csv_parser.o','call_validator.o','call_analytics.o','call_report.o']),'Unexpected archive members')
    exports=symbols(library)
    expected=set()
    for header in (ROOT/'include').glob('*.h'):
        text=re.sub(r'/\*.*?\*/','',header.read_text(),flags=re.S)
        expected.update(re.findall(r'\b([a-z][a-z0-9_]*)\s*\((?!\s*\*)[^;{}]*\)\s*;',text))
    check(expected<=exports,'Missing public API exports: '+str(expected-exports))
    check('main' not in exports and not any('test_' in name or name.startswith('publish_report_') for name in exports),'Application/test code in archive')
    if sanitized:
        for member in members:
            undefined=command(['nm','-u',str(ROOT/'build/sanitize/obj'/member)]).stdout
            check('asan' in undefined and 'ubsan' in undefined,'Library member missing instrumentation: '+member)
    cli=ROOT/('build/call_analytics_sanitize' if sanitized else 'build/call_analytics')
    check({'load_call_records','generate_analytics_summary','write_call_report_with_options'}<=symbols(cli),'CLI library functions not linked')
    with tempfile.TemporaryDirectory(prefix='telecom-external-client-') as temp:
        directory=Path(temp);headers=directory/'include';headers.mkdir()
        for header in (ROOT/'include').glob('*.h'):(headers/header.name).write_bytes(header.read_bytes())
        source=directory/'client.c';source.write_bytes((ROOT/'examples/basic_usage.c').read_bytes())
        executable=directory/'client'
        flags=['-g','-O1','-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer'] if sanitized else ['-O2']
        # Only copied public headers + a copied external main + the archive.
        command([*shlex.split(os.environ.get('CC','clang')),'-std=c11','-Wall','-Wextra','-Wpedantic','-Werror',*flags,
                 '-I',str(headers),str(source),str(library),'-lm','-o',str(executable)],cwd=directory)
        small=run_example(executable,ROOT/'tests/fixtures/normal.csv','Accepted: 1; rejected: 0')
        check('320.000000' in small.stdout and '-102.000000' in small.stdout,'Small-fixture means')
        run_example(executable,ROOT/'tests/fixtures/header_only.csv','Accepted: 0; rejected: 0')
        run_example(executable,directory/'missing.csv','',3)
        run_example(executable,ROOT/'tests/fixtures/missing_header.csv','',3)
        sample_path=ROOT/'data/dropped_call_records.csv'
        if sample_path.is_file():
            sample=run_example(executable,sample_path,'',0)
            with sample_path.open(newline='') as stream:
                count=sum(1 for _ in csv.DictReader(stream))
            check(f'Accepted: {count}; rejected: 0' in sample.stdout,'Sample record count')
        else:
            print('SKIP: optional original sample absent; use --full verification once supplied')
        # Demonstrate caller-selected external non-sample data using existing contract.
        custom=directory/'custom.csv'
        rows=list(csv.reader((ROOT/'tests/fixtures/normal.csv').open(newline='')))
        rows[1][0]='USER-EXTERNAL';rows[1][2]='NorthstarTel';rows[1][6]='Reykjavík'
        rows[1][7]='901';rows[1][9]='-55';rows[1][10]='NR-SA'
        with custom.open('w',newline='') as stream:csv.writer(stream).writerows(rows)
        result=subprocess.run([str(executable),str(custom)],capture_output=True,text=True)
        check(result.returncode==6 and 'Accepted: 1; rejected: 0' in result.stdout,'External compatible categories/path')
    print(f'PASS: {"sanitized" if sanitized else "normal"} archive: four modules, {len(expected)} public functions, no main/test/CLI helpers; external header-only client links and handles sample/small/empty/custom/error inputs')

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--sanitize',action='store_true');args=parser.parse_args()
    verify()
    if args.sanitize:verify(True)
