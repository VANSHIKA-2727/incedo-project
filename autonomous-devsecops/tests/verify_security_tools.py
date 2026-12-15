"""Optional REAL scanner verification. Never executes or installs inspected projects.

Run from the repository root: .venv/bin/python tests/verify_security_tools.py
Requires the installed scanner tools and an available official Trivy database.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.security_scan import scan_project
from backend.project_inspector import save_report


def contents(directory):
    return {str(p.relative_to(directory)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob('*') if p.is_file() and '__pycache__' not in p.parts and 'instance' not in p.parts}


def verify():
    fixture=ROOT/'tests/fixtures/security';demo=ROOT/'demo_app'
    baseline={str(p):contents(p) for p in (fixture,demo)}
    marker=re.search(r'DEVSECOPS_TEST_ONLY_[A-F0-9]{32}',(fixture/'synthetic-secret.txt').read_text()).group()
    saved=[]
    def scan(project,label):
        report=scan_project(project)
        # Never print raw scanner output, source excerpts or synthetic token values.
        if report['overall_status']!='completed':
            path=save_report(report,ROOT/'reports')
            raise RuntimeError('Real scan incomplete; inspect normalized report: '+str(path))
        text=json.dumps(report)
        if marker in text:raise RuntimeError('Secret redaction verification failed')
        path=save_report(report,ROOT/'reports');saved.append(path)
        print(label+': '+str(len(report['findings']))+' observed findings; report='+str(path))
        return report
    fixture_report=scan(fixture,'security fixtures')
    observed={(f['category'],f['rule_id'] or f['vulnerability_id']) for f in fixture_report['findings']}
    expected={('sast','python-sql-string-concat'),('dependency','CVE-2024-47081'),
              ('configuration','DS-0002'),('secret','devsecops-synthetic-token')}
    if not expected <= observed:raise RuntimeError('An expected fixture category was not detected; do not replace this expectation with fabricated results')
    scan(demo,'safe demo')  # Do not assume safe demo must have zero findings.
    with tempfile.TemporaryDirectory(prefix='devsecops-js-') as temporary:
        project=Path(temporary)
        (project/'package.json').write_text(json.dumps({'name':'synthetic-js-demo','version':'1.0.0','dependencies':{'express':'4.17.1'}}))
        (project/'package-lock.json').write_text(json.dumps({'name':'synthetic-js-demo','version':'1.0.0','lockfileVersion':3,
            'packages':{'':{'name':'synthetic-js-demo','version':'1.0.0','dependencies':{'express':'4.17.1'}},'node_modules/express':{'version':'4.17.1'}}}))
        (project/'app.js').write_text('// Scan only. Never executed.\nfunction parseDemo(input) { return eval(input); }\n')
        js=scan(project,'temporary JavaScript fixture')
        if js['project_metadata']['languages']!=['JavaScript']:raise RuntimeError('Cross-project metadata mismatch')
        if not any(f['rule_id']=='javascript-dynamic-eval' for f in js['findings']):raise RuntimeError('JS rule did not detect expected pattern')
        if js['project_id']==fixture_report['project_id']:raise RuntimeError('Project evidence isolation failed')
    with tempfile.TemporaryDirectory(prefix='devsecops-c-') as temporary:
        project=Path(temporary)
        (project/'sample.c').write_text('void demo(char *input) { char buf[8]; strcpy(buf, input); gets(buf); }\n')
        (project/'sample.cpp').write_text('void cppdemo(char *input) { char dst[8]; strcat(dst, input); }\n')
        unsafe=scan_project(project,['sast'])
        if unsafe['overall_status']!='completed' or len(unsafe['findings'])!=3 or {f['rule_id'] for f in unsafe['findings']}!={'c-cpp-unsafe-gets','c-cpp-unbounded-string-copy'}:
            raise RuntimeError('C/C++ pattern verification failed')
        (project/'sample.c').write_text('void demo(char *input) { char buf[8]; snprintf(buf, sizeof(buf), "%s", input); }\n')
        (project/'sample.cpp').unlink()
        bounded=scan_project(project,['sast'])
        if bounded['overall_status']!='completed' or bounded['findings']:raise RuntimeError('C bounded comparison produced an unexpected finding')
        print('PASS: C/C++ pattern rules detected three calls; bounded comparison returned zero; source never executed')
    if baseline!={str(p):contents(p) for p in (fixture,demo)}:raise RuntimeError('A scanned source changed')
    print('PASS: four expected fixture categories, cross-project evidence, secret omission and unchanged sources')
    return saved


if __name__=='__main__':
    try:verify()
    except (RuntimeError,OSError,ValueError) as error:
        print(str(error),file=sys.stderr);raise SystemExit(1)
