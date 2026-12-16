"""Local equivalent of CI: real tests, production-source checks, safe image build/scan, gate.

No deployments, pushes or remote workflow triggers. Build requires explicit consent.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
import tempfile
import hashlib

from backend.project_inspector import save_report
from backend.security_scan import scan_project
from backend.remediation import read_regular
from backend.security_gate import evaluate_gate
from operations.docker_runtime import ROOT,build_demo,DockerError
from scanners.image_scan import scan_demo_image


def scan_dashboard():
    """Include root frontend files without accidentally scanning controlled insecure fixtures."""
    names=('app.py','dashboard.py','requirements.txt','.streamlit/config.toml')
    with tempfile.TemporaryDirectory(prefix='devsecops-dashboard-ci-') as temporary:
        target=Path(temporary);hashes={}
        for name in names:
            data=read_regular(ROOT,name,100000);path=target/name
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
            hashes[name]=hashlib.sha256(data).hexdigest()
        report=scan_project(target)
        report.update(ci_scope='dashboard_selected_files',source_file_hashes=hashes,
                      source_origin='selected trusted frontend files; no fixtures, credentials or uploads')
        return report


def run_ci(*,authorize_build=False,output_dir='reports'):
    if authorize_build is not True:raise ValueError('Explicit trusted image build consent required')
    started=time.monotonic()
    output=Path(output_dir);output.mkdir(parents=True,exist_ok=True)
    # Discard routine test stdout/stderr here; unittest reports may contain fixture values.
    # CI artifacts contain only exit status and duration. Run the test command separately for developer details.
    test_start=time.monotonic()
    try:
        result=subprocess.run([sys.executable,'-W','error::DeprecationWarning','-W','error::ResourceWarning',
            '-m','backend.test_check','--output',str((output/'test-results.json').resolve())],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120,check=False)
        tests={'passed':result.returncode==0,'exit_code':result.returncode,'duration_seconds':round(time.monotonic()-test_start,3)}
    except subprocess.TimeoutExpired:tests={'passed':False,'exit_code':None,'duration_seconds':round(time.monotonic()-test_start,3),'reason':'test_timeout'}
    diagnostics=output/'test-results.json'
    if diagnostics.is_file():
        try:tests['summary']=json.loads(diagnostics.read_text())
        except (OSError,ValueError):pass
    source=[]
    # All current production application code and workflow config. Test fixtures have their own verification job.
    for name in ('demo_app','backend','scanners','operations','ai','.github'):
        target=ROOT.parent/'.github' if name=='.github' and (ROOT.parent/'.github').is_dir() else ROOT/name
        report=scan_project(target)
        report['ci_scope']=name;source.append(report)
    source.append(scan_dashboard())
    image=None;build=None
    try:
        build=build_demo(authorized=True);image=scan_demo_image(build['image_id'])
    except (DockerError,OSError,ValueError):image={'status':'failed','finding_count':None,'findings':[],'reason':'image_build_or_scan_unavailable'}
    gate=evaluate_gate(source,image,tests_passed=tests['passed'])
    report={'schema_version':'1.0','tests':tests,'source_reports':source,'image_build':build,'image_scan':image,'gate':gate,
            'actual_duration_seconds':round(time.monotonic()-started,3),
            'scope':['demo_app','backend','scanners','operations','ai','.github','dashboard_selected_files'],
            'limitations':['Controlled insecure fixtures are verified separately, never used to waive production/image findings.',
                           'No deployment, image publication, repository mutation or hosted CI run.']}
    path=save_report(report,output)
    return report,path


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--authorize-build',action='store_true');parser.add_argument('--output-dir',default='reports')
    args=parser.parse_args(argv)
    try:report,path=run_ci(authorize_build=args.authorize_build,output_dir=args.output_dir)
    except (OSError,ValueError):print('CI equivalent could not run; verify authorization and local tools.',file=sys.stderr);return 2
    print('Essential tests: '+('passed' if report['tests']['passed'] else 'failed'))
    for item in report['tests'].get('summary',{}).get('diagnostics',[]):print(json.dumps(item))
    print('Policy: '+report['gate']['status']+'; reasons='+','.join(report['gate']['reasons']))
    print('Sanitized report: '+str(path))
    return 0 if report['gate']['status']=='passed' else 1


if __name__=='__main__':raise SystemExit(main())
