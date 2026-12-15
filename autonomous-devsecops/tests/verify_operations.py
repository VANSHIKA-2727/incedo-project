"""Opt-in REAL controlled Docker verification. No hosted CI or image publication.

.venv/bin/python tests/verify_operations.py --authorize
Creates only scoped temporary demo containers and removes them in finally.
"""
import argparse
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from operations.docker_runtime import build_demo,start_demo,inspect_container,stop_container,DockerError
from operations.monitoring import health_check
from backend.operations_scan import operations_report
from backend.project_inspector import save_report
from scanners.image_scan import scan_demo_image


def verify(*,authorized=False):
    if authorized is not True:raise ValueError('Explicit demo build/deployment authorization required')
    image=build_demo(authorized=True)
    image_scan=scan_demo_image(image['image_id'])
    if not image_scan['status'].startswith('completed_'):raise RuntimeError('Actual image scan incomplete')
    image_path=save_report(image_scan,ROOT/'reports')
    print('Image:',image['image_id']);print('Image findings:',image_scan['finding_count'],'report:',image_path)
    reports={};containers=[]
    try:
        for scenario in ('healthy','missing-config'):
            created=start_demo(image['image_id'],scenario=scenario,authorized=True);cid=created['container_id'];containers.append(cid)
            expected='healthy' if scenario=='healthy' else 'unhealthy'
            for _ in range(20):
                if inspect_container(cid)['health_status']==expected and health_check(cid)['data']['observed_status']==expected:break
                time.sleep(1)
            else:raise RuntimeError('Actual scenario did not reach its expected Docker/HTTP health state')
            report=operations_report(cid,duration=30,interval=5)
            if report['target']['image_id']!=image_scan['image']['image_id']:raise RuntimeError('Image evidence does not match container')
            report['image_scan']=image_scan  # Shared actual scan, same immutable image; no recomputation or invented data.
            path=save_report(report,ROOT/'reports');reports[scenario]=path
            samples=report['monitoring']['samples']
            expected_code=200 if scenario=='healthy' else 503
            if not samples or not all(s['health']['data']['http_status']==expected_code for s in samples):raise RuntimeError('Unexpected actual HTTP evidence')
            if not any((s['metrics']['data'] or {}).get('cpu_percent') is not None for s in samples):raise RuntimeError('Actual CPU metrics missing')
            if not report['logs']['data']:raise RuntimeError('Actual logs missing')
            if scenario=='healthy' and report['incidents']:raise RuntimeError('Healthy scenario raised unexpected incidents')
            if scenario=='missing-config' and not {'application_http_5xx','application_error_logs'} <= {i['code'] for i in report['incidents']}:
                raise RuntimeError('Unhealthy operational symptoms were not detected')
            print(scenario+': '+report['overall_status']+'; samples='+str(len(samples))+'; incidents='+','.join(i['code'] for i in report['incidents'])+'; report='+str(path))
    finally:
        cleanup_errors=[]
        for cid in containers:
            try:stop_container(cid,remove=True)
            except DockerError:cleanup_errors.append(cid)
        if cleanup_errors:raise RuntimeError('Some owned verification containers could not be removed; inspect the local ownership registry')
    print('PASS: real healthy/unhealthy evidence, image scanning, log collection and scoped container cleanup')
    return reports


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--authorize',action='store_true');args=parser.parse_args()
    try:verify(authorized=args.authorize)
    except (DockerError,OSError,ValueError,RuntimeError):
        print('Real verification incomplete; check engine, consent, ownership registry and normalized reports.',file=sys.stderr);raise SystemExit(1)
