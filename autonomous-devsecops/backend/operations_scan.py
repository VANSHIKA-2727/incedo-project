"""Bounded operational evidence for an already authorized, project-owned demo container."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import sys

from backend.project_inspector import save_report
from operations.docker_runtime import inspect_container,engine_info,PROJECT_ID,DockerError
from operations.monitoring import monitor,collect_logs
from operations.incident_detection import detect_incidents
from operations.evidence import evidence


def operations_report(container_id,*,duration=30,interval=5,image_scan=False,cpu_threshold=40,memory_threshold=85,consecutive=3):
    initial=inspect_container(container_id)
    measurements=monitor(container_id,duration=duration,interval=interval)
    logs=collect_logs(container_id)
    try:final=evidence('container_status','docker_inspect',container_id,inspect_container(container_id))
    except DockerError:final=evidence('container_status','docker_inspect',container_id,None,status='failed',reason='final_inspection_unavailable')
    evidence_items=[item for sample in measurements['samples'] for item in sample.values()]+[logs,final]
    incident_samples=measurements['samples']
    incidents=detect_incidents(incident_samples,logs,cpu_threshold=cpu_threshold,memory_threshold=memory_threshold,consecutive=consecutive)
    image=None
    if image_scan:
        from scanners.image_scan import scan_demo_image
        try:image=scan_demo_image(initial['image_id'])
        except (DockerError,OSError,ValueError):image={'status':'failed','reason':'image_scan_unavailable','finding_count':None,'findings':[]}
    statuses=[e['collection_status'] for e in evidence_items]
    complete_count=sum(s=='completed' for s in statuses)
    failed=any(s!='completed' for s in statuses) or image is not None and not image['status'].startswith('completed_')
    return {'schema_version':'1.0','project_id':PROJECT_ID,'timestamp':datetime.now(timezone.utc).isoformat(),
            'target':{'container_id':container_id,'image_id':initial['image_id'],'scenario':initial['scenario']},
            'deployment_status':'previously_created_owned_container','container_inspection':final,
            'engine':engine_info(),'image_scan':image,'monitoring':measurements,'logs':logs,
            'incidents':incidents,'evidence_ids':[e['evidence_id'] for e in evidence_items],
            'thresholds':{'cpu_percent':cpu_threshold,'memory_percent':memory_threshold,'consecutive_samples':consecutive},
            'overall_status':'partial' if failed and complete_count else 'failed' if failed else 'completed',
            'limitations':['Symptoms are deterministic observations; no physical or software root cause is confirmed.',
                           'An unhealthy application may have completely collected evidence; collection status is distinct from readiness.',
                           'No automatic remediation or restarts. Host metrics are not presented as container metrics.',
                           'Recent logs only (last five minutes); secrets are redacted with bounded text patterns, not a proof of anonymization.']}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--container',required=True);parser.add_argument('--duration',type=float,default=30)
    parser.add_argument('--interval',type=float,default=5);parser.add_argument('--image-scan',action='store_true')
    parser.add_argument('--cpu-threshold',type=float,default=40);parser.add_argument('--memory-threshold',type=float,default=85)
    parser.add_argument('--consecutive',type=int,default=3);parser.add_argument('--output-dir',default='reports')
    args=parser.parse_args(argv)
    try:
        report=operations_report(args.container,duration=args.duration,interval=args.interval,image_scan=args.image_scan,
            cpu_threshold=args.cpu_threshold,memory_threshold=args.memory_threshold,consecutive=args.consecutive)
        path=save_report(report,args.output_dir)
    except (DockerError,OSError,ValueError):
        print('Operations collection rejected or unavailable; use a tracked demo container and valid limits.',file=sys.stderr);return 2
    print('Collection: '+report['overall_status']+'; samples='+str(len(report['monitoring']['samples']))+'; incidents='+str(len(report['incidents'])))
    print('Report: '+str(path))
    return 0 if report['overall_status']=='completed' else 1


if __name__=='__main__':raise SystemExit(main())
