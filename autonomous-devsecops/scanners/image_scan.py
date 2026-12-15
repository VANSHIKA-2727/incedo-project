"""Scan only a locally built, tracked demo image. No registry source or upload."""
import json
from pathlib import Path, PurePosixPath
import time

from operations.docker_runtime import image_record, endpoint, PROJECT_ID
from scanners.adapters import version, database_metadata, normalize_trivy_vulnerabilities
from scanners.runner import execution_context, run_process, ScanLimits
from scanners.findings import safe_text


def scan_demo_image(image_id,*,timeout=300):
    image=image_record(image_id)  # Immutable ID, registry and ownership labels required.
    result={'tool':'trivy','tool_version':None,'category':'image','image':image,'status':'failed',
            'finding_count':None,'findings':[],'database':None,'reason':None,'duration_seconds':0,
            'limitations':['Local Docker image only; no image push, remote fallback or exploit validation.',
                           'OS and application package scopes are distinct from source dependency and configuration scans.']}
    started=time.monotonic()
    with execution_context(ScanLimits(timeout=timeout)) as ctx:
        v,probe=version('trivy',ctx);result['tool_version']=v
        if not v:
            result['reason']='trivy_version_unavailable';result['status']='tool_unavailable' if probe['status']=='tool_unavailable' else 'failed'
            result['duration_seconds']=round(time.monotonic()-started,6);return result
        cache=Path(__file__).resolve().parents[1]/'.cache/trivy';cache.mkdir(parents=True,exist_ok=True)
        output=ctx['base']/'image.json';output.touch(mode=0o600)
        args=['image','--image-src=docker','--docker-host',endpoint(),'--scanners=vuln','--pkg-types=os,library',
              '--format=json','--output',str(output),'--exit-code=10','--config','','--ignorefile','','--ignore-policy','',
              '--cache-dir',str(cache),'--offline-scan','--disable-telemetry','--skip-version-check','--skip-java-db-update',
              '--parallel=1','--max-image-size=1GB','--timeout',str(timeout)+'s',image_id]
        raw=run_process('trivy',args,ctx,report_path=output)
        result['database']=database_metadata(cache)
        result['duration_seconds']=round(time.monotonic()-started,6);result['exit_code']=raw['returncode']
        result['command']=['trivy',*['<docker-socket>' if a==endpoint() else '<raw-output>' if a==str(output) else '<cache>' if a==str(cache) else a for a in args]]
        if raw['status']!='exited' or raw['returncode'] not in (0,10):
            result['status']='timed_out' if raw['status']=='timed_out' else 'failed'
            result['reason']=raw['reason'] or 'image_scanner_failed';return result
        try:
            data=json.loads(raw['data'] or b'')
            if not isinstance(data,dict) or 'SchemaVersion' not in data or not result['database']['available']:raise ValueError
            reported_id=(data.get('Metadata') or {}).get('ImageID')
            if reported_id and reported_id!=image_id:raise ValueError
            analyses=data.get('Results') or []
            if not isinstance(analyses,list):raise ValueError
            findings=[]
            for analysis in analyses:
                scope='container_os' if analysis.get('Class')=='os-pkgs' else 'container_application'
                target=safe_text(analysis.get('Target'),400) or 'unspecified_component'
                # Image targets are component labels, not host-project file paths.
                values=normalize_trivy_vulnerabilities(analysis,PROJECT_ID+image_id+scope+target,v,None)
                for item in values:
                    item.update(scan_scope=scope,image_id=image_id,component_target=target)
                findings.extend(values)
            if len(findings)>5000 or raw['returncode']==10 and not findings:raise ValueError
            result['findings']=list({f['finding_id']:f for f in findings}.values())
            result['finding_count']=len(result['findings'])
            result['scanned_component_targets']=len(analyses)
            result['status']='completed_with_findings' if findings else 'completed_without_findings'
            if result['database']['freshness']!='current':
                result['coverage_incomplete']=True;result['limitations'].append('Database freshness is not current.')
        except (ValueError,TypeError,KeyError,AttributeError):result['reason']='invalid_image_scanner_report'
    return result


def main(argv=None):
    import argparse
    import sys
    from backend.project_inspector import save_report
    from operations.docker_runtime import DockerError
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True);parser.add_argument('--output-dir',default='reports')
    args=parser.parse_args(argv)
    try:
        result=scan_demo_image(args.image);path=save_report(result,args.output_dir)
    except (DockerError,OSError,ValueError):
        print('Image scan rejected or unavailable; use an immutable tracked demo image ID.',file=sys.stderr);return 2
    print('Image scan: '+result['status']+'; findings='+str(result['finding_count'])+'; report='+str(path))
    return 0 if result['status'].startswith('completed_') else 1


if __name__=='__main__':raise SystemExit(main())
