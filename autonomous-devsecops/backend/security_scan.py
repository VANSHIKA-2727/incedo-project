"""Deterministic local security coordinator. No AI decisions, remediation or deployment."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from backend.project_inspector import inspect_project, save_report, InspectionLimits
from scanners.adapters import CATEGORIES, TOOL, scan_prepared
from scanners.findings import safe_text, safe_metadata
from scanners.runner import ScanLimits, snapshot


def scan_project(project, categories=None, *, limits=None, cache_dir=None, progress=None):
    metadata=inspect_project(project, InspectionLimits(max_file_bytes=limits.max_file_bytes,
        max_total_read_bytes=limits.max_total_bytes)) if limits else inspect_project(project)
    requested=list(CATEGORIES if categories is None else dict.fromkeys(categories))
    if not requested or any(category not in CATEGORIES for category in requested):
        raise ValueError('Select supported security categories')
    results=[]
    with snapshot(project,limits) as ctx:
        # Supplement Phase 1 metadata with known lockfiles from the bounded snapshot.
        # Filenames are indicators only; no dependency installation or graph evaluation.
        lockfiles={'package-lock.json':'npm','npm-shrinkwrap.json':'npm','yarn.lock':'Yarn',
                   'pnpm-lock.yaml':'pnpm','poetry.lock':'Poetry','Pipfile.lock':'Pipenv',
                   'uv.lock':'uv','Cargo.lock':'Cargo','Gemfile.lock':'Bundler','composer.lock':'Composer',
                   'go.mod':'Go','go.sum':'Go'}
        metadata['scanner_dependency_indicators']=[
            {'path':p.relative_to(ctx['target']).as_posix(),'ecosystem':lockfiles[p.name]}
            for p in sorted(ctx['target'].rglob('*')) if p.is_file() and p.name in lockfiles]
        # Secret scanning is always applicable, even when metadata excludes .env files.
        applicable={'sast':bool(set(metadata['languages']) & {'Python','JavaScript','TypeScript','C','C++','C/C++'}),
                    'dependency':bool(metadata['dependency_manifests'] or metadata['scanner_dependency_indicators']),
                    'configuration':any(c['type']=='Dockerfile' for c in metadata['deployment_configs']),
                    'secret':True}
        for category in requested:
            if progress:progress(category)
            if not applicable[category]:
                results.append({'category':category,'tool':TOOL[category],'tool_version':None,'status':'not_applicable',
                    'duration_seconds':0,'findings':[],'limitations':['No supported indicator detected in inspected metadata.']})
            else:
                results.append(scan_prepared(category,ctx,metadata['project_id'],cache_dir))
        complete=[r for r in results if r['status'].startswith('completed_')]
        unsuccessful=[r for r in results if r['status'] not in ('completed_with_findings','completed_without_findings','not_applicable')]
        incomplete=(metadata['status']!='complete' or ctx['coverage']['partial'] or
                    any(r.get('coverage_incomplete') for r in results))
        status='partial' if (unsuccessful or incomplete) and complete else 'failed' if unsuccessful else 'partial' if incomplete else 'completed'
        findings={f['finding_id']:f for result in complete for f in result['findings']}
        for result in results:
            result['finding_count']=len(result['findings']) if result['status'].startswith('completed_') else None
            result['finding_ids']=[f['finding_id'] for f in result.pop('findings')]
        report={'schema_version':'1.0','project_id':metadata['project_id'],
                'scan_timestamp':datetime.now(timezone.utc).isoformat(),'project_metadata':safe_metadata(metadata),
                'requested_categories':requested,'scanner_results':results,'findings':list(findings.values()),
                'findings_by_category':{r['category']:r['finding_count'] for r in results},
                'finding_counts_scope':'Observed findings from completed categories only; failed or unscanned category counts are null.',
                'findings_by_severity':dict(Counter(f['severity'] for f in findings.values())),
                'snapshot':{'sha256':ctx['fingerprint'],**safe_metadata(ctx['coverage'])},'overall_status':status,
                'limitations':['Deterministic selection, not an autonomous AI investigation.',
                    'A completed zero-finding scan is not proof of security. Scanner-reported issues are not confirmed exploits.',
                    'Only a bounded private snapshot was scanned; no Git history, builds, package installation, containers or source uploads.',
                    'Scanners are trusted local executables; environment restriction is not an operating-system network sandbox.']}
        return report


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',required=True)
    parser.add_argument('--category',choices=CATEGORIES,action='append',help='Repeat to select categories; default all applicable')
    parser.add_argument('--timeout',type=int,default=180,help='Per-scanner timeout seconds, maximum 900')
    parser.add_argument('--output-dir',default='reports')
    args=parser.parse_args(argv)
    try:
        report=scan_project(args.project,args.category,limits=ScanLimits(timeout=args.timeout))
        # Existing convention: unique owner-readable JSON, never overwrites.
        path=save_report(report,args.output_dir)
    except (OSError,ValueError):
        print('Security scan could not prepare the authorized project or report.',file=sys.stderr);return 2
    print('Project: '+(safe_text(report['project_metadata']['project_name'],100) or 'selected project'))
    print('Technologies: '+(', '.join(report['project_metadata']['languages']) or 'none detected'))
    for result in report['scanner_results']:
        print(f"{result['category']}: {result['status']}; findings={result['finding_count'] if result['finding_count'] is not None else 'unavailable'}; version={result['tool_version'] or 'unavailable'}")
    print('Overall: '+report['overall_status'])
    print('Severity: '+json.dumps(report['findings_by_severity'],sort_keys=True))
    print('Report: '+str(path))
    print('Limit: selected categories and local rules only; failures are not clean scans.')
    return 0 if report['overall_status']=='completed' else 1


if __name__=='__main__':raise SystemExit(main())
