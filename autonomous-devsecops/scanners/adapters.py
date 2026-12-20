"""Reusable Semgrep, Trivy and Gitleaks integrations. Tools run locally, sequentially."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time

from scanners.findings import finding, relative_path, safe_text, safe_metadata
from scanners.remedies import remedy
from scanners.runner import snapshot, run_process, ScanLimits, executable

RULES=Path(__file__).resolve().parent/'rules'
CATEGORIES=('sast','dependency','configuration','secret')
TOOL={'sast':'semgrep','dependency':'trivy','configuration':'trivy','secret':'gitleaks'}


def version(tool,ctx):
    # Python CLI cold starts need more wall time on shared, CPU-limited hosts.
    budget=90 if tool=='semgrep' and os.getenv('SUITE_HOSTED')=='1' else 20
    probe_tool=tool;args=['version'] if tool=='gitleaks' else ['--version']
    # The pinned package bundles the native engine; avoid importing the Python CLI twice.
    if tool=='semgrep' and os.getenv('SUITE_HOSTED')=='1' and executable('semgrep-core'):
        probe_tool='semgrep-core';args=['-version'];budget=20
    probe=run_process(probe_tool,args,ctx,timeout=min(budget,ctx['limits'].timeout))
    if probe['status']!='exited' or probe['returncode']!=0:return None,probe
    match=re.search(rb'(?<![\d.])\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?',probe['data'] or b'')
    return (match.group().decode() if match else None),probe


def native_sast(ctx):
    """Run pinned native engine on bounded explicit source batches, without Python CLI imports."""
    languages={'.py':'python','.pyi':'python','.js':'javascript','.jsx':'javascript','.mjs':'javascript','.cjs':'javascript','.ts':'typescript','.tsx':'typescript','.c':'c','.h':'cpp','.cc':'cpp','.cpp':'cpp','.cxx':'cpp','.hpp':'cpp','.hh':'cpp','.hxx':'cpp'}
    targets=[]
    for path in sorted(ctx['target'].rglob('*')):
        lang=languages.get(path.suffix.lower())
        if lang and path.is_file():
            relative=path.relative_to(ctx['target']).as_posix()
            targets.append(['CodeTarget',{'path':{'fpath':'./'+relative,'ppath':'/'+relative},'analyzer':lang,'products':['sast']}])
    if not targets:return {'status':'exited','returncode':0,'data':b'{"results":[],"errors":[],"paths":{"scanned":[]}}','reason':None}
    manifest=ctx['base']/'native-targets.json';manifest.touch(mode=0o600)
    manifest.write_text(json.dumps(['Targets',targets]))
    args=['-rules',str(RULES/'semgrep.yml'),'-targets',str(manifest),'-j','1','-json_nodots','-timeout','10','-max_memory','192']
    return run_process('semgrep-core',args,ctx)



def database_metadata(cache):
    path=cache/'db/metadata.json'
    if not path.is_file():return {'available':False,'freshness':'unavailable'}
    try:
        if path.stat().st_size>16000:raise ValueError
        data=json.loads(path.read_text())
        result={'available':True,**{key:safe_text(data.get(key),100) for key in ('UpdatedAt','NextUpdate','DownloadedAt')}}
        next_update=datetime.fromisoformat(data['NextUpdate'].replace('Z','+00:00'))
        result['freshness']='current' if next_update>datetime.now(timezone.utc) else 'stale'
        return result
    except (OSError,ValueError,KeyError,TypeError):return {'available':False,'freshness':'metadata_unreadable'}



def normalize_trivy_vulnerabilities(analysis,project_id,tool_version,path):
    """Shared source/image advisory normalizer; no new vulnerability calculations."""
    return [finding(project_id,'trivy',tool_version,'dependency',path,
        vulnerability=item['VulnerabilityID'],severity=item.get('Severity'),package=item.get('PkgName'),
        affected=item.get('InstalledVersion'),fixed=item.get('FixedVersion'),title=item.get('Title'),
        description=item.get('Description'),refs=item.get('References'),
        start=item.get('PkgIdentifier',{}).get('StartLine'))
        for item in analysis.get('Vulnerabilities',[]) or []]


def _scan_prepared(category,ctx,project_id,cache_dir=None):
    if category not in CATEGORIES:raise ValueError('Unsupported scan category')
    tool=TOOL[category];started=time.monotonic()
    tool_version,probe=version(tool,ctx)
    result={'category':category,'tool':tool,'tool_version':tool_version,'status':'failed','duration_seconds':0,
            'exit_code':None,'findings':[],'limitations':[],'reason':None,'database':None}
    if probe['status']!='exited' or probe['returncode']!=0 or not tool_version:
        result.update(status=probe['status'] if probe['status'] in ('tool_unavailable','timed_out') else 'failed',reason='version_probe_failed')
        result['duration_seconds']=round(time.monotonic()-started,6);return result
    output=ctx['base']/(category+'-raw.json')
    output.touch(mode=0o600)
    target=ctx['target']
    if category=='sast':
        args=['scan','--config',str(RULES/'semgrep.yml'),'--json','--output',str(output),
              '--metrics=off','--disable-version-check','--no-git-ignore','--no-rewrite-rule-ids','--jobs=1',
              '--max-target-bytes',str(ctx['limits'].max_file_bytes),'--timeout=10','--error','.']
        success={0,1}
        result['rules_sha256']=hashlib.sha256((RULES/'semgrep.yml').read_bytes()).hexdigest()
        result['limitations']=['Nine local rules: Python SQL concatenation, JavaScript/TypeScript eval, C/C++ gets and unbounded strings, local use-after-free/delete, repeated free/delete without reassignment, and constant array bounds. Limited local data flow and patterns; aliases, cross-function lifetimes, branches and dynamic bounds may be missed or require review. Not a memory-safety proof.',
                               'No dependency build, source upload, registry rules, or cloud account.']
    elif category=='secret':
        empty=ctx['base']/'empty-ignore';empty.write_text('')
        args=['dir','--config',str(RULES/'gitleaks.toml'),'--gitleaks-ignore-path',str(empty),
              '--ignore-gitleaks-allow','--redact=100','--report-format=json','--report-path',str(output),
              '--exit-code=10','--no-banner','--no-color','--max-decode-depth=0','--max-archive-depth=0',
              '--max-target-megabytes='+str(max(1,(ctx['limits'].max_file_bytes+1024*1024-1)//(1024*1024))),'--timeout',str(ctx['limits'].timeout),'.']
        success={0,10}
        result['rules_sha256']=hashlib.sha256((RULES/'gitleaks.toml').read_bytes()).hexdigest()
        result['limitations']=['Directory scan only; no Git history, archives or encoded payload decoding.',
                               'Potential exposure only; credentials are never validated against external services.']
    else:
        cache=Path(cache_dir or Path(__file__).resolve().parents[1]/'.cache/trivy').resolve()
        cache.mkdir(parents=True,exist_ok=True,mode=0o700)
        args=['fs','--scanners','vuln' if category=='dependency' else 'misconfig',
              '--format','json','--output',str(output),'--exit-code=10','--config','',
              '--ignorefile','','--ignore-policy','','--cache-dir',str(cache),'--offline-scan',
              '--disable-telemetry','--skip-version-check','--parallel=1','--timeout',str(ctx['limits'].timeout)+'s']
        if category=='configuration':args+=['--skip-check-update','--misconfig-scanners=dockerfile']
        else:args+=['--pkg-types=library','--skip-java-db-update','--include-dev-deps']
        args+=['.'];success={0,10}
        result['limitations']=(['Declared or locked dependencies as reported by Trivy; no installation or complete transitive resolution.',
                                'Offline dependency identification; vulnerability DB updates may download official database data.',
                                'Java index is not downloaded; Java coverage may require separate approved database preparation.'] if category=='dependency' else
                              ['Dockerfile checks only; Compose and other deployment formats are not claimed as covered.',
                               'Embedded configuration checks; no container build or image/runtime scan.'])
    result['command']=[tool,*[('<trusted-rules>' if a.startswith(str(RULES)) else '<raw-output>' if a==str(output) else
                             '<cache>' if category in ('dependency','configuration') and a==str(cache) else
                             '<empty-ignore>' if a==str(ctx['base']/'empty-ignore') else a) for a in args]]
    if category=='sast' and os.getenv('SUITE_HOSTED')=='1' and executable('semgrep-core'):
        result['command']=['semgrep-core','-rules','<trusted-rules>','-targets','<bounded-source-manifest>','-j','1','-json_nodots','-timeout','10','-max_memory','192','<bounded-source-files>']
        raw=native_sast(ctx)
    else:raw=run_process(tool,args,ctx,report_path=output)
    result['duration_seconds']=round(time.monotonic()-started,6)
    result['exit_code']=raw['returncode']
    if category=='dependency':result['database']=database_metadata(cache)
    if raw['status']!='exited' or raw['returncode'] not in success:
        result.update(status='timed_out' if raw['status']=='timed_out' else 'failed',reason=('vulnerability_database_unavailable' if category=='dependency' and not result['database']['available'] else raw['reason'] or 'scanner_exit_failure'))
        return result
    try:
        data=json.loads(raw['data'] or b'')
        normalized=[]
        if category=='sast':
            if not isinstance(data,dict) or not isinstance(data.get('results'),list):raise ValueError
            for item in data['results']:
                extra=item['extra']
                normalized.append(finding(project_id,tool,tool_version,category,relative_path(item['path'],target),
                    rule=item['check_id'],severity=extra.get('severity'),start=item.get('start',{}).get('line'),
                    end=item.get('end',{}).get('line'),title=extra.get('message'),description=extra.get('message'),remediation=remedy({'rule_id':item['check_id'],'category':'sast'})))
            errors=data.get('errors',[])
            if errors:
                result['limitations'].append('Semgrep reported parsing, timeout or scanner errors; coverage is partial.')
                result['coverage_incomplete']=True
            paths=data.get('paths',{})
            result['scanner_coverage']={'scanned_files':len(paths.get('scanned',[])),
                                        'skipped_files':len(paths.get('skipped',[])), 'errors':len(errors)}
        elif category=='secret':
            if not isinstance(data,list):raise ValueError
            secret_values=[item.get('Secret') for item in data if isinstance(item,dict)]
            for item in data:
                normalized.append(finding(project_id,tool,tool_version,category,relative_path(item['File'],target),
                    rule=item['RuleID'],start=item.get('StartLine'),end=item.get('EndLine'),secrets=secret_values))
            # No raw Match, Secret, Entropy, Fingerprint or scanner prose is retained.
        else:
            if not isinstance(data,dict) or not (data.get('Results') is None or isinstance(data.get('Results'),list)) or 'SchemaVersion' not in data:raise ValueError
            analyses=data.get('Results') or []
            if category=='dependency' and not analyses:
                result['coverage_incomplete']=True
                result['limitations'].append('No supported dependency result targets were produced; a manifest alone is not proof of coverage.')
            result['scanner_coverage']={'result_targets':len(analyses),'reported_types':sorted({safe_text(a.get('Type'),60) or 'unknown' for a in analyses})}
            for analysis in analyses:
                path=relative_path(analysis['Target'],target)
                if category=='dependency':
                    normalized.extend(normalize_trivy_vulnerabilities(analysis,project_id,tool_version,path))
                for item in analysis.get('Misconfigurations',[]) or []:
                    if category!='configuration':continue
                    lines=item.get('CauseMetadata',{})
                    normalized.append(finding(project_id,tool,tool_version,category,path,
                        rule=item.get('ID') or item.get('AVDID'),severity=item.get('Severity'),title=item.get('Title'),description=item.get('Description'),remediation=item.get('Resolution'),
                        start=lines.get('StartLine'),end=lines.get('EndLine'),refs=item.get('References')))
            if category=='dependency':
                result['dependency_basis']='Scanner-reported manifest/lockfile versions; not installed packages.'
                if not result['database']['available']:raise ValueError('Database metadata unavailable')
                if result['database']['freshness']!='current':
                    result['coverage_incomplete']=True;result['limitations'].append('Vulnerability database freshness is stale or unverified.')
        if len(normalized)>5000:raise ValueError('Finding limit exceeded')
        result['findings']=list({item['finding_id']:item for item in normalized}.values())
        result['status']='completed_with_findings' if result['findings'] else 'completed_without_findings'
        # A findings-specific exit with no normalized evidence is inconsistent, not clean.
        if raw['returncode'] in (1,10) and not normalized:raise ValueError('Findings missing from report')
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        result.update(status='failed',reason='malformed_or_inconsistent_scanner_json',findings=[])
    return result



def scan_prepared(category,ctx,project_id,cache_dir=None):
    """Keep one adapter/setup failure from discarding other scan categories."""
    if category not in CATEGORIES:
        raise ValueError('Unsupported scan category')
    started=time.monotonic()
    try:
        result = _scan_prepared(category,ctx,project_id,cache_dir)
    except (OSError,RuntimeError,KeyboardInterrupt):
        result = {'category':category,'tool':TOOL[category],'tool_version':None,'status':'failed',
                'duration_seconds':round(time.monotonic()-started,6),'exit_code':None,'findings':[],
                'limitations':['Scanner setup or execution was interrupted; no clean result is inferred.'],
                'reason':'scanner_setup_or_interruption'}
    result['finding_count']=len(result['findings']) if result['status'].startswith('completed_') else None
    return result


def scan_category(project,category,*,limits=None,cache_dir=None):
    with snapshot(project,limits) as ctx:
        project_id='project_'+hashlib.sha256(str(ctx['root']).encode()).hexdigest()[:24]
        result=scan_prepared(category,ctx,project_id,cache_dir)
        result['snapshot']={'sha256':ctx['fingerprint'],**safe_metadata(ctx['coverage'])}
        return result


def scan_semgrep(project,**options):return scan_category(project,'sast',**options)
def scan_trivy_dependencies(project,**options):return scan_category(project,'dependency',**options)
def scan_trivy_configuration(project,**options):return scan_category(project,'configuration',**options)
def scan_gitleaks(project,**options):return scan_category(project,'secret',**options)
