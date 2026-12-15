"""Small, sealed proposals and human-approved edits to isolated demonstration copies.

No model commands are interpreted. Local signatures prevent accidental/tampered resumes,
not a hostile same-user administrator. Only fixed fixture recipes and demo configuration
are eligible; other projects/findings remain manual or unsupported.
"""
from contextlib import contextmanager
from datetime import datetime,timezone
import difflib
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from ai.evidence import utc
from operations.docker_runtime import ROOT,DEMO,inspect_container,image_record,start_demo,stop_container,DockerError
from scanners.adapters import scan_category
from scanners.runner import ScanLimits,restricted_environment
from scanners.findings import safe_text

FIXTURES=ROOT/'tests/fixtures/security'
STORE=ROOT/'.state/remediation'
OUTPUT=ROOT/'reports/remediation'
FIXTURE_FILES=('insecure_query.py','requirements.txt','synthetic-secret.txt','Dockerfile')
DEMO_FILES=('app.py','requirements.txt','Dockerfile','.dockerignore')
SUCCESS={'completed_with_findings','completed_without_findings'}
RECIPES={'parameterize_query':'sast','update_dependency':'dependency','remove_synthetic_secret':'secret','restore_demo_configuration':'operations'}
SQL_OLD='    return connection.execute("SELECT id FROM tasks WHERE title = \'" + user_supplied_title + "\'")'
SQL_NEW='    return connection.execute("SELECT id FROM tasks WHERE title = ?", (user_supplied_title,))'

class RemediationError(ValueError):pass

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(value):return hashlib.sha256(value if isinstance(value,bytes) else canonical(value)).hexdigest()

def relative(value):
    if not isinstance(value,str) or not value or '\\' in value or '\x00' in value:raise RemediationError('invalid_relative_path')
    path=PurePosixPath(value)
    if path.is_absolute() or any(p in ('..','.') for p in value.split('/')) or path.as_posix()!=value:raise RemediationError('invalid_relative_path')
    return value

def private_directory(path):
    # All output is confined under this repository; reject symlinks in every existing parent.
    if not path.is_relative_to(ROOT):raise RemediationError('output_outside_project')
    for part in [path,*path.parents]:
        if part==ROOT.parent:break
        if part.is_symlink():raise RemediationError('symlink_output_directory')
    path.mkdir(parents=True,mode=0o700,exist_ok=True)

def read_regular(root,name,limit=32768):
    relative(name);root=Path(root)
    if root.is_symlink():raise RemediationError('symlink_project')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        parts=PurePosixPath(name).parts
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=child
        file_fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(file_fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit:raise RemediationError('unsafe_or_large_file')
            data=stream.read(limit+1)
        if len(data)>limit or b'\x00' in data:raise RemediationError('binary_or_large_file')
        data.decode('utf-8');return data
    except (OSError,UnicodeError):raise RemediationError('unsafe_or_unreadable_file') from None
    finally:os.close(fd)

def inventory(root,names):return {name:digest(read_regular(root,name)) for name in names}

def key():
    private_directory(STORE);path=STORE/'seal.key'
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(os.urandom(32))
    except FileExistsError:pass
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno());value=stream.read(33)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode&0o077 or len(value)!=32:raise RemediationError('unsafe_approval_key')
    return value

def seal(payload):return {'payload':payload,'sha256':digest(payload),'signature':hmac.new(key(),canonical(payload),'sha256').hexdigest()}

def write_json(path,data,exclusive=False):
    private_directory(path.parent)
    if path.is_symlink():raise RemediationError('symlink_state')
    if exclusive:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as stream:json.dump(data,stream,indent=2)
    else:
        fd,temp=tempfile.mkstemp(prefix='state-',dir=path.parent)
        try:
            with os.fdopen(fd,'w') as stream:json.dump(data,stream,indent=2)
            os.replace(temp,path)
        finally:Path(temp).unlink(missing_ok=True)

def read_sealed(path):
    # State contains hashes, never patch before-images or credentials.
    try:data=json.loads(read_regular(path.parent,path.name,250000))
    except (ValueError,OSError):raise RemediationError('invalid_sealed_state') from None
    payload=data.get('payload');signature=hmac.new(key(),canonical(payload),'sha256').hexdigest()
    if data.get('sha256')!=digest(payload) or not hmac.compare_digest(str(data.get('signature')),signature):raise RemediationError('modified_proposal_or_state')
    return payload

def proposal_path(path):
    path=Path(path).absolute()
    if path.name!='proposal.json' or not re.fullmatch('remediation_[0-9a-f]{32}',path.parent.name) or path.parent.parent!=OUTPUT:raise RemediationError('unauthorized_proposal_path')
    private_directory(path.parent);return path

def load_proposal(path):
    path=proposal_path(path);p=read_sealed(path)
    if p['remediation_id']!=path.parent.name:raise RemediationError('proposal_identity_mismatch')
    return p

def project_files(root):
    if root==FIXTURES:return FIXTURE_FILES
    if root==DEMO:return DEMO_FILES
    raise RemediationError('manual_project_only')

def identity(item):
    return tuple(item.get(k) for k in ('tool','category','rule_id','vulnerability_id','file_path','package_name','affected_version'))

def complete(scan):
    return scan.get('status') in SUCCESS and not scan.get('coverage_incomplete') and not scan.get('snapshot',{}).get('partial')

def matching(record,finding,local):
    data=record['data']
    checks={'category':'category','severity':'severity','rule_id':'rule_id','vulnerability_id':'vulnerability_id','affected_version':'affected_version','fixed_version':'fixed_version'}
    from ai.evidence import identifier,version_value,token
    for public,raw in checks.items():
        value=finding.get(raw)
        if public=='rule_id':value=identifier(value,'rule')
        if public=='vulnerability_id':value=identifier(value,'vulnerability')
        if public in ('affected_version','fixed_version'):value=version_value(value)
        if data.get(public)!=value:return False
    return data.get('component_token')==token('component',finding.get('package_name') or finding.get('file_path') or finding.get('component_target') or finding['tool']) and local.get('file_path')==finding.get('file_path')

def candidate(root,record,local,recipe):
    """Fixed small edits, regenerated at approval/application. No arbitrary replacement accepted."""
    data=record['data'];changes=[]
    if root==FIXTURES and recipe=='parameterize_query' and data.get('rule_id')=='python-sql-string-concat' and local.get('file_path')=='insecure_query.py':
        old=read_regular(root,'insecure_query.py').decode()
        if old.count(SQL_OLD)!=1:raise RemediationError('fixture_pattern_changed')
        changes=[{'path':'insecure_query.py','before_sha256':digest(old.encode()),'after':old.replace(SQL_OLD,SQL_NEW)}]
    elif root==FIXTURES and recipe=='update_dependency' and local.get('package_name')=='requests' and local.get('file_path')=='requirements.txt':
        version=data.get('fixed_version');affected=data.get('affected_version')
        if not isinstance(version,str) or not re.fullmatch(r'\d+\.\d+\.\d+',version) or not isinstance(affected,str):raise RemediationError('unsupported_fixed_version')
        old=read_regular(root,'requirements.txt').decode();pin='requests=='+affected
        if len(re.findall(r'^'+re.escape(pin)+r'$',old,re.M))!=1:raise RemediationError('manifest_pin_changed')
        changes=[{'path':'requirements.txt','before_sha256':digest(old.encode()),'after':re.sub(r'^'+re.escape(pin)+r'$', 'requests=='+version,old,flags=re.M)}]
    elif root==FIXTURES and recipe=='remove_synthetic_secret' and data.get('rule_id')=='devsecops-synthetic-token' and local.get('file_path')=='synthetic-secret.txt':
        old=read_regular(root,'synthetic-secret.txt').decode()
        after,count=re.subn(r'^.*DEVSECOPS_TEST_ONLY_[0-9A-F]{32}.*$', '# Synthetic credential removed; load credentials through owner-managed configuration.',old,flags=re.M)
        if count!=1:raise RemediationError('synthetic_marker_changed')
        changes=[{'path':'synthetic-secret.txt','before_sha256':digest(old.encode()),'after':after}]
    elif root==DEMO and recipe=='restore_demo_configuration':
        # Known controlled fault toggle, not a general production configuration repair.
        changes=[{'path':'verification.env','before_sha256':None,'after':'DEMO_SCENARIO=healthy\nAPP_SERVICE_NAME=task-demo\n'}]
    else:raise RemediationError('unsupported_recipe_for_evidence')
    if any(len(e['after'].encode())>8192 or any(safe_text(line,32768)!=line for line in e['after'].splitlines()) for e in changes):
        raise RemediationError('unsafe_or_excessive_patch_content')
    return changes

def review_diff(root,changes):
    lines=[]
    for change in changes:
        before=read_regular(root,change['path']).decode() if change['before_sha256'] else ''
        # Redact each line BEFORE diffing; raw secrets never enter proposal/report files.
        clean=lambda text:[safe_text(line,1000)+'\n' for line in text.splitlines()]
        lines.extend(difflib.unified_diff(clean(before),clean(change['after']),fromfile='before/'+change['path'],tofile='isolated/'+change['path']))
    return ''.join(lines)

def issue_proposal(investigation,root,record,finding,local,recipe,*,planner='deterministic_reviewable_recipe',ai_change=None,operational_baseline=None):
    root=Path(root).resolve();names=project_files(root)
    if record.get('project_id')!=investigation.get('project_id') or record['evidence_id'] not in {e['evidence_id'] for e in investigation.get('evidence',[])}:raise RemediationError('invalid_evidence_reference')
    expected_id='project_'+hashlib.sha256(os.fsencode(root)).hexdigest()[:24]
    if investigation['project_id']!=expected_id:raise RemediationError('project_identity_mismatch')
    if record.get('status') not in ('completed',*SUCCESS):raise RemediationError('unsuccessful_evidence')
    if finding is not None and record['evidence_id'] not in finding.get('supporting_evidence_ids',[]):raise RemediationError('finding_evidence_mismatch')
    eligibility='eligible_for_controlled_application';reason=None;baseline=None;changes=[]
    try:
        if recipe=='restore_demo_configuration':
            if not operational_baseline:raise RemediationError('current_operational_evidence_required')
            from ai.verification import verify
            from ai.tools import Scope,Tools
            scope=Scope.create(root,'operations',operational_baseline['container_id']);tools=Tools(scope)
            tools.registry.records={e['evidence_id']:e for e in investigation['evidence']}
            refs=operational_baseline['evidence_ids']
            if not scope.runtime_verified:raise RemediationError('deployment_mapping_unverified')
            claim={'findings':[{'kind':'missing_configuration','evidence_ids':refs,'claims':[{'evidence_id':record['evidence_id'],'path':['data','http_status'],'value':503}]}],'tool_calls':[]}
            checked,errors=verify(claim,tools)
            if errors or not checked:raise RemediationError('configuration_evidence_insufficient')
            actual=inspect_container(scope.container_id)
            if actual['scenario']!='missing-config':raise RemediationError('not_controlled_missing_config_scenario')
            from operations.monitoring import health_check,collect_logs,collect_metrics
            current_health=health_check(scope.container_id);current_logs=collect_logs(scope.container_id,max_lines=30)
            data=current_health.get('data') or {}
            if current_health['collection_status']!='completed' or data.get('http_status')!=503 or data.get('ready') is not False or data.get('checks')!={'configuration':False,'database':True} or current_logs['collection_status']!='completed':
                raise RemediationError('configuration_evidence_insufficient')
            image=image_record(actual['image_id'])
            baseline={**operational_baseline,'container':actual,'health':current_health,'logs':operational_baseline.get('logs',current_logs),'latest_logs':current_logs,'metrics':collect_metrics(scope.container_id),'image_id':image['image_id'],'image_context_sha256':image['build_context_sha256']}
        else:
            category=RECIPES.get(recipe)
            if category not in ('sast','dependency','secret'):raise RemediationError('manual_review_required' if recipe.startswith('manual_') else 'unsupported_remediation')
            with tempfile.TemporaryDirectory(prefix='devsecops-baseline-') as temporary:
                selected=Path(temporary)
                for name in FIXTURE_FILES:(selected/name).write_bytes(read_regular(root,name))
                baseline=scan_category(selected,category,limits=ScanLimits(timeout=90))
                baseline['remediation_scope_files']=list(FIXTURE_FILES)
            if not complete(baseline):raise RemediationError('baseline_scan_incomplete')
            matches=[f for f in baseline['findings'] if matching(record,f,local)]
            if len(matches)!=1:raise RemediationError('baseline_finding_not_reproduced')
        changes=candidate(root,record,local,recipe)
        if ai_change is not None and ai_change!=changes:raise RemediationError('model_patch_outside_controlled_recipe')
    except RemediationError as error:
        eligibility='unsupported_remediation' if str(error)=='unsupported_remediation' else 'insufficient_evidence' if str(error) in ('baseline_scan_incomplete','baseline_finding_not_reproduced','current_operational_evidence_required','configuration_evidence_insufficient') else 'manual_remediation_required'
        reason=str(error);changes=[]
    ident='remediation_'+uuid.uuid4().hex
    p={'schema_version':'1.0','remediation_id':ident,'investigation_id':investigation['investigation_id'],'project_id':expected_id,
       'project_directory':str(root),'related_finding_ids':[finding['finding_id']] if finding else [],'supporting_evidence_ids':[record['evidence_id']],
       'source_evidence':record,'local_component':{k:safe_text(v,200) for k,v in local.items()},'recipe':recipe,'planner':planner,
       'eligibility':eligibility,'ineligibility_reason':reason,'status':'awaiting_approval' if changes else 'manual_action_required',
       'created_at':utc(),'source_hashes':inventory(root,names),'changes':changes,'sanitized_diff':review_diff(root,changes),
       'observed_issue':record['data'],'proposed_change':recipe,'explanation':'A minimal controlled recipe addressing only the selected observed condition.',
       'expected_improvement':'Remove the selected scanner match or restore readiness in the controlled demo; outcome must be measured.',
       'risks':['Scanner disappearance is not proof of exploit resistance.','Functional compatibility of scan-only fixtures is not tested.',
                'Removing a credential does not revoke it or remove Git history; real exposures require owner revocation/rotation.',
                'Operational correction removes the controlled missing-config fault in a separate container, not production auto-healing.'],
       'verification_plan':{'category':RECIPES.get(recipe),'scanner_timeout_seconds':90,'functional_tests':'trusted_demo_tests' if root==DEMO else 'not_applicable_scan_only_fixture',
         'temporary_container_required':root==DEMO,'original_deployment_modified':False},
       'verification_code_hashes':{name:digest(read_regular(ROOT,name,100000)) for name in ('tests/test_demo_app.py','demo_app/app.py','operations/docker_runtime.py','backend/remediation.py','scanners/adapters.py','scanners/runner.py','scanners/findings.py','operations/monitoring.py','tests/test_demo_app.py','scanners/rules/semgrep.yml','scanners/rules/gitleaks.toml')},
       'baseline':baseline,'approval_required':True}
    directory=OUTPUT/ident;private_directory(directory);path=directory/'proposal.json'
    write_json(path,seal(p),exclusive=True);write_review(path,p)
    return path,p

def write_review(path,p):
    text='\n'.join(['# Remediation proposal','',p['remediation_id'],'',f"Eligibility: {p['eligibility']}",f"Recipe: {p['recipe']}",
        f"Investigation: {p['investigation_id']}",f"Project: {p['project_id']}",f"Proposal SHA-256: {digest(p)}",'',
        '## Proposed isolated change','','```diff',p['sanitized_diff'],'```','','## Verification plan','',json.dumps(p['verification_plan'],indent=2),'',
        '## Risks','',*['- '+v for v in p['risks']],'','Human approval is required. No original project files are edited.',''])
    fd=os.open(path.parent/'proposal.md',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:stream.write(text)

def validate_current(p):
    root=Path(p['project_directory'])
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(p['created_at'])).total_seconds()
    if not 0<=age<=86400:raise RemediationError('proposal_expired')
    if root not in (FIXTURES,DEMO) or p['project_id']!='project_'+hashlib.sha256(os.fsencode(root)).hexdigest()[:24]:raise RemediationError('unauthorized_project')
    if inventory(root,project_files(root))!=p['source_hashes']:raise RemediationError('stale_project')
    if {name:digest(read_regular(ROOT,name,100000)) for name in p['verification_code_hashes']}!=p['verification_code_hashes']:raise RemediationError('verification_code_changed')
    if p['eligibility']!='eligible_for_controlled_application':raise RemediationError('remediation_not_eligible')
    if p['changes']!=candidate(root,p['source_evidence'],p['local_component'],p['recipe']):raise RemediationError('patch_outside_recipe')
    for edit in p['changes']:relative(edit['path'])
    return root

def decide(path,sha256,*,approve=False,allow_verification_container=False):
    p=load_proposal(path)
    if sha256!=digest(p):raise RemediationError('approval_digest_mismatch')
    if approve:validate_current(p)
    state_path=STORE/(p['remediation_id']+'.decision.json')
    decision={'proposal_sha256':sha256,'status':'approved' if approve else 'rejected','timestamp':utc(),'actor':'human_cli',
              'verification_container_authorized':bool(allow_verification_container and approve)}
    write_json(state_path,seal(decision),exclusive=True);return decision

def decision_for(p):
    d=read_sealed(STORE/(p['remediation_id']+'.decision.json'))
    if d['status']!='approved' or d['proposal_sha256']!=digest(p):raise RemediationError('human_approval_required')
    return d

@contextmanager
def lock(path):
    fd=None
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        yield
    except FileExistsError:raise RemediationError('operation_in_progress_or_interrupted') from None
    finally:
        if fd is not None:os.close(fd);path.unlink(missing_ok=True)

def execution_path(path):return Path(path).parent/'execution.json'

def apply(path):
    path=proposal_path(path);p=load_proposal(path);decision_for(p);root=validate_current(p)
    with lock(path.parent/'execution.lock'):
        if execution_path(path).exists():raise RemediationError('already_applied_or_finished')
        workspace=Path(tempfile.mkdtemp(prefix='isolated-',dir=path.parent))
        try:
            for name in project_files(root):
                data=read_regular(root,name)
                if digest(data)!=p['source_hashes'][name]:raise RemediationError('source_changed_during_copy')
                (workspace/name).write_bytes(data)
            for edit in p['changes']:
                target=workspace/edit['path']
                current=digest(read_regular(workspace,edit['path'])) if target.exists() else None
                if current!=edit['before_sha256']:raise RemediationError('stale_patch')
                target.write_text(edit['after'])
            if inventory(root,project_files(root))!=p['source_hashes']:raise RemediationError('original_project_changed')
            state={'remediation_id':p['remediation_id'],'proposal_sha256':digest(p),'status':'applied_in_isolated_workspace',
                   'workspace':workspace.name,'workspace_hashes':inventory(workspace,(*project_files(root),*([e['path'] for e in p['changes'] if e['before_sha256'] is None]))),
                   'applied_at':utc(),'rollback':False,'original_project_unchanged':True}
            write_json(execution_path(path),seal(state),exclusive=True);return state
        except BaseException:
            shutil.rmtree(workspace);raise

def scanner_comparison(p,after):
    before=p['baseline'];same_tool=before.get('tool')==after.get('tool') and before.get('tool_version')==after.get('tool_version') and before.get('rules_sha256')==after.get('rules_sha256')
    equivalent=same_tool and complete(before) and complete(after)
    old={identity(f) for f in before.get('findings',[])};new=[f for f in after.get('findings',[]) if identity(f) not in old]
    record=p['source_evidence'];local=p['local_component']
    # A CVE still present for the same package is unresolved even if its version/line changes.
    def target(f):
        d=record['data']
        return f.get('file_path')==local.get('file_path') and ((d.get('vulnerability_id') and f.get('vulnerability_id')==d['vulnerability_id'] and f.get('package_name')==local.get('package_name')) or (d.get('rule_id') and f.get('rule_id')==d['rule_id']))
    remaining=[f for f in after.get('findings',[]) if target(f)]
    blocking=[f for f in new if f.get('severity') in ('critical','high','unknown') or f.get('category')=='secret']
    return {'equivalent_successful_scans':equivalent,'selected_finding_absent':not remaining if equivalent else None,
            'new_findings':new,'new_blocking_findings':blocking,'remaining_findings':after.get('findings',[]),
            'scope':'selected category, copied controlled fixture files only','passed':equivalent and not remaining and not blocking}

def run_demo_regression(workspace,p):
    # Execute only the exact attested demo source and unchanged existing test module.
    with tempfile.TemporaryDirectory(prefix='devsecops-regression-') as temporary:
        target=Path(temporary);(target/'demo_app').mkdir();(target/'tests').mkdir()
        (target/'demo_app/app.py').write_bytes(read_regular(workspace,'app.py'))
        (target/'tests/test_demo_app.py').write_bytes(read_regular(ROOT,'tests/test_demo_app.py',100000))
        script='import sys,unittest,io,json; sys.path.insert(0,"."); result=unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.discover("tests",pattern="test_demo_app.py")); print(json.dumps({"tests_run":result.testsRun,"successful":result.wasSuccessful()})); sys.exit(0 if result.wasSuccessful() and result.testsRun else 1)'
        env=restricted_environment(str(target));env.update(DEMO_SCENARIO='healthy',APP_SERVICE_NAME='task-demo')
        started=time.monotonic()
        try:
            result=subprocess.run([sys.executable,'-I','-c',script],cwd=target,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=False)
            details=json.loads(result.stdout[:4096])
            return {'status':'passed' if result.returncode==0 and details.get('tests_run',0)>0 else 'failed','tests_run':details.get('tests_run'),'exit_code':result.returncode,'duration_seconds':round(time.monotonic()-started,3),'suite':'unchanged tests/test_demo_app.py against isolated trusted app'}
        except subprocess.TimeoutExpired:return {'status':'failed','reason':'regression_timeout'}

def operational_verification(p,workspace):
    from operations.monitoring import health_check,collect_logs,collect_metrics
    baseline=p['baseline'];original=inspect_container(baseline['container_id']);image=image_record(original['image_id'])
    if original['scenario']!='missing-config' or image['build_context_sha256']!=baseline['image_context_sha256']:raise RemediationError('original_deployment_changed')
    if read_regular(workspace,'verification.env')!=b'DEMO_SCENARIO=healthy\nAPP_SERVICE_NAME=task-demo\n':raise RemediationError('unapproved_configuration')
    cid=None;result={'status':'failed','created_container':None,'cleanup':'not_needed','before':baseline}
    try:
        created=start_demo(original['image_id'],scenario='healthy',authorized=True,cleanup_failed_start=True);cid=created['container_id'];result['created_container']=cid
        start=time.monotonic();health=None
        while time.monotonic()-start<25:
            health=health_check(cid)
            if health['collection_status']=='completed' and (health.get('data') or {}).get('ready') is True:break
            time.sleep(.5)
        result.update(after_health=health,after_container=inspect_container(cid),after_logs=collect_logs(cid,max_lines=30),after_metrics=collect_metrics(cid))
        data=(health or {}).get('data') or {};before=baseline['health']['data']
        logs=result['after_logs'];new_errors=any(row.get('level') in ('ERROR','CRITICAL') for row in logs.get('data') or [])
        passed=before.get('http_status')==503 and before.get('ready') is False and data.get('http_status')==200 and data.get('ready') is True and all((data.get('checks') or {}).values()) and logs['collection_status']=='completed' and not new_errors and result['after_metrics']['collection_status']=='completed'
        result['status']='passed' if passed else 'failed'
        after_original=inspect_container(original['container_id'])
        result['original_container_unchanged']=all(after_original.get(k)==original.get(k) for k in ('image_id','scenario','host_ip','host_port','memory_limit_bytes','cpu_limit','security','running'))
        if not result['original_container_unchanged']:result['status']='failed'
    finally:
        if cid:
            try:stop_container(cid,remove=True);result['cleanup']='removed_owned_verification_container'
            except DockerError:result['cleanup']='failed_manual_owned_cleanup_required';result['status']='failed'
    return result

def verify_applied(path):
    path=proposal_path(path);p=load_proposal(path);decision=decision_for(p)
    with lock(path.parent/'execution.lock'):
        state=read_sealed(execution_path(path))
        if state['status']!='applied_in_isolated_workspace' or state['proposal_sha256']!=digest(p):raise RemediationError('not_pending_verification')
        if not re.fullmatch(r'isolated-[A-Za-z0-9_-]+',state['workspace']):raise RemediationError('invalid_workspace')
        workspace=path.parent/state['workspace'];result={'status':'verification_failed','scanner':None,'comparison':None,'regression':{'status':'not_executed'},'operations':None,'rollback':False}
        try:
            root=validate_current(p)
            names=list(state['workspace_hashes'])
            if workspace.is_symlink() or set(q.name for q in workspace.iterdir())!=set(names) or inventory(workspace,names)!=state['workspace_hashes']:raise RemediationError('workspace_changed_after_apply')
            if p['recipe']=='restore_demo_configuration':
                if not decision['verification_container_authorized']:raise RemediationError('verification_container_not_authorized')
                result['regression']=run_demo_regression(workspace,p)
                if result['regression']['status']!='passed':raise RemediationError('regression_failed')
                result['operations']=operational_verification(p,workspace)
                if result['operations']['status']!='passed':raise RemediationError('operational_verification_failed')
                result['status']='verification_passed'
            else:
                after=scan_category(workspace,RECIPES[p['recipe']],limits=ScanLimits(timeout=90));result['scanner']=after
                result['comparison']=scanner_comparison(p,after)
                result['regression']={'status':'not_applicable','reason':'scan_only_fixture_never_executed'}
                if not result['comparison']['passed']:raise RemediationError('scanner_verification_failed')
                result['status']='partially_verified' # Scan scope verified; functional compatibility intentionally untested.
            result['original_project_unchanged']=inventory(root,project_files(root))==p['source_hashes']
            if not result['original_project_unchanged']:raise RemediationError('original_project_changed')
        except Exception as error:
            result['failure_reason']=str(error) if isinstance(error,RemediationError) else 'verification_tool_failed'
            result['status']='rolled_back';result['rollback']=True
            root=Path(p['project_directory'])
            try:result['original_project_unchanged']=inventory(root,project_files(root))==p['source_hashes']
            except (OSError,ValueError):result['original_project_unchanged']=False
        finally:
            # Discard every verification copy, successful or failed. No original is restored/overwritten.
            if workspace.is_symlink():workspace.unlink()
            elif workspace.exists():shutil.rmtree(workspace)
        state.update(result,verified_at=utc(),isolated_workspace_discarded=True)
        write_json(execution_path(path),seal(state));write_result(path,p,decision,state);return state

def write_result(path,p,decision,result):
    report={'remediation_id':p['remediation_id'],'investigation_id':p['investigation_id'],'project_id':p['project_id'],
            'proposal_sha256':digest(p),'recipe':p['recipe'],'supporting_evidence_ids':p['supporting_evidence_ids'],
            'proposal_diff':p['sanitized_diff'],'approval':decision,'execution':result,'before':p['baseline'],
            'limitations':p['risks'],'scope':'controlled isolated demonstration; no original changes, credential rotation or hosted deployment'}
    write_json(path.parent/'result.json',report,exclusive=True)
    text='\n'.join(['# Remediation verification','',f"Outcome: {result['status']}",f"Recipe: {p['recipe']}",
         f"Approval: {decision['status']} at {decision['timestamp']}",f"Original target unchanged: {result.get('original_project_unchanged')}",
         f"Rollback: {result['rollback']}",'','```diff',p['sanitized_diff'],'```','','## Actual verification evidence','',
         '```json',json.dumps(result,indent=2),'```','','## Limitations','',*['- '+v for v in p['risks']],''])
    fd=os.open(path.parent/'result.md',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:stream.write(text)
