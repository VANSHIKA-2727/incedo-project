"""Session-local dashboard helpers: safe uploads, report association and bounded CLI bridge.

Business logic stays in the existing backend. No uploaded code is executed.
"""
from dataclasses import dataclass,field,asdict
from collections import OrderedDict
import hashlib
import io
import json
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
import zipfile
import threading
import time
import copy

from backend.project_inspector import validate_project,inspect_project,save_report,EXCLUDED
from backend.security_scan import scan_project
from backend.remediation import private_directory,read_regular,load_proposal,digest,validate_current,decide,apply,verify_applied,read_sealed,STORE
from operations.docker_runtime import ROOT,DEMO,PROJECT_ID,read_state,engine_info,inspect_container,image_record,build_demo,start_demo,stop_container,DockerError
from backend.operations_scan import operations_report
from scanners.findings import safe_text
from scanners.runner import restricted_environment

FIXTURES=ROOT/'tests/fixtures/security'
UPLOADS=ROOT/'workspaces/dashboard'

class DashboardError(ValueError):pass

class ActionInProgress(DashboardError):pass

def project_id(path):return 'project_'+hashlib.sha256(os.fsencode(path)).hexdigest()[:24]

def clean(value,key=None):
    """Extra display redaction; preserve generated identifiers/hashes for usable evidence links."""
    if isinstance(value,(str,dict,list)) and key and str(key).lower() in ('api_key','apikey','llm_api_key','password','authorization','access_token','private_key','secret','raw_secret','secret_value'):
        return '[REDACTED]'
    if isinstance(value,dict):return {k:clean(v,k) for k,v in value.items()}
    if isinstance(value,(list,tuple)):return [clean(v,key) for v in value]
    if isinstance(value,str):
        if re.fullmatch(r'(?:ev_|finding_|evidence_|investigation_|remediation_|project_)[0-9a-f]{16,64}',value) or (key is not None and re.fullmatch('[0-9a-f]{64}',value)) or re.fullmatch('sha256:[0-9a-f]{64}',value):return value
        return safe_text(value,10000)
    return value

def authorized_local(value):
    if os.getenv('SUITE_HOSTED')=='1':raise DashboardError('Hosted mode supports authorized ZIP uploads only.')
    root=Path(os.getenv('DEVSECOPS_PROJECTS_ROOT',str(ROOT.parent))).expanduser().resolve(strict=True)
    if root in (Path('/'),Path.home(),Path('/Users'),Path('/private'),Path('/tmp')):raise DashboardError('Choose a dedicated projects root, not a host-wide directory.')
    path=validate_project(value)
    if path==root or not path.is_relative_to(root) or any(p in ('.ssh','.aws','.codex') for p in path.relative_to(root).parts):
        raise DashboardError('Choose an authorized project inside DEVSECOPS_PROJECTS_ROOT; broad host paths are blocked.')
    return path

@dataclass(frozen=True)
class ZipLimits:
    compressed:int=1024*1024*1024
    expanded:int=2*1024*1024*1024
    file_bytes:int=64*1024*1024
    entries:int=10000
    ratio:int=200
    def __post_init__(self):
        for name,maximum in [('compressed',1024*1024*1024),('expanded',2*1024*1024*1024),('file_bytes',64*1024*1024),('entries',10000),('ratio',1000)]:
            value=getattr(self,name)
            if type(value)is not int or not 1<=value<=maximum:raise DashboardError('Invalid ZIP limits.')
    @classmethod
    def configured(cls):
        return cls(**{name:int(os.getenv('DEVSECOPS_ZIP_'+name.upper(),str(getattr(cls(),name)))) for name in ('compressed','expanded','file_bytes','entries','ratio')})


def extract_zip(data,limits=None,progress=None):
    limits=limits or ZipLimits.configured()
    # UploadedFile is already a seekable in-memory stream; avoid getvalue()/BytesIO copies for 1 GB uploads.
    stream=io.BytesIO(data) if isinstance(data,(bytes,bytearray)) else data
    original_position=stream.tell();stream.seek(0,os.SEEK_END);compressed_size=stream.tell();stream.seek(0)
    if not compressed_size or compressed_size>limits.compressed:
        stream.seek(original_position)
        raise DashboardError('ZIP compressed size exceeds the limit or archive is empty.')
    private_directory(UPLOADS);owner=tempfile.TemporaryDirectory(prefix='upload-',dir=UPLOADS)
    root=Path(owner.name);seen={};total=0;written=0;omitted=0
    try:
        with zipfile.ZipFile(stream) as archive:
            entries=archive.infolist()
            if not entries or len(entries)>100000:raise DashboardError('ZIP has too many archive entries (maximum 100,000) or is empty.')
            checked=[]
            for index,info in enumerate(entries):
                if progress and index%1000==0:progress('Checking archive entries',index,len(entries))
                name=info.filename
                if getattr(info,'orig_filename',name)!=name:raise DashboardError('Unsafe ZIP filename encoding.')
                if '\\' in name or '\x00' in name or re.match(r'^[A-Za-z]:',name):raise DashboardError('Unsafe ZIP path.')
                path=PurePosixPath(name)
                if path.is_absolute() or any(p in ('..','.') for p in name.rstrip('/').split('/')) or not name.rstrip('/') or path.as_posix()!=name.rstrip('/'):
                    raise DashboardError('Unsafe ZIP path.')
                if len(name)>2048:raise DashboardError('ZIP path is too long.')
                if info.flag_bits&1 or info.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise DashboardError('Encrypted or unsupported ZIP entry.')
                if stat.S_IFMT(info.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR,stat.S_IFLNK):raise DashboardError('Unsafe ZIP device or special file.')
                # Never extract or follow anything inside generated/private folders, including venv links.

                if any(part in EXCLUDED|{'__MACOSX','.ssh','.aws','instance'} for part in path.parts) or path.name in ('.DS_Store','Thumbs.db','desktop.ini'):
                    omitted+=1;continue
                if len(checked)>=limits.entries:raise DashboardError(f'ZIP contains more than {limits.entries:,} project entries after generated folders are excluded. Upload source files only.')
                mode=info.external_attr>>16;kind=stat.S_IFMT(mode)
                if info.flag_bits&1 or kind not in (0,stat.S_IFREG,stat.S_IFDIR) or info.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise DashboardError('Encrypted, linked or unsupported ZIP entry.')
                key=name.rstrip('/').casefold()
                if key in seen:raise DashboardError('Duplicate or case-colliding ZIP paths.')
                seen[key]=info.is_dir()
                total+=info.file_size
                if info.file_size>limits.file_bytes:raise DashboardError(f'A project file exceeds {limits.file_bytes//1024//1024} MB: '+(safe_text(name,180) or 'file'))
                if total>limits.expanded:raise DashboardError(f'Project files expand beyond the {limits.expanded//1024//1024} MB extraction limit.')
                if info.file_size>max(info.compress_size,1)*limits.ratio:raise DashboardError('A project file exceeds the safe compression ratio: '+(safe_text(name,180) or 'file'))
                checked.append((info,path))
            for key in seen:
                parts=key.split('/')
                if any('/'.join(parts[:i]) in seen and not seen['/'.join(parts[:i])] for i in range(1,len(parts))):raise DashboardError('Conflicting ZIP file/directory paths.')
            for index,(info,path) in enumerate(checked):
                if progress and (index%25==0 or index==len(checked)-1):progress('Extracting project files',index,len(checked))
                target=root.joinpath(*path.parts)
                if info.is_dir():target.mkdir(parents=True,mode=0o700,exist_ok=True);continue
                target.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
                fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as output,archive.open(info) as source:
                    actual=0
                    while chunk:=source.read(65536):
                        actual+=len(chunk);written+=len(chunk)
                        if actual>limits.file_bytes or written>limits.expanded:raise DashboardError('ZIP streaming extraction limit exceeded.')
                        output.write(chunk)
                    if actual!=info.file_size:raise DashboardError('Inconsistent ZIP entry size.')
            if progress:progress('Project files extracted',len(checked),len(checked))
            if not any(p.is_file() for p in root.rglob('*')):raise DashboardError('No usable project files in ZIP.')
        # A common single wrapper directory is selected without moving/overwriting files.
        children=list(root.iterdir());project=children[0] if len(children)==1 and children[0].is_dir() else root
        return owner,project,{'entries':len(entries),'project_entries':len(checked),'expanded_bytes':written,'excluded_entries':omitted}
    except BaseException as error:
        owner.cleanup()
        if isinstance(error,DashboardError):raise
        if isinstance(error,(zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError,ValueError)):
            raise DashboardError('Malformed or unsafe ZIP; no workspace was retained.') from None
        raise
    finally:
        try:stream.seek(original_position)
        except (OSError,ValueError):pass

@dataclass
class Session:
    project:Path|None=None
    kind:str|None=None
    generation:str=field(default_factory=lambda:uuid.uuid4().hex)
    upload_owner:object=None
    data:dict=field(default_factory=dict)
    artifacts:OrderedDict=field(default_factory=OrderedDict)
    created_containers:set=field(default_factory=set)
    busy:bool=False
    schema_version:int=2
    _action_thread:object=field(default=None,repr=False)
    _action_token:str|None=field(default=None,repr=False)
    _action_name:str|None=None
    _action_started:float|None=None
    @property
    def pid(self):return project_id(self.project) if self.project else None
    def select(self,path,kind,owner=None):
        path=validate_project(path)
        if self.upload_owner and self.upload_owner is not owner:self.upload_owner.cleanup()
        # Only the explicitly selected, canonical trusted local demo has runtime
        # capabilities. Uploaded copies and other local projects remain static.
        self.project=path;self.kind='demo' if kind=='local' and path==DEMO.resolve() else kind
        self.upload_owner=owner;self.generation=uuid.uuid4().hex
        self.data.clear();self.artifacts.clear()
    def clear(self):
        if self.upload_owner:self.upload_owner.cleanup()
        self.project=None;self.kind=None;self.upload_owner=None;self.generation=uuid.uuid4().hex;self.data.clear();self.artifacts.clear()
    def add_report(self,label,value,mime='application/json'):
        if not self.project:raise DashboardError('Select a project first.')
        body=json.dumps(clean(value),indent=2).encode() if not isinstance(value,(str,bytes)) else '\n'.join((safe_text(line,3000000) or '') for line in value.split('\n')).encode() if isinstance(value,str) else value
        if len(body)>3*1024*1024:raise DashboardError('Report too large for a dashboard download.')
        name=re.sub('[^a-z0-9_-]','-',label.lower())+('-'+self.generation[:8])+('.json' if mime=='application/json' else '.md')
        investigation_id=self.data.get('investigation',{}).get('investigation_id') if label.startswith(('ai-','remediation-')) else None
        self.artifacts[name]={'project_id':self.pid,'investigation_id':investigation_id,'body':body,'mime':mime}
        while len(self.artifacts)>20 or sum(len(v['body']) for v in self.artifacts.values())>12*1024*1024:self.artifacts.popitem(last=False)
    def recover_action(self):
        if self.busy and (self._action_thread is None or not self._action_thread.is_alive()):
            self.busy=False;self._action_token=None;self._action_thread=None
            self._action_name=None;self._action_started=None
            self.data['notice']='An interrupted action was cleared. You can retry safely.'
        return self.busy
    def perform(self,name,function,commit=None):
        if self.recover_action():raise ActionInProgress((self._action_name or 'Previous action')+' is still running. Wait, then refresh its status.')
        generation=self.generation;token=uuid.uuid4().hex;committed_generation=None;value=None
        self.busy=True;self._action_thread=threading.current_thread();self._action_token=token
        self._action_name=name;self._action_started=time.monotonic()
        try:
            value=function()
            if generation!=self.generation:
                if isinstance(value,tuple) and value and isinstance(value[0],tempfile.TemporaryDirectory):value[0].cleanup()
                raise DashboardError('Project changed; result was not attached to the new project.')
            if commit:
                commit(value);committed_generation=self.generation
            else:self.data[name]=value
            return value
        finally:
            if generation!=self.generation and committed_generation!=self.generation:
                self.data.clear();self.artifacts.clear()
            if self._action_token==token:
                self.busy=False;self._action_thread=None;self._action_token=None
                self._action_name=None;self._action_started=None


def _other_session_thread():
    # Only needed to safely migrate an old boolean-only lock after a code reload.
    from streamlit.runtime.scriptrunner import get_script_run_ctx
    from streamlit.runtime.scriptrunner_utils.script_run_context import SCRIPT_RUN_CONTEXT_ATTR_NAME
    context=get_script_run_ctx(suppress_warning=True)
    if context is None:return None
    for thread in threading.enumerate():
        other=getattr(thread,SCRIPT_RUN_CONTEXT_ATTR_NAME,None)
        if thread is not threading.current_thread() and thread.is_alive() and other is not None and other.session_id==context.session_id:return thread
    return None


def prepare_session(previous):
    """Upgrade old session objects and recover abandoned locks without unlocking a live task."""
    if isinstance(previous,Session) and previous.schema_version==2:
        session=previous
        if session.kind=='local' and session.project==DEMO.resolve():session.kind='demo'
        # A new render on this same thread cannot still be executing the preceding callback.
        if session.busy and session._action_thread is threading.current_thread():session._action_thread=None
        session.recover_action();return session
    session=Session()
    if previous is None:return session
    session.project=getattr(previous,'project',None);session.kind=getattr(previous,'kind',None)
    if session.kind=='local' and session.project==DEMO.resolve():session.kind='demo'
    session.upload_owner=getattr(previous,'upload_owner',None)
    old_data={k:v for k,v in getattr(previous,'data',{}).items() if k!='_last_action'}
    session.data=copy.deepcopy(old_data);session.artifacts=copy.deepcopy(getattr(previous,'artifacts',OrderedDict()))
    session.created_containers=set(getattr(previous,'created_containers',set()))
    # Retire the old object; its interrupted callback cannot write into the new result dictionaries.
    previous.generation=uuid.uuid4().hex;previous.data={};previous.artifacts=OrderedDict();previous.upload_owner=None
    for key in ('proposal','proposal_path','approved_generation','decision'):session.data.pop(key,None)
    if getattr(previous,'busy',False):
        owner=_other_session_thread()
        if owner:
            session.busy=True;session._action_thread=owner;session._action_name='Previous action'
        else:session.data['notice']='An interrupted action was cleared. You can retry safely.'
    return session


def visible_reports(session):
    current=session.data.get('investigation',{}).get('investigation_id')
    return {name:item for name,item in session.artifacts.items() if item['project_id']==session.pid and (item.get('investigation_id') is None or item['investigation_id']==current)}


def report_artifacts(session):
    """Current collected evidence, including tool diagnostics not saved as artifacts."""
    if not session.project:return {}
    artifacts=dict(visible_reports(session))
    mapping={'inspection':'inspection','security':'security','investigation':'ai-investigation',
             'operations':'operations','image_scan':'image-scan','pipeline':'local-ci-evidence',
             'scanner_health':'scanner-installation','runtime_inventory':'runtime-inventory',
             'upload_summary':'upload-summary'}
    for key,label in mapping.items():
        value=session.data.get(key)
        if value is None:continue
        # Use the latest session result; never export state paths or credentials.
        for name in list(artifacts):
            if name.rsplit('-',1)[0]==label:del artifacts[name]
        artifacts[label+'-current.json']={'body':json.dumps(clean(value),indent=2).encode(),'mime':'application/json'}
    return artifacts


def pdf_export(session):
    """Cache only this session's current, redacted evidence; changes invalidate it."""
    from backend.pdf_report import build_pdf,FORMAT_VERSION
    artifacts=report_artifacts(session)
    if not artifacts:return None
    identity=hashlib.sha256(FORMAT_VERSION.encode()+session.generation.encode()+b''.join(
        name.encode()+item['body'] for name,item in artifacts.items())).hexdigest()
    cached=session.data.get('_pdf_export')
    if cached and cached['identity']==identity:return cached['body']
    body=build_pdf(clean(session.project.name),artifacts)
    session.data['_pdf_export']={'identity':identity,'body':body}
    return body


def require_demo(session):
    if os.getenv('SUITE_HOSTED')=='1':raise DashboardError('Hosted runtime and Docker actions are disabled.')
    if session.kind!='demo' or session.project!=DEMO.resolve():raise DashboardError('Runtime actions require the trusted local demo directory.')

def inspect(session):
    result=inspect_project(session.project);session.data['inspection']=result;session.add_report('inspection',result);return result

def scan(session,categories,progress=None,include_large=False):
    if not categories:raise DashboardError('Select at least one scan category.')
    options={'progress':progress} if progress else {}
    if include_large:
        from scanners.runner import ScanLimits
        options['limits']=ScanLimits(max_file_bytes=16*1024*1024,max_total_bytes=64*1024*1024)
    result=scan_project(session.project,categories,**options);session.data['security']=result;session.add_report('security',result);return result

def scanner_health():
    """Probe installed trusted binaries only; this does not scan or call an AI API."""
    from scanners.adapters import version
    from scanners.runner import execution_context
    results=[]
    with execution_context() as context:
        for tool in ('semgrep','trivy','gitleaks'):
            value,probe=version(tool,context)
            results.append({'tool':tool,'version':value or 'Unavailable',
                            'installation':'Available' if value and probe.get('returncode')==0 else 'Unavailable',
                            'meaning':'Version probe only; run a scan to verify detection.'})
    return results


def refresh_runtime(session):
    require_demo(session);engine=engine_info();targets=[];images=[]
    if engine['available']:
        state=read_state()
        for cid in list(state['containers'])[:30]:
            try:targets.append(inspect_container(cid))
            except DockerError:pass
        for iid in list(state['images'])[-10:]:
            try:images.append(image_record(iid))
            except DockerError:pass
    result={'engine':engine,'targets':targets,'images':images};session.data['runtime_inventory']=result;return result

def start_runtime(session,image,scenario,authorized):
    require_demo(session)
    if not authorized or image not in {i['image_id'] for i in session.data.get('runtime_inventory',{}).get('images',[])}:raise DashboardError('Select a verified owned image and explicitly authorize container creation.')
    # Duplicate clicks reuse the already-created same-session target rather than create another.
    for cid in session.created_containers:
        try:
            existing=inspect_container(cid)
            if existing['image_id']==image and existing['scenario']==scenario and existing['running']:
                session.data['runtime_target']=cid;return existing
        except DockerError:pass
    created=start_demo(image,scenario=scenario,authorized=True,cleanup_failed_start=True)
    session.created_containers.add(created['container_id']);session.data['runtime_target']=created['container_id'];return created

def remove_runtime(session,authorized):
    require_demo(session);cid=session.data.get('runtime_target')
    if not authorized or cid not in session.created_containers:raise DashboardError('Only explicitly authorized same-session container removal is available.')
    result=stop_container(cid,remove=True);session.created_containers.remove(cid)
    for key in ('runtime_target','operations','operational_capture'):session.data.pop(key,None)
    return result

def collect_runtime(session,duration,interval):
    require_demo(session);cid=session.data.get('runtime_target')
    if not cid:raise DashboardError('Select an existing authorized runtime target.')
    result=operations_report(cid,duration=duration,interval=interval)
    session.data['operations']=result;session.add_report('operations',result);return result


def read_report(path):
    path=Path(path)
    if not path.is_absolute() or not path.is_relative_to(ROOT/'reports') or any(p.is_symlink() for p in [path,*path.parents]):raise DashboardError('Report is outside the authorized output directory.')
    return json.loads(read_regular(path.parent,path.name,2500000))

def attach_investigation(session,path):
    report=read_report(path)
    if report.get('project_id')!=session.pid or Path(report.get('local_scope',{}).get('project_directory','')).resolve()!=session.project:raise DashboardError('Investigation belongs to another project.')
    session.data['investigation']=report;session.data['investigation_path']=str(path)
    from datetime import datetime,timezone
    session.data.pop('_ai_retry_until',None)
    try:
        age=max(0,(datetime.now(timezone.utc)-datetime.fromisoformat(report['created_at'])).total_seconds())
        delay=float(report.get('provider_rate_limits',{}).get('retry-after',0))-age
        if 0<delay<=86400:session.data['_ai_retry_until']=time.monotonic()+delay
    except (KeyError,ValueError,TypeError):pass
    for key in ('proposal','proposal_path','approved_generation','verification','decision'):session.data.pop(key,None)
    session.add_report('ai-investigation',report)
    md=Path(path).with_suffix('.md')
    if md.exists():session.add_report('ai-investigation',read_regular(md.parent,md.name,2500000).decode(),'text/markdown')
    return report

def cooldown_remaining(session):
    import math
    return max(0,math.ceil(session.data.get('_ai_retry_until',0)-time.monotonic()))


def histories(session):
    # Anonymous visitors must not browse investigations saved by another session.
    if os.getenv('SUITE_HOSTED')=='1' and os.getenv('SUITE_PUBLIC_ACCESS')=='1':return []
    if not session.pid:return []
    base=ROOT/'reports'/session.pid
    if not base.exists() or base.is_symlink():return []
    return sorted([p for p in base.glob('investigation_*/investigation.json') if not p.is_symlink()],key=lambda p:p.stat().st_mtime,reverse=True)[:20]

def cli(session,action,**params):
    """Run only existing fixed CLIs; the AI deadline stays on the worker's main thread."""
    if not session.project:raise DashboardError('Select a project first.')
    command=[sys.executable,'-m']
    if action=='investigate':
        if cooldown_remaining(session):raise DashboardError('The AI provider requested a cooldown. Wait '+str(cooldown_remaining(session))+' seconds before starting another investigation.')
        objective=params.get('objective','security')
        if objective not in ('security','full','operations') or params.get('authorized') is not True:raise DashboardError('Authorize sanitized evidence transfer before starting AI.')
        seconds=params.get('seconds',180)
        if type(seconds)is not int or not 30<=seconds<=300:raise DashboardError('Invalid investigation time budget.')
        command+=['ai.investigate','--project',str(session.project),'--objective',objective,'--allow-external','--max-seconds',str(seconds)]
        if session.kind=='demo' and session.data.get('runtime_target'):command+=['--container',session.data['runtime_target']]
        if session.data.get('pipeline_path'):command+=['--pipeline-report',session.data['pipeline_path']]
        prefix='Reports: ';timeout=seconds+60
    elif action=='propose':
        investigation=session.data.get('investigation');finding=params.get('finding');evidence=params.get('evidence')
        if not investigation or bool(finding)==bool(evidence):raise DashboardError('Select one existing verified finding or scanner observation.')
        if finding and finding not in {f['finding_id'] for f in investigation.get('findings',[])}:raise DashboardError('Select an existing verified finding.')
        if evidence and evidence not in {e['evidence_id'] for e in investigation.get('evidence',[]) if e['kind']=='security_finding'}:raise DashboardError('Unknown scanner observation.')
        if session.project not in (DEMO.resolve(),FIXTURES.resolve()) or session.kind not in ('demo','fixtures'):raise DashboardError('Automatic remediation is limited to the built-in controlled demonstrations.')
        command+=['ai.remediate','propose','--investigation',session.data['investigation_path']]
        command+=['--finding',finding] if finding else ['--evidence',evidence]
        if params.get('ai'):
            if params.get('authorized') is not True:raise DashboardError('Authorize external planning first.')
            command+=['--ai','--allow-external']
        prefix='Proposal: ';timeout=170
    elif action=='capture':
        require_demo(session)
        if not session.data.get('runtime_target'):raise DashboardError('Select a runtime target.')
        command+=['ai.remediate','capture-operations','--container',session.data['runtime_target']]
        prefix='Actual deterministic capture: ';timeout=100
    else:raise DashboardError('Unsupported dashboard worker action.')
    env=restricted_environment(Path.home())
    for name in ('LLM_PROVIDER','LLM_MODEL','LLM_API_KEY','GEMINI_API_KEY','SUITE_HOSTED'):
        if os.getenv(name):env[name]=os.environ[name]
    with tempfile.TemporaryFile() as output:
        try:result=subprocess.run(command,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        except subprocess.TimeoutExpired:raise DashboardError('The bounded worker timed out; any completed backend reports remain on disk.') from None
        if output.tell()>65536:raise DashboardError('Unexpected worker output; inspect private local reports.')
        output.seek(0);text=output.read().decode('utf-8',errors='replace')
    found=next((line[len(prefix):].strip() for line in text.splitlines() if line.startswith(prefix)),None)
    if not found:raise DashboardError('Backend action was blocked or failed. Check scope, tools, provider access and approval requirements.')
    path=Path(found)/'investigation.json' if action=='investigate' else Path(found)
    if action in ('investigate','capture'):return attach_investigation(session,path)
    proposal=load_proposal(path)
    if proposal['project_id']!=session.pid or proposal['investigation_id']!=session.data['investigation']['investigation_id']:raise DashboardError('Proposal scope mismatch.')
    session.data['proposal']=proposal;session.data['proposal_path']=str(path);session.data.pop('approved_generation',None);session.data.pop('verification',None);session.data.pop('decision',None)
    session.add_report('remediation-proposal',proposal)
    session.add_report('remediation-proposal',read_regular(path.parent,'proposal.md',250000).decode(),'text/markdown')
    return proposal


def capture_scanner_context(session):
    """Adapt actual collected scanner evidence to the existing --evidence proposal API.

    This is an explicit deterministic capture, not an AI conclusion or new scanner.
    """
    from ai.evidence import Registry,AgentLimits,utc
    from ai.investigate import save_reports
    report=session.data.get('security')
    if not report or report.get('project_id')!=session.pid or not report.get('findings'):raise DashboardError('Run a current project security scan with observed findings first.')
    limits=AgentLimits();ident='investigation_'+uuid.uuid4().hex;registry=Registry(session.pid,ident,limits);mapping={}
    for item in report['findings'][:limits.max_records]:
        ref=registry.security(item,item['tool'])
        if ref:mapping[item['finding_id']]=ref
    captured={'investigation_id':ident,'project_id':session.pid,'created_at':utc(),
        'scope':{'objective':'scanner_observation_capture','runtime_bound':False},'local_scope':{'project_directory':str(session.project)},
        'status':'partial','stop_reason':'deterministic_scanner_observation_capture','provider_execution':'not_called','iterations':0,
        'executive_summary':'Actual scanner observations collected for explicit proposal review; no AI conclusions are asserted.',
        'findings':[],'evidence':list(registry.records.values()),'local_component_details':registry.display,
        'scanner_finding_to_evidence':mapping,'tool_execution_trace':[],
        'verification':{'status':'scanner_observations_only; selected issue must reproduce in proposal baseline'},
        'coverage':{'scanner_status':report['overall_status'],'scanner_results':report['scanner_results'],'registry_omitted':registry.omitted},
        'limits':asdict(limits),'limitations':['Deterministic adaptation of previously collected real scanner results; no LLM or new scan ran in this capture.','Every eligible proposal requires a fresh actual baseline and exact human approval.']}
    directory=save_reports(captured);return attach_investigation(session,directory/'investigation.json')


def propose_scanner_observation(session,source_finding,**params):
    report=session.data.get('security')
    if not report or source_finding not in {f['finding_id'] for f in report['findings']}:raise DashboardError('Unknown current scanner finding.')
    captured=capture_scanner_context(session)
    ref=captured['scanner_finding_to_evidence'].get(source_finding)
    if not ref:raise DashboardError('Selected observation is outside the bounded evidence capture.')
    return cli(session,'propose',evidence=ref,**params)


def approve_proposal(session,approved,container_authorized=False):
    path=session.data.get('proposal_path');p=load_proposal(path) if path else None
    if not p or p['project_id']!=session.pid or p['investigation_id']!=session.data.get('investigation',{}).get('investigation_id'):raise DashboardError('No current project proposal to approve.')
    if digest(p)!=digest(session.data.get('proposal',{})):raise DashboardError('The reviewed proposal changed; generate and review a fresh proposal.')
    if approved:validate_current(p)
    decision=decide(path,digest(p),approve=approved,allow_verification_container=container_authorized)
    session.data['decision']=decision
    if approved:session.data['approved_generation']=session.generation
    else:session.data.pop('approved_generation',None)
    return decision

def execute_proposal(session):
    if session.data.get('approved_generation')!=session.generation:raise DashboardError('Explicit approval is required for this project and exact proposal.')
    path=session.data['proposal_path'];p=load_proposal(path)
    if p['project_id']!=session.pid or p['investigation_id']!=session.data['investigation']['investigation_id']:raise DashboardError('Proposal scope changed.')
    if digest(p)!=digest(session.data.get('proposal',{})):raise DashboardError('The reviewed proposal changed.')
    apply(path);result=verify_applied(path);session.data['verification']=result
    report_path=Path(path).parent
    session.add_report('remediation-result',read_report(report_path/'result.json'))
    session.add_report('remediation-result',read_regular(report_path,'result.md',2500000).decode(),'text/markdown')
    session.data.setdefault('remediation_history',[]).append({'remediation_id':p['remediation_id'],'status':result['status']})
    session.data.pop('approved_generation',None);return result


def pipeline_options(session):
    if os.getenv('SUITE_HOSTED')=='1':return []
    # Local CI reports are offered only when their source scope includes this project.
    folder=ROOT/'reports/ci-local'
    if not folder.exists() or folder.is_symlink():return []
    found=[]
    for path in list(folder.glob('*.json'))[:30]:
        try:
            report=read_report(path)
            if any(r.get('project_id')==session.pid for r in report.get('source_reports',[])):found.append(path)
        except (OSError,ValueError):pass
    return found

def load_pipeline(session,path):
    if path not in pipeline_options(session):raise DashboardError('Pipeline evidence does not match this project.')
    report=read_report(path)
    result={'source':'explicitly selected historical local report','historical_not_current':True,
            'tests':report.get('tests'),'gate':report.get('gate'),'hosted_execution':'Not Available — no verified hosted run is supplied',
            'limitations':report.get('limitations',[])}
    session.data['pipeline']=result;session.data['pipeline_path']=str(path);session.add_report('local-ci-evidence',result);return result
