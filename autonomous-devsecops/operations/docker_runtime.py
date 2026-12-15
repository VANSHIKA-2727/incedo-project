"""Lifecycle limited to the trusted demo and locally tracked labeled containers."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import uuid

from scanners.runner import execution_context, run_process, ScanLimits

ROOT=Path(__file__).resolve().parents[1]
DEMO=ROOT/'demo_app'
STATE=ROOT/'.state/docker-targets.json'
PROJECT_ID='project_'+hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:24]
LABEL='io.incedo.devsecops'


class DockerError(RuntimeError):
    """Fixed messages only; no raw Docker stdout/stderr or environment."""


def utc():return datetime.now(timezone.utc).isoformat()


def endpoint():
    # Existing Docker Desktop on macOS, or the standard local daemon on Linux/CI.
    for socket in (Path.home()/'.docker/run/docker.sock',Path('/var/run/docker.sock')):
        if socket.exists():return 'unix://'+str(socket)
    raise DockerError('Local Docker engine socket unavailable; start the existing Docker Desktop')


def docker(args,*,timeout=30,context=None):
    """Internal fixed-command helper using the existing bounded process runner."""
    allowed={'info','build','image','create','start','inspect','stats','logs','stop','rm'}
    if not args or args[0] not in allowed or args[0]=='image' and (len(args)<2 or args[1]!='inspect'):
        raise DockerError('Unsupported Docker operation')
    def call(ctx):
        result=run_process('docker',['--host',endpoint(),*args],ctx,timeout=timeout,merge_stderr=args[0]=='logs')
        if result['status']!='exited' or result['returncode']!=0:
            raise DockerError('Docker operation failed or timed out; engine or target unavailable')
        return result['data'] or b''
    if context:return call(context)
    with execution_context(ScanLimits(timeout=min(timeout,900))) as ctx:return call(ctx)


def read_state():
    if not STATE.exists():return {'owner':uuid.uuid4().hex,'images':{},'containers':{}}
    if STATE.is_symlink() or STATE.stat().st_size>1024*1024:raise DockerError('Invalid local ownership registry')
    try:
        data=json.loads(STATE.read_text())
        if not re.fullmatch('[0-9a-f]{32}',data['owner']) or not isinstance(data['images'],dict) or not isinstance(data['containers'],dict):raise ValueError
        return data
    except (OSError,ValueError,KeyError,TypeError):raise DockerError('Invalid local ownership registry') from None


def write_state(state):
    STATE.parent.mkdir(mode=0o700,exist_ok=True)
    if STATE.parent.is_symlink():raise DockerError('Invalid local state directory')
    fd,name=tempfile.mkstemp(prefix='targets-',dir=STATE.parent)
    try:
        with os.fdopen(fd,'w') as stream:json.dump(state,stream,indent=2)
        os.replace(name,STATE)
    finally:Path(name).unlink(missing_ok=True)


def engine_info():
    try:
        data=json.loads(docker(['info','--format','{{json .}}'],timeout=15))
        return {'available':True,'server_version':data.get('ServerVersion'),'architecture':data.get('Architecture'),
                'os_type':data.get('OSType'),'cpus':data.get('NCPU'),'memory_bytes':data.get('MemTotal'),
                'connection':'explicit_local_unix_socket'}
    except (DockerError,ValueError,TypeError):return {'available':False,'reason':'local_engine_unavailable'}


def image_record(image_id):
    if not isinstance(image_id,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',image_id):raise DockerError('Use a tracked immutable image ID')
    state=read_state()
    if image_id not in state['images']:raise DockerError('Image is not tracked by this project')
    try:data=json.loads(docker(['image','inspect',image_id]))[0]
    except (ValueError,KeyError,IndexError,TypeError):raise DockerError('Invalid image inspection data') from None
    labels=data.get('Config',{}).get('Labels') or {}
    if data.get('Id')!=image_id or labels.get(LABEL+'.owner')!=state['owner'] or labels.get(LABEL+'.project')!=PROJECT_ID:
        raise DockerError('Image ownership verification failed')
    return {'image_id':image_id,'tag':state['images'][image_id]['tag'],'architecture':data.get('Architecture'),
            'os_type':data.get('Os'),'size_bytes':data.get('Size'),'user':data.get('Config',{}).get('User'),
            'build_context_sha256':state['images'][image_id]['context_sha256']}


def build_demo(*,authorized=False):
    if authorized is not True:raise DockerError('Explicit demo build authorization required')
    state=read_state();tag='autonomous-devsecops-demo:'+uuid.uuid4().hex[:12]
    with execution_context(ScanLimits(timeout=600)) as ctx:
        digests=[]
        for name in ('app.py','requirements.txt','Dockerfile','.dockerignore'):
            source=DEMO/name
            if source.is_symlink() or not source.is_file() or source.stat().st_nlink!=1:
                raise DockerError('Trusted demo build files unavailable')
            content=source.read_bytes()
            if len(content)>1024*1024:raise DockerError('Trusted build context too large')
            (ctx['target']/name).write_bytes(content)
            digests.append((name,hashlib.sha256(content).hexdigest()))
        iid=ctx['base']/'image-id'
        docker(['build','--tag',tag,'--label',LABEL+'.project='+PROJECT_ID,
                '--label',LABEL+'.owner='+state['owner'],'--iidfile',str(iid),'.'],timeout=600,context=ctx)
        image_id=iid.read_text().strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',image_id):raise DockerError('Build did not return an immutable image ID')
        state['images'][image_id]={'tag':tag,'context_sha256':hashlib.sha256(json.dumps(digests).encode()).hexdigest(),'built_at':utc()}
        write_state(state)
    return image_record(image_id)


def start_demo(image_id,*,scenario='healthy',authorized=False,cpus=.5,memory_mb=256,port=0,cleanup_failed_start=False):
    if authorized is not True:raise DockerError('Explicit container creation authorization required')
    if scenario not in ('healthy','missing-config'):raise DockerError('Unsupported demo scenario')
    if type(cpus) not in (int,float) or not math.isfinite(cpus) or not .1<=cpus<=2:raise DockerError('CPU limit must be 0.1-2')
    if type(memory_mb) is not int or not 128<=memory_mb<=1024:raise DockerError('Memory limit must be 128-1024 MiB')
    if type(port) is not int or (port!=0 and not 1024<=port<=65535):raise DockerError('Use an ephemeral or nonprivileged port')
    image=image_record(image_id)
    if image['user'] not in ('10001:10001','10001'):raise DockerError('Trusted image must declare a non-root demo user')
    state=read_state();token=uuid.uuid4().hex;name='devsecops-demo-'+scenario+'-'+token[:10]
    args=['create','--name',name,'--label',LABEL+'.project='+PROJECT_ID,'--label',LABEL+'.owner='+state['owner'],
          '--label',LABEL+'.run='+token,'--cpus',str(cpus),'--memory',str(memory_mb)+'m','--pids-limit=64',
          '--cap-drop=ALL','--security-opt=no-new-privileges','--read-only','--user=10001:10001','--restart=no',
          '--tmpfs','/app/instance:rw,noexec,nosuid,size=16m,uid=10001,gid=10001',
          '--tmpfs','/tmp:rw,noexec,nosuid,size=8m,uid=10001,gid=10001',
          '--publish','127.0.0.1:'+('' if port==0 else str(port))+':5000',
          '--health-interval=2s','--health-timeout=2s','--health-start-period=2s','--health-retries=2',
          '--env','DEMO_SCENARIO='+scenario,image_id]
    container_id=docker(args).decode().strip()
    if not re.fullmatch('[0-9a-f]{64}',container_id):raise DockerError('Container ID was not returned')
    state['containers'][container_id]={'name':name,'image_id':image_id,'run_token':token,'scenario':scenario,
                                      'created_at':utc(),'expected_running':True}
    try:write_state(state)
    except OSError:
        # A newly created but unstarted container can be removed only after
        # checking the exact labels/ID captured in this operation.
        try:
            raw=json.loads(docker(['inspect','--type=container',container_id]))[0]
            labels=raw.get('Config',{}).get('Labels') or {}
            if (raw.get('Id')==container_id and raw.get('Image')==image_id and
                not raw.get('State',{}).get('Running') and labels.get(LABEL+'.owner')==state['owner'] and
                labels.get(LABEL+'.project')==PROJECT_ID and labels.get(LABEL+'.run')==token):
                docker(['rm',container_id])
        except (DockerError,ValueError,KeyError,IndexError,TypeError):pass
        raise DockerError('Ownership state could not be saved; container was not started') from None
    # Record before start: a port/engine failure leaves a tracked recoverable ID.
    try:
        docker(['start',container_id])
        return inspect_container(container_id)
    except DockerError:
        if cleanup_failed_start:
            try:stop_container(container_id,remove=True)
            except DockerError:raise DockerError('Failed verification start requires manual cleanup of its tracked container') from None
        raise


def inspect_container(container_id):
    if not isinstance(container_id,str) or not re.fullmatch('[0-9a-f]{64}',container_id):raise DockerError('Use a tracked full container ID')
    state=read_state();record=state['containers'].get(container_id)
    if not record:raise DockerError('Container is not tracked by this project')
    try:data=json.loads(docker(['inspect','--type=container',container_id]))[0]
    except (ValueError,KeyError,IndexError,TypeError):raise DockerError('Invalid container inspection data') from None
    labels=data.get('Config',{}).get('Labels') or {}
    if (data.get('Id')!=container_id or data.get('Image')!=record['image_id'] or
        labels.get(LABEL+'.owner')!=state['owner'] or labels.get(LABEL+'.project')!=PROJECT_ID or
        labels.get(LABEL+'.run')!=record['run_token']):raise DockerError('Container ownership verification failed')
    current=data.get('State',{});host=data.get('HostConfig',{});ports=data.get('NetworkSettings',{}).get('Ports',{}).get('5000/tcp') or []
    binding=None
    for item in ports:
        if item.get('HostIp')!='127.0.0.1':raise DockerError('Demo port is not restricted to localhost')
        value=int(item['HostPort'])
        if not 1024<=value<=65535:raise DockerError('Invalid demo application port')
        binding=value
    return {'container_id':container_id,'name':record['name'],'image_id':data['Image'],'scenario':record['scenario'],
            'running':current.get('Running'),'status':current.get('Status'),'exit_code':current.get('ExitCode'),
            'oom_killed':current.get('OOMKilled'),'started_at':current.get('StartedAt'),
            'health_status':(current.get('Health') or {}).get('Status'),'restart_count':data.get('RestartCount'),
            'memory_limit_bytes':host.get('Memory'),'cpu_limit':host.get('NanoCpus',0)/1e9 if host.get('NanoCpus') else None,
            'host_port':binding,'host_ip':'127.0.0.1' if binding else None,'expected_running':record['expected_running'],
            'ownership_verified':True,
            'security':{'privileged':host.get('Privileged'),'read_only_rootfs':host.get('ReadonlyRootfs'),
                        'all_capabilities_dropped':'ALL' in (host.get('CapDrop') or []),
                        'no_new_privileges':any(v.startswith('no-new-privileges') for v in (host.get('SecurityOpt') or [])),
                        'runtime_user':data.get('Config',{}).get('User'),'pids_limit':host.get('PidsLimit'),
                        'host_directory_binds_present':bool(host.get('Binds'))},
            'timestamp':utc()}


def stop_container(container_id,*,remove=False):
    info=inspect_container(container_id)  # Verify registry and labels immediately before mutation.
    if info['running']:docker(['stop','--time=5',container_id],timeout=15)
    state=read_state();state['containers'][container_id]['expected_running']=False
    if remove:
        # Stop first; no force, prune, volume deletion or unrelated name selectors.
        inspect_container(container_id)
        docker(['rm',container_id]);del state['containers'][container_id]
    write_state(state)
    return {'container_id':container_id,'stopped':True,'removed':remove}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('engine','build','start','inspect','stats','health','logs','stop','remove'))
    parser.add_argument('--image');parser.add_argument('--container')
    parser.add_argument('--scenario',choices=('healthy','missing-config'),default='healthy')
    parser.add_argument('--authorize',action='store_true',help='Explicitly authorize the trusted demo build/container creation')
    parser.add_argument('--cpus',type=float,default=.5);parser.add_argument('--memory-mb',type=int,default=256)
    parser.add_argument('--port',type=int,default=0)
    args=parser.parse_args(argv)
    try:
        if args.action=='engine':result=engine_info()
        elif args.action=='build':result=build_demo(authorized=args.authorize)
        elif args.action=='start':result=start_demo(args.image,scenario=args.scenario,authorized=args.authorize,cpus=args.cpus,memory_mb=args.memory_mb,port=args.port)
        elif args.action=='inspect':result=inspect_container(args.container)
        elif args.action in ('stats','health','logs'):
            from operations.monitoring import collect_metrics,health_check,collect_logs
            result={'stats':collect_metrics,'health':health_check,'logs':collect_logs}[args.action](args.container)
        else:result=stop_container(args.container,remove=args.action=='remove')
        print(json.dumps(result,indent=2));return 0 if result.get('available',True) and result.get('collection_status','completed')=='completed' else 1
    except (DockerError,OSError,ValueError):
        print('Docker operation unavailable or rejected; check local engine, authorization and tracked target.',file=__import__('sys').stderr);return 1


if __name__=='__main__':raise SystemExit(main())
