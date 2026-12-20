"""Start the suite locally. Ctrl+C terminates only processes created by this launcher."""
import argparse
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]
PROJECTS={'telecom':'telecom-call-analytics','network':'network-ai-analytics','devsecops':'autonomous-devsecops'}
PORTS={'telecom':8631,'network':8632,'devsecops':8633}

def python_for(module):
    value=os.getenv('SUITE_'+module.upper()+'_PYTHON')
    return Path(value).resolve() if value else ROOT/PROJECTS[module]/'.venv/bin/python'

def validate(host,port):
    hosted=os.getenv('SUITE_HOSTED')=='1'
    if host not in ('127.0.0.1','0.0.0.0'):raise ValueError('Use loopback locally or the explicit hosted bind address.')
    if host!='127.0.0.1' and not hosted:raise ValueError('External access requires hosted mode and TLS ingress.')
    if hosted and os.getenv('SUITE_PUBLIC_ACCESS','0') not in ('0','1'):raise ValueError('SUITE_PUBLIC_ACCESS must be 0 or 1.')
    if hosted and os.getenv('SUITE_PUBLIC_ACCESS')!='1' and (not os.getenv('SUITE_AUTH_USER') or len(os.getenv('SUITE_AUTH_PASSWORD',''))<20):raise ValueError('Private hosted mode requires auth user and password of at least 20 characters.')
    if hosted:
        origin=urlsplit(os.getenv('SUITE_PUBLIC_ORIGIN',''))
        if origin.scheme!='https' or not origin.hostname or origin.username or origin.password or origin.path not in ('','/') or origin.query or origin.fragment:raise ValueError('Configure an exact HTTPS origin without credentials, paths, query or fragment.')
        origin.port  # Reject malformed port syntax before starting processes.
    for module in PROJECTS:
        if not python_for(module).is_file():raise ValueError(f'Create the {module} environment using its README first.')
    if not (ROOT/PROJECTS['telecom']/'build/call_analytics').is_file():raise ValueError('Build Telecom with make once before launch.')
    for address,candidate in [(host,port),*[('127.0.0.1',p) for p in PORTS.values()]]:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:sock.bind((address,candidate))
            except OSError:raise ValueError(f'Port {candidate} is occupied. Stop only your previous suite instance or choose another gateway port.') from None

def stop(children):
    for child in children:
        if child.poll() is None:child.terminate()
    deadline=time.monotonic()+12
    for child in children:
        try:child.wait(timeout=max(.1,deadline-time.monotonic()))
        except subprocess.TimeoutExpired:child.kill();child.wait()

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--port',type=int,default=8620);parser.add_argument('--host',default='127.0.0.1');args=parser.parse_args()
    if not 1024<=args.port<=65535:parser.error('Choose a port from 1024 to 65535.')
    try:validate(args.host,args.port)
    except ValueError as error:parser.error(str(error))
    children=[];streams=[];directory=Path(tempfile.mkdtemp(prefix='incedo-suite-'))
    print('Private local suite logs:',directory,flush=True)
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    try:
        for module,project in ([] if os.getenv('SUITE_HOSTED')=='1' else PROJECTS.items()):
            env=os.environ.copy();env.pop('SUITE_AUTH_USER',None);env.pop('SUITE_AUTH_PASSWORD',None);env['SUITE_ACTIVE']='1'
            stream=(directory/(module+'.log')).open('wb');streams.append(stream)
            command=[str(python_for(module)),'-m','streamlit','run','app.py','--server.address','127.0.0.1','--server.port',str(PORTS[module]),'--server.baseUrlPath',module,'--server.headless','true','--server.fileWatcherType','none','--browser.gatherUsageStats','false','--theme.primaryColor','#0F766E','--theme.backgroundColor','#F8FAFC','--theme.secondaryBackgroundColor','#FFFFFF','--theme.textColor','#0F172A']
            if os.getenv('SUITE_HOSTED')=='1':
                origin=urlsplit(os.environ['SUITE_PUBLIC_ORIGIN'])
                command+=['--server.maxUploadSize','64','--browser.serverAddress',origin.hostname,'--browser.serverPort',str(origin.port or 443)]
                env.update(DEVSECOPS_ZIP_COMPRESSED=str(64*1024*1024),DEVSECOPS_ZIP_EXPANDED=str(128*1024*1024),DEVSECOPS_ZIP_FILE_BYTES=str(16*1024*1024),DEVSECOPS_ZIP_ENTRIES='2000')
            children.append(subprocess.Popen(command,cwd=ROOT/project,env=env,stdout=stream,stderr=subprocess.STDOUT))
        pending=set() if os.getenv('SUITE_HOSTED')=='1' else set(PROJECTS);deadline=time.monotonic()+(180 if os.getenv('SUITE_HOSTED')=='1' else 60)
        while pending and time.monotonic()<deadline:
            for module in list(pending):
                if children[list(PROJECTS).index(module)].poll() is not None:raise RuntimeError(module+' exited; inspect its local log.')
                try:
                    with urlopen(f'http://127.0.0.1:{PORTS[module]}/{module}/_stcore/health',timeout=1) as response:
                        if response.status==200:pending.remove(module)
                except OSError:pass
            if pending:time.sleep(.2)
        if pending:raise RuntimeError('Startup timed out; inspect local module logs.')
        children.append(subprocess.Popen([str(python_for('network')),'-m','uvicorn','suite.gateway:app','--host',args.host,'--port',str(args.port),'--no-access-log','--ws-ping-timeout','120','--ws-per-message-deflate','false'],cwd=ROOT))
        print(f'Intelligent Network & DevSecOps Suite: http://{args.host}:{args.port}',flush=True)
        print('Ctrl+C stops owned suite processes. Stop monitoring in the UI before shutdown.',flush=True)
        while all(child.poll() is None for child in children):time.sleep(.5)
        raise RuntimeError('A suite process stopped; shutting down remaining owned processes.')
    except KeyboardInterrupt:pass
    except Exception as error:print('Suite stopped:',str(error),file=sys.stderr);return 1
    finally:
        stop(children)
        for stream in streams:stream.close()
    return 0
if __name__=='__main__':sys.exit(main())
