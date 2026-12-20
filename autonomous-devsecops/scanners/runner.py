"""Approved scanner processes and private bounded snapshots. No shell or target execution."""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from backend.project_inspector import EXCLUDED, validate_project

TRUSTED_PATH='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin'
TOOLS={'semgrep-core','semgrep','trivy','gitleaks','docker'}
SUPPRESSED_CONFIG={'.semgrepignore','.gitleaksignore','.gitleaks.toml','trivy.yaml','trivy.yml','.trivyignore','.trivyignore.yaml'}


@dataclass(frozen=True)
class ScanLimits:
    timeout: int = 180
    max_files: int = 2000
    max_file_bytes: int = 1024*1024
    max_total_bytes: int = 32*1024*1024
    max_output_bytes: int = 8*1024*1024
    max_entries: int = 10000
    max_depth: int = 20

    def __post_init__(self):
        if any(type(n) is not int or n<=0 for n in vars(self).values()):
            raise ValueError('Scanner limits must be positive integers')
        if self.timeout>900:
            raise ValueError('Maximum scanner timeout is 900 seconds')


def executable(tool):
    if tool not in TOOLS:
        raise ValueError('Unapproved scanner')
    path=shutil.which(tool,path=TRUSTED_PATH)
    return str(Path(path).resolve()) if path else None


def restricted_environment(home):
    # No inherited credentials, proxies, project overrides, PYTHONPATH or provider settings.
    env={'PATH':TRUSTED_PATH,'HOME':str(home),'TMPDIR':str(home), 'LANG':'en_US.UTF-8',
         'SEMGREP_SEND_METRICS':'off','SEMGREP_ENABLE_VERSION_CHECK':'0',
         'DO_NOT_TRACK':'1','NO_COLOR':'1'}
    for ca in ('/etc/ssl/cert.pem','/opt/homebrew/etc/openssl@3/cert.pem'):
        if Path(ca).is_file():
            env['SSL_CERT_FILE']=ca;env['REQUESTS_CA_BUNDLE']=ca;break
    return env


@contextmanager
def snapshot(project, limits=None):
    """Copy authorized regular files only; include credential files for local secret scanning.

    Never execute copied files or trust their scanner settings. All copies and
    raw output are private and automatically deleted. Not a hostile-writer OS sandbox.
    """
    root=validate_project(project);limits=limits or ScanLimits()
    with tempfile.TemporaryDirectory(prefix='devsecops-scan-') as temp:
        base=Path(temp);target=base/'project';target.mkdir(mode=0o700)
        home=base/'home';home.mkdir(mode=0o700)
        coverage={'files':0,'bytes':0,'entries':0,'skipped':[],'partial':False}
        digests=[];stopped=False
        def skip(path,reason,partial=False):
            if len(coverage['skipped'])<200:coverage['skipped'].append({'path':path,'reason':reason})
            coverage['partial'] |= partial
        def copy(fd,relative,depth):
            nonlocal stopped
            try:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        if stopped:break
                        rel=relative/entry.name;name=rel.as_posix()
                        coverage['entries']+=1
                        if coverage['entries']>limits.max_entries:
                            skip(name,'entry_limit',True);stopped=True;break
                        try:
                            info=entry.stat(follow_symlinks=False)
                            if stat.S_ISLNK(info.st_mode):skip(name,'symlink',True);continue
                            if stat.S_ISDIR(info.st_mode):
                                if entry.name in EXCLUDED or entry.name in ('.cache','instance'):
                                    skip(name,'generated_or_private_directory');continue
                                if depth>=limits.max_depth:skip(name,'depth_limit',True);continue
                                child=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                                try:copy(child,rel,depth+1)
                                finally:os.close(child)
                                continue
                            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
                                skip(name,'special_or_multiply_linked_file',True);continue
                            if entry.name.lower().endswith(('.zip','.tar','.tar.gz','.tgz','.gz','.jar','.war','.7z')):
                                skip(name,'archive_not_scanned',True);continue
                            if entry.name in SUPPRESSED_CONFIG:
                                skip(name,'project_scanner_settings_not_used');continue
                            if entry.name.endswith(('.sqlite3','.sqlite3-wal','.sqlite3-shm')):
                                skip(name,'runtime_database_not_scanned');continue
                            if coverage['files']>=limits.max_files:
                                skip(name,'file_limit',True);stopped=True;break
                            if info.st_size>limits.max_file_bytes:
                                skip(name,'file_size_limit',True);continue
                            if coverage['bytes']+info.st_size>limits.max_total_bytes:
                                skip(name,'snapshot_byte_limit',True);stopped=True;break
                            src=os.open(entry.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                            try:
                                current=os.fstat(src)
                                if (not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or
                                    (current.st_dev,current.st_ino)!=(info.st_dev,info.st_ino)):
                                    skip(name,'file_changed',True);continue
                                with os.fdopen(os.dup(src),'rb') as stream:data=stream.read(limits.max_file_bytes+1)
                                if len(data)>limits.max_file_bytes or coverage['bytes']+len(data)>limits.max_total_bytes:
                                    skip(name,'snapshot_byte_limit',True);continue
                                after=os.fstat(src)
                                if (after.st_size,after.st_mtime_ns)!=(current.st_size,current.st_mtime_ns):
                                    skip(name,'file_changed',True);continue
                            finally:os.close(src)
                            dest=target/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                            with dest.open('xb') as out:out.write(data)
                            dest.chmod(0o600)
                            coverage['files']+=1;coverage['bytes']+=len(data)
                            digests.append((name,hashlib.sha256(data).hexdigest()))
                        except OSError:skip(name,'inaccessible_file',True)
            except OSError:skip(relative.as_posix(),'inaccessible_directory',True)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:copy(fd,Path(),0)
        finally:os.close(fd)
        fingerprint=hashlib.sha256(json.dumps(sorted(digests),separators=(',',':')).encode()).hexdigest()
        yield {'root':root,'target':target,'base':base,'home':home,'coverage':coverage,
               'fingerprint':fingerprint,'limits':limits}



@contextmanager
def execution_context(limits=None):
    """Private command workspace without copying any inspected project."""
    with tempfile.TemporaryDirectory(prefix='devsecops-exec-') as directory:
        base=Path(directory);target=base/'work';target.mkdir(mode=0o700)
        home=base/'home';home.mkdir(mode=0o700)
        yield {'base':base,'target':target,'home':home,'limits':limits or ScanLimits()}



def _terminate(process):
    """Reap fast-exiting processes; fall back to PID signals if group signals are denied."""
    if process.poll() is not None:return
    def send(sig):
        if process.poll() is not None:return
        try:os.killpg(process.pid,sig)
        except ProcessLookupError:pass
        except PermissionError:
            if process.poll() is None:
                try:process.send_signal(sig)
                except ProcessLookupError:pass
    send(signal.SIGTERM)
    try:process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        send(signal.SIGKILL);process.wait(timeout=3)


def run_process(tool, arguments, context, *, report_path=None, timeout=None, merge_stderr=False):
    """Internal adapter helper: fixed approved executable, bounded output, whole-group cleanup.

    Arguments are assembled only by scanner adapters, never by project content or an LLM.
    Returns raw JSON bytes only to the normalizer; callers must never persist/log them.
    """
    binary=executable(tool)
    if binary is None:return {'status':'tool_unavailable','returncode':None,'duration_seconds':0,'data':None,'reason':'executable_missing'}
    limits=context['limits'];started=time.monotonic();process=None
    status='exited';reason=None
    with tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
        try:
            process=subprocess.Popen([binary,*arguments],cwd=context['target'],
                env=restricted_environment(context['home']),stdout=stdout,stderr=subprocess.STDOUT if merge_stderr else stderr,
                shell=False,start_new_session=True,stdin=subprocess.DEVNULL)
            while process.poll() is None:
                if time.monotonic()-started>(timeout or limits.timeout):status='timed_out';reason='execution_timeout';break
                sizes=[os.fstat(stdout.fileno()).st_size,os.fstat(stderr.fileno()).st_size]
                if report_path and report_path.exists():sizes.append(report_path.stat().st_size)
                if max(sizes)>limits.max_output_bytes:status='failed';reason='output_limit';break
                time.sleep(.03)
            if status!='exited':
                _terminate(process)
            else:process.wait()
            if any(n>limits.max_output_bytes for n in [os.fstat(stdout.fileno()).st_size,os.fstat(stderr.fileno()).st_size]):
                status='failed';reason='output_limit'
            stream=None
            if status=='exited':
                if report_path:
                    if report_path.is_file() and report_path.stat().st_size<=limits.max_output_bytes:
                        data=report_path.read_bytes()
                    else:data=None
                else:stdout.seek(0);data=stdout.read(limits.max_output_bytes+1)
                stderr.seek(0);diagnostic=stderr.read(limits.max_output_bytes).lower()
                if (b'database' in diagnostic or b'vulnerability db' in diagnostic or b'db error' in diagnostic) and (b'error' in diagnostic or b'failed' in diagnostic):reason='database_or_network_error'
                elif b'error' in diagnostic:reason='scanner_error'
            else:data=None
            return {'status':status,'returncode':process.returncode,'duration_seconds':round(time.monotonic()-started,6),
                    'data':data,'reason':reason}
        except (OSError,KeyboardInterrupt,subprocess.TimeoutExpired):
            if process is not None and process.poll() is None:
                try:_terminate(process)
                except (OSError,subprocess.TimeoutExpired):pass
            return {'status':'failed','returncode':None,'duration_seconds':round(time.monotonic()-started,6),
                    'data':None,'reason':'execution_interrupted_or_unavailable'}
        finally:
            # Kill any surviving children after normal parent exit as well.
            if process is not None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except OSError:pass
