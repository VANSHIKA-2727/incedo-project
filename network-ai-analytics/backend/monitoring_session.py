"""One bounded, cancellable local worker with private CSV and atomic metadata."""
import atexit
from collections import deque
from dataclasses import dataclass
import copy
import csv
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import threading
import time
import uuid
import psutil
from backend.collector import COUNTERS,FIELDS,SCHEMA_VERSION,MetricsCollector,validate_interface
from backend.network_probe import PingProbe,empty_probe,utc

ROOT=Path(__file__).resolve().parents[1]
_active_lock=threading.RLock()
_active_session=None


@dataclass(frozen=True)
class SessionConfig:
    interface:str
    interval:float=5
    duration:float=60
    max_samples:int=1801
    storage_path:str=str(ROOT)
    output_dir:str=str(ROOT/'data/sessions')
    probe_target:str|None=None
    probe_timeout:float=1
    max_probes:int=120
    interface_selection:str='explicit'

    def validate(self):
        if os.getenv('SUITE_HOSTED')=='1':raise ValueError('Hosted collection is disabled. Upload historical CSV measurements collected on the intended host.')
        if self.interface_selection not in ('explicit','macos_wifi'):raise ValueError('Invalid interface selection method')
        for name,low,high in (('interval',1,60),('duration',1,1800),('probe_timeout',.2,2)):
            value=getattr(self,name)
            if type(value) not in (int,float) or not math.isfinite(value) or not low<=value<=high:raise ValueError('Invalid '+name)
        for name,low,high in (('max_samples',1,1801),('max_probes',1,120)):
            value=getattr(self,name)
            if type(value)is not int or not low<=value<=high:raise ValueError('Invalid '+name)
        if not Path(self.storage_path).expanduser().is_dir():raise ValueError('Storage path must be an existing local directory')
        if self.probe_target is not None:PingProbe(self.probe_target,self.probe_timeout)
        return validate_interface(self.interface)


def safe_directory(value):
    path=Path(value).expanduser()
    if '..' in path.parts:raise ValueError('Parent traversal is not allowed in the output path')
    path=path.absolute()
    for part in (path,*path.parents):
        if part.is_symlink():raise ValueError('Symlink output paths are not allowed; use the canonical directory')
    if path==Path(path.anchor):raise ValueError('The filesystem root is not a session output directory')
    path.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not path.is_dir() or path.stat().st_uid!=os.getuid():raise ValueError('Use a session output directory you own')
    return path


def exclusive_file(path):
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    return os.fdopen(descriptor,'w',encoding='utf-8',newline='')


class MonitoringSession:
    def __init__(self,config):
        self.config=config;self.session_id=uuid.uuid4().hex
        self._lock=threading.RLock();self._stop=threading.Event();self._thread=None
        self._recent=deque(maxlen=200);self._file=None;self._writer=None
        self._start_mono=None;self._probe_cycles=0;self._next_probe=0
        self._probe=PingProbe(config.probe_target,config.probe_timeout) if config.probe_target is not None else None
        self._info={'schema_version':SCHEMA_VERSION,'session_id':self.session_id,'data_source':'live','interface_name':config.interface,
                    'interface_selection':config.interface_selection,'traffic_scope':'aggregate selected-interface counters; not Internet-only or per-website traffic',
                    'status':'created','collection_status':'not_started','start_timestamp_utc':None,'end_timestamp_utc':None,
                    'interval_seconds':config.interval,'max_duration_seconds':config.duration,'max_samples':config.max_samples,
                    'elapsed_seconds':0,'sample_count':0,'complete_samples':0,'partial_samples':0,'failed_samples':0,'valid_sample_count':0,'valid_network_samples':0,
                    'probe':self._probe.public_config() if self._probe else {'enabled':False,'type':None},
                    'probe_min_interval_seconds':5,'probe_cycles':0,'max_probe_cycles':config.max_probes,'last_probe_status':'not_started' if self._probe else 'disabled',
                    'counter_mode':'Darwin netstat integer link counters; no wrap correction' if platform.system()=='Darwin' else 'psutil per-interface cumulative; nowrap=False','platform':platform.system(),'machine':platform.machine(),
                    'psutil_version':psutil.__version__,'storage_path':str(Path(config.storage_path).expanduser().resolve()),
                    'supported_measurements':[],'unsupported_measurements':[],'unavailable_measurements':[],
                    'collection_warnings':[],'csv_path':None,'metadata_path':None,'csv_filename':None,
                    'stop_reason':None,'finalized':False}

    def snapshot(self):
        with self._lock:return copy.deepcopy(self._info)

    def get_samples(self,limit=100):
        """Thread-safe copies of recent completed rows; full history is in the CSV."""
        if type(limit)is not int or not 1<=limit<=200:raise ValueError('Sample page limit must be 1-200')
        with self._lock:return copy.deepcopy(list(self._recent)[-limit:])

    def is_alive(self):return self._thread is not None and self._thread.is_alive()

    def wait(self,timeout=None):
        if self._thread:self._thread.join(timeout)
        return self.snapshot()

    def _warn(self,code):
        with self._lock:
            if code not in self._info['collection_warnings'] and len(self._info['collection_warnings'])<40:self._info['collection_warnings'].append(code)

    def _metadata(self):
        info=self.snapshot();destination=Path(info['metadata_path'])
        temporary=destination.with_name('.metadata_'+uuid.uuid4().hex+'.tmp')
        try:
            with exclusive_file(temporary) as file:
                json.dump(info,file,indent=2,allow_nan=False);file.write('\n');file.flush()
            os.replace(temporary,destination)
        finally:
            if temporary.exists():temporary.unlink()

    def start(self):
        global _active_session
        with _active_lock,self._lock:
            if self._info['status']!='created':raise RuntimeError('A session can only be started once')
            if _active_session is not None and _active_session.is_alive():raise RuntimeError('A monitoring session is already running in this process')
            self.config.validate()
            directory=safe_directory(self.config.output_dir)
            csv_path=directory/f'session_{self.session_id}_raw.csv';metadata_path=directory/f'session_{self.session_id}_metadata.json'
            # Reserve both unique names exclusively; never overwrite an older session.
            if csv_path.exists() or metadata_path.exists():raise FileExistsError('Session output already exists')
            try:
                self._file=exclusive_file(csv_path)
                with exclusive_file(metadata_path):pass
                self._writer=csv.DictWriter(self._file,fieldnames=FIELDS);self._writer.writeheader();self._file.flush()
                self._info.update(csv_path=str(csv_path),metadata_path=str(metadata_path),csv_filename=csv_path.name,status='running',
                                  start_timestamp_utc=utc(),collection_status='collecting')
                self._start_mono=time.monotonic();self._metadata()
                self._thread=threading.Thread(target=self._run,name='network-session-'+self.session_id[:8],daemon=True)
                _active_session=self;self._thread.start()
            except (OSError,RuntimeError):
                if self._file:self._file.close()
                self._info.update(status='failed',collection_status='failed',stop_reason='startup_failure');raise
        return self

    def stop(self):
        with self._lock:
            if self._info['status']=='created':
                self._info.update(status='cancelled',collection_status='not_started',stop_reason='cancelled_before_start',end_timestamp_utc=utc(),finalized=True)
            elif self._info['status']=='running':self._info['status']='stopping'
            self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(3)
            if self._thread.is_alive():raise TimeoutError('Worker is still stopping; outputs are not final')
        return self.snapshot()

    def _write_sample(self,row):
        encoded=dict(row);encoded['field_status']=json.dumps(encoded['field_status'],separators=(',',':'))
        encoded['collection_warning']='|'.join(encoded['collection_warning'])
        self._writer.writerow(encoded);self._file.flush()

    def _run(self):
        reason='duration_limit';fatal=False
        collector=MetricsCollector(self.config.storage_path)
        deadline=self._start_mono+self.config.duration;next_sample=self._start_mono
        try:
            while not self._stop.is_set() and time.monotonic()<deadline:
                if self._info['sample_count']>=self.config.max_samples:reason='sample_limit';break
                if self._stop.wait(max(0,min(next_sample,deadline)-time.monotonic())):break
                if self._stop.is_set() or time.monotonic()>=deadline:break
                cycle=time.monotonic();stamp=utc();row=collector.collect(self.config.interface)
                if self._probe and not self._stop.is_set() and self._probe_cycles<self.config.max_probes and cycle>=self._next_probe:
                    try:probe=self._probe.measure(self.config.interface,self._stop,budget=deadline-time.monotonic())
                    except (OSError,subprocess.SubprocessError,ValueError):probe=empty_probe('unavailable')
                    self._probe_cycles+=1
                    self._next_probe=cycle+max(5,self.config.interval)
                else:probe=empty_probe('disabled' if not self._probe else 'limit_reached' if self._probe_cycles>=self.config.max_probes else 'not_due')
                row.update(probe)
                good=any(row.get(k) is not None for k in (*COUNTERS,'cpu_percent','memory_percent','storage_percent'))
                expected_ok=all(row[k]=='ok' for k in ('network_status','cpu_status','memory_status','storage_status'))
                probe_ok=row['probe_status'] in ('ok','disabled','limit_reached','not_due')
                row['sample_status']='complete' if expected_ok and probe_ok else 'partial' if good else 'failed'
                if not probe_ok:row['collection_warning'].append('probe_'+row['probe_status'])
                duration=time.monotonic()-cycle
                if duration>self.config.interval:row['collection_warning'].append('sampling_overrun')
                row.update(schema_version=SCHEMA_VERSION,session_id=self.session_id,sample_index=self._info['sample_count'],
                           timestamp_utc=stamp,elapsed_seconds=cycle-self._start_mono,sample_duration_seconds=duration,
                           data_source='live',interface_name=self.config.interface)
                self._write_sample(row)
                with self._lock:
                    self._recent.append(row);self._info['sample_count']+=1
                    self._info[{'complete':'complete_samples','partial':'partial_samples','failed':'failed_samples'}[row['sample_status']]]+=1
                    self._info['valid_sample_count']+=int(good)
                    self._info['valid_network_samples']+=int(any(row[k] is not None for k in COUNTERS))
                    self._info['elapsed_seconds']=time.monotonic()-self._start_mono
                    self._info['probe_cycles']=self._probe_cycles;self._info['last_probe_status']=row['probe_status']
                    self._info['supported_measurements']=sorted(set(self._info['supported_measurements'])|{k for k,v in row['field_status'].items() if v=='ok'})
                    self._info['unsupported_measurements']=sorted(k for k,v in row['field_status'].items() if v=='unsupported')
                    self._info['unavailable_measurements']=sorted(k for k,v in row['field_status'].items() if v not in ('ok','unsupported'))
                    for warning in row['collection_warning']:self._warn(warning)
                self._metadata()
                if row['network_status'] in ('interface_disappeared','interface_down','counters_unavailable'):
                    reason=row['network_status'];fatal=True;break
                if time.monotonic()-cycle>self.config.interval:self._warn('schedule_slots_skipped')
                # Anchor to the original clock, skip missed slots, never overlap/catch up.
                next_sample=self._start_mono+(math.floor((time.monotonic()-self._start_mono)/self.config.interval)+1)*self.config.interval
        except OSError:reason='storage_write_failure';fatal=True;self._warn(reason)
        except Exception:reason='collection_worker_failure';fatal=True;self._warn(reason)
        finally:
            try:
                if self._file:self._file.close()
            except OSError:fatal=True;reason='storage_close_failure';self._warn(reason)
            with self._lock:
                if self._stop.is_set() and not fatal:reason='user_stop'
                self._info.update(status='failed' if fatal else 'cancelled' if self._stop.is_set() else 'completed',
                                  end_timestamp_utc=utc(),elapsed_seconds=time.monotonic()-self._start_mono,stop_reason=reason,finalized=True)
                if not self._info['valid_sample_count']:
                    self._info.update(status='failed',collection_status='failed')
                elif not self._info['valid_network_samples']:
                    self._info.update(status='failed',collection_status='partial',stop_reason='network_measurements_unavailable')
                else:self._info['collection_status']='partial' if fatal or self._info['partial_samples'] or self._info['failed_samples'] else 'complete'
            try:self._metadata()
            except OSError:
                self._warn('metadata_write_failure')
                with self._lock:self._info.update(status='failed',collection_status='partial' if self._info['valid_sample_count'] else 'failed',finalized=False)
            # On hard process termination the last metadata remains running/finalized=false.
            # Its CSV can contain a later flushed row; neither file is silently repaired.


def start_monitoring(config):return MonitoringSession(config).start()
def stop_monitoring(session):return session.stop()


def _shutdown():
    with _active_lock:session=_active_session
    if session is not None and session.is_alive():session.stop()

atexit.register(_shutdown)
