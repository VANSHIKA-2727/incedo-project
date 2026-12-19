"""Per-browser workspace. No global cache, provider calls on rerun or arbitrary downloads."""
from dataclasses import dataclass,field,replace
import csv
import hashlib
import io
import json
from pathlib import Path
import threading
import uuid
from backend import preprocessing as p,analytics as a,anomaly_detection as d
from backend.collector import FIELDS as RAW_FIELDS,HOST_FIELDS
from backend.monitoring_session import ROOT,SessionConfig,start_monitoring,stop_monitoring,safe_directory,exclusive_file
from ai import report_generator as ai
from ai.evidence import load_source_reports

MAX_UPLOAD=20*1024*1024

@dataclass(frozen=True)
class Options:
    window_seconds:int=30
    baseline_observations:int=10
    z_threshold:float=3.
    max_gap_seconds:float=15.
    probe_target_alias:str|None=None
    def detection(self):
        config=d.load_config();config['rolling']['minimum_observations']=self.baseline_observations
        config['rolling']['window_observations']=max(20,self.baseline_observations)
        config['rolling']['z_threshold']=self.z_threshold;config['max_gap_seconds']=self.max_gap_seconds
        d.validate_config(config);a.AnalyticsConfig(window_seconds=self.window_seconds,probe_target_alias=self.probe_target_alias).validate()
        return config
    def fingerprint(self):return hashlib.sha256(json.dumps(self.__dict__,sort_keys=True).encode()).hexdigest()

@dataclass
class Workspace:
    storage_root:Path=ROOT
    stage:str='Not started'
    source:str|None=None
    raw_path:str|None=None
    metadata_path:str|None=None
    dataset_id:str|None=None
    validation:dict|None=None
    analytics:dict|None=None
    anomalies:dict|None=None
    ai_report:dict|None=None
    rows:list=field(default_factory=list)
    artifacts:dict=field(default_factory=dict)
    options:Options=field(default_factory=Options)
    live:object|None=None
    live_adopted:str|None=None
    owned_upload:str|None=None
    busy:bool=False
    last_error:str|None=None
    generation:int=0
    _analysis_signature:str|None=None
    lock:object=field(default_factory=threading.RLock,repr=False)
    def active(self):return bool(self.live and self.live.is_alive())
    def invalidate(self):
        self._analysis_signature=None
        self.analytics=None;self.anomalies=None;self.ai_report=None;self.rows=[]
        self.artifacts={k:v for k,v in self.artifacts.items() if k=='raw_csv'}
        self.generation+=1
    def configure(self,options):
        options.detection()
        if self.active() or self.busy:raise p.ValidationError('Stop monitoring or wait for the current action before changing settings.')
        if options!=self.options:
            self.options=options;self.invalidate();self.stage='Data ready' if self.raw_path else 'Not started'
    def register(self,kind,path):
        target=Path(path)
        if target.is_symlink() or not target.is_file():raise p.ValidationError('The expected output file is unavailable.')
        self.artifacts[kind]={'path':str(target),'sha256':hashlib.sha256(target.read_bytes()).hexdigest(),'dataset_id':self.dataset_id}
    def _discard_upload(self):
        if self.owned_upload:
            path=Path(self.owned_upload)
            if path.parent==self.storage_root/'data/uploads' and path.name.startswith('upload_') and not path.is_symlink():path.unlink(missing_ok=True)
        self.owned_upload=None
    def _adopt(self,path,metadata,source,validated=None,owned=False):
        if self.active():raise p.ValidationError('Stop monitoring before selecting another dataset.')
        self._discard_upload();self.raw_path=str(path);self.metadata_path=str(metadata) if metadata else None
        self.options=replace(self.options,probe_target_alias=None)
        if source=='Historical CSV':self.live=None;self.live_adopted=None
        self.source=source;self.validation=validated;self.dataset_id=validated['quality']['dataset_id'] if validated else None
        self.invalidate();self.artifacts={};self.stage='Data ready';self.last_error=None
        self.register('raw_csv',path)
        if owned:self.owned_upload=str(path)
    def upload(self,content,filename):
        if self.active() or self.busy:raise p.ValidationError('Stop monitoring or wait for the current action before uploading.')
        if not isinstance(content,bytes) or not content or len(content)>MAX_UPLOAD:raise p.ValidationError('Choose a nonempty CSV of at most 20 MB.')
        if not isinstance(filename,str) or Path(filename).suffix.lower()!='.csv':raise p.ValidationError('Only compatible CSV files are supported.')
        directory=safe_directory(self.storage_root/'data/uploads');target=directory/f'upload_{uuid.uuid4().hex}.csv'
        try:
            # Uploaded filename is never used to construct a path.
            with exclusive_file(target) as stream:stream.write(content.decode('utf-8-sig'))
            validated=p.process_dataset(target)
            if validated['quality']['status']=='failed':raise p.ValidationError('No valid supported measurement series. Check the CSV format and measurements.')
            self._adopt(target,None,'Historical CSV',validated,owned=True)
        except (p.ValidationError,OSError,UnicodeError,ValueError):
            target.unlink(missing_ok=True);raise
    def start(self,interface,interval=5,duration=120,probe_target=None,probe_authorized=False):
        if self.active() or self.busy:raise p.ValidationError('A monitoring session or another action is already running.')
        if probe_target and not probe_authorized:raise p.ValidationError('Authorize this probe target before starting.')
        if not interface:raise p.ValidationError('Choose a network interface before starting.')
        self.options=replace(self.options,probe_target_alias=None)
        session=start_monitoring(SessionConfig(interface=interface,interval=interval,duration=duration,probe_target=probe_target,output_dir=str(self.storage_root/'data/sessions')))
        self._discard_upload();self.raw_path=None;self.metadata_path=None;self.validation=None;self.dataset_id=None;self.artifacts={};self.invalidate()
        self.live=session;self.live_adopted=None;self.source='Live monitoring';self.stage='Collecting';self.last_error=None
    def sync_live(self):
        if not self.live:return None
        snapshot=self.live.snapshot()
        if not self.live.is_alive() and not snapshot['finalized']:
            self.stage='Failed';self.last_error='Collection did not finalize. Keep the saved data local and start a new session.'
        if not self.live.is_alive() and snapshot['finalized'] and self.live_adopted!=snapshot['session_id']:
            self.live_adopted=snapshot['session_id']
            if snapshot['sample_count'] and snapshot['valid_network_samples']:
                self._adopt(snapshot['csv_path'],snapshot['metadata_path'],'Live monitoring')
                try:self.validate()
                except (p.ValidationError,OSError,ValueError):self.stage='Failed';self.last_error='Collected data could not be validated. Saved samples are preserved; start a new session or upload a compatible CSV.'
            else:self.stage='Failed';self.last_error='No usable network samples were collected. Choose an active interface and try again.'
        return snapshot
    def stop(self):
        if not self.live:return None
        stop_monitoring(self.live);return self.sync_live()
    def validate(self):
        if self.active() or not self.raw_path:raise p.ValidationError('Collect or upload a dataset before validation.')
        self.validation=p.process_dataset(self.raw_path,metadata_path=self.metadata_path)
        self.dataset_id=self.validation['quality']['dataset_id'];self.artifacts['raw_csv']['dataset_id']=self.dataset_id
        if self.validation['quality']['status']=='failed':raise p.ValidationError('No valid supported measurements are available for analysis.')
        return self.validation
    def analyze(self,progress=lambda _:None):
        with self.lock:
            if self.busy or self.active() or not self.raw_path:raise p.ValidationError('Finish collection and select a dataset before analysis.')
            self.busy=True
        try:
            raw=self.download('raw_csv')
            metadata=Path(self.metadata_path).read_bytes() if self.metadata_path else b''
            implementation=b''.join(Path(module.__file__).read_bytes() for module in (p,a,d))+Path(__file__).read_bytes()
            detection_config=self.options.detection()
            digest=hashlib.sha256()
            for piece in (raw,metadata,self.options.fingerprint().encode(),json.dumps(detection_config,sort_keys=True).encode(),implementation):digest.update(piece)
            signature=digest.hexdigest()
            if self._analysis_signature==signature and self.analytics and self.anomalies:
                for kind in ('processed_csv','data_quality_json','analytics_json','anomaly_json'):
                    self.download(kind)
                progress('Reusing verified results for unchanged input and settings')
                return
            self.stage='Validating';progress('Validating measurements')
            # A selected validation may already have been exported. Revalidate
            # with a new processing ID instead of overwriting its sealed outputs.
            exported=self.validation and (self.storage_root/'data/processed'/('processing_'+self.validation['quality']['processing_id']+'_processed.csv')).exists()
            validated=self.validate() if exported or self.metadata_path else (self.validation or self.validate())
            self.dataset_id=validated['quality']['dataset_id'];self.invalidate()
            outputs=p.export_processed(validated,self.storage_root/'data/processed',self.storage_root/'reports');self.artifacts['raw_csv']['dataset_id']=self.dataset_id
            for key,path in outputs.items():
                if path:self.register(key,path)
            self.stage='Analyzing';progress('Calculating network statistics')
            analytical=a.analyze_dataset(outputs['processed_csv'],outputs['data_quality_json'],self.metadata_path,a.AnalyticsConfig(window_seconds=self.options.window_seconds,probe_target_alias=self.options.probe_target_alias))
            self.analytics=analytical;path=a.export_analytics(analytical,self.storage_root/'reports');self.register('analytics_json',path)
            self.rows=a.load_processed(outputs['processed_csv'],outputs['data_quality_json'],self.metadata_path)['rows']
            progress('Evaluating anomaly rules')
            self.anomalies=d.detect_anomalies(outputs['processed_csv'],outputs['data_quality_json'],self.metadata_path,path,detection_config,self.options.probe_target_alias)
            path=d.export_anomalies(self.anomalies,self.storage_root/'reports');self.register('anomaly_json',path)
            progress('Preparing results')
            load_source_reports(self.artifacts['analytics_json']['path'],self.artifacts['anomaly_json']['path'],outputs['data_quality_json'],self.metadata_path)
            self.stage='Completed with limitations' if validated['quality']['status']!='completed' or self.anomalies['status']!='completed' else 'Analysis complete'
            self._analysis_signature=signature
            self.last_error=None
        except Exception:
            self.stage='Failed';self.last_error='Analysis could not finish. Completed earlier outputs are preserved; check the validation summary and retry.';raise
        finally:self.busy=False
    def generate(self,authorized=False,transport=None,progress=lambda _:None):
        with self.lock:
            if self.busy or not self.analytics or not self.anomalies:raise p.ValidationError('Complete analysis before generating an AI report.')
            if not authorized:raise p.ValidationError('Authorize sharing the bounded sanitized evidence with Google Gemini.')
            self.busy=True
        try:
            for kind in ('analytics_json','anomaly_json','data_quality_json'):self.download(kind)
            self.stage='Generating report';progress('Preparing evidence and requesting Gemini report')
            report=ai.generate_report(self.artifacts['analytics_json']['path'],self.artifacts['anomaly_json']['path'],self.artifacts['data_quality_json']['path'],self.metadata_path,authorize_external=True,transport=transport)
            outputs=ai.export_reports(report,self.storage_root/'reports');self.ai_report=report
            for suffix,path in outputs.items():self.register('ai_'+suffix,path)
            self.stage='Report ready' if report['generation_status']=='generated' else 'Completed with limitations';self.last_error=None;return report
        except Exception:
            self.stage='Completed with limitations';self.last_error='The AI report could not finish. Analytical results and earlier saved reports are preserved.';raise
        finally:self.busy=False
    def download(self,kind):
        entry=self.artifacts.get(kind)
        if not entry or entry['dataset_id']!=self.dataset_id:raise p.ValidationError('This download does not belong to the selected dataset.')
        path=Path(entry['path'])
        if path.is_symlink() or not path.is_file():raise p.ValidationError('This output is no longer available. Run the relevant action again.')
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=entry['sha256']:raise p.ValidationError('This output changed after generation; download is blocked.')
        return data
    def reset(self):
        if self.active() or self.busy:raise p.ValidationError('Stop monitoring and wait for the current action before resetting.')
        self._discard_upload();self.raw_path=None;self.metadata_path=None;self.dataset_id=None;self.validation=None;self.live=None;self.source=None
        self.invalidate();self.options=Options();self.artifacts={};self.stage='Not started';self.last_error=None



def host_chart_rows(rows):
    """Mirror analytics' per-field host ownership without mutating validated rows."""
    samples={}
    for row in rows:
        key=tuple(row.get(k) for k in (*a.SCOPE[:3],'host_sample_id'))
        if key not in samples:
            samples[key]={**row,'metric_status':dict(row['metric_status'])}
            continue
        old=samples[key]
        for metric in HOST_FIELDS:
            previous,current=a.valid_value(old,metric),a.valid_value(row,metric)
            if current is not None and previous is None and old['metric_status'].get(metric)=='duplicate_host_sample':
                old[metric]=current;old['metric_status'][metric]='ok'
            elif previous is not None and current is not None and previous!=current:
                old[metric]=None;old['metric_status'][metric]='conflicting_host_sample'
    return list(samples.values())


def provisional_rows(rows,interval):
    """Only bounded raw snapshots; reuse Phase 2 validators and delta calculation."""
    output=[];previous=None
    for raw in rows[-100:]:
        encoded={k:json.dumps(v) if isinstance(v,(dict,list)) else '' if v is None else str(v) for k,v in raw.items()}
        row=p.validate_measurements(encoded,'1.0');elapsed=row.get('elapsed_seconds');dt=elapsed-previous['elapsed_seconds'] if previous and elapsed is not None and previous.get('elapsed_seconds') is not None else None
        values,states,_=p.calculate_derived(previous,row,dt if dt is not None and 0<dt<=min(60,interval*3) else None)
        output.append({'timestamp_utc':raw['timestamp_utc'],**values,'cpu_percent':row['cpu_percent'],'memory_percent':row['memory_percent'],'probe_rtt_ms':row['probe_rtt_ms']})
        previous=row
    return output


def filtered_events(report,severity=None,category=None,status=None,method=None):
    return [e for e in report['events'] if (not severity or e['severity'] in severity) and (not category or e['category'] in category) and (not status or e['status'] in status) and (not method or set(e['detection_methods'])&set(method))]


def event_csv(report):
    stream=io.StringIO();fields=['event_id','metric','category','severity','start_timestamp_utc','last_abnormal_timestamp_utc','status','abnormal_observations','observed_abnormal_duration_seconds']
    writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
    for event in report['events']:
        writer.writerow({k:("'"+str(event[k]) if str(event[k]).startswith(('=','+','-','@')) else event[k]) for k in fields})
    return stream.getvalue().encode()
