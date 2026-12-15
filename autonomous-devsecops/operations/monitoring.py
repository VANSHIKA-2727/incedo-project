"""Short bounded Docker measurements, loopback health and recent sanitized logs."""
from datetime import datetime, timezone
from http.client import HTTPException
import json
import math
import re
import socket
import time
from urllib import request,error

from operations.docker_runtime import docker, inspect_container, DockerError
from operations.evidence import evidence
from scanners.findings import safe_text


def quantity(value):
    if not isinstance(value,str) or len(value)>80:return None
    match=re.fullmatch(r'\s*(\d+(?:\.\d+)?)\s*(B|kB|KB|MB|GB|TB|KiB|MiB|GiB|TiB)\s*',value)
    if not match:return None
    factor={'B':1,'kB':1000,'KB':1000,'MB':1000**2,'GB':1000**3,'TB':1000**4,
            'KiB':1024,'MiB':1024**2,'GiB':1024**3,'TiB':1024**4}[match[2]]
    amount=float(match[1])*factor
    return int(amount) if math.isfinite(amount) and 0<=amount<=2**63-1 else None


def percent(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d+(?:\.\d+)?%',value.strip()):return None
    number=float(value.strip()[:-1])
    return number if math.isfinite(number) else None


def pair(value):
    if not isinstance(value,str):return (None,None)
    parts=value.split('/')
    return tuple(quantity(p) for p in parts) if len(parts)==2 else (None,None)


def parse_stats(data):
    usage,limit=pair(data.get('MemUsage'));rx,tx=pair(data.get('NetIO'));read,write=pair(data.get('BlockIO'))
    pids=data.get('PIDs')
    return {'cpu_percent':percent(data.get('CPUPerc')),'memory_usage_bytes':usage,'memory_limit_bytes':limit,
            'memory_percent':percent(data.get('MemPerc')),'network_received_bytes':rx,'network_sent_bytes':tx,
            'block_read_bytes':read,'block_written_bytes':write,
            'process_count':int(pids) if isinstance(pids,str) and len(pids)<=12 and pids.isdigit() else None}


def collect_metrics(container_id):
    try:
        info=inspect_container(container_id)
        if not info['running']:return evidence('runtime_metrics','docker_stats',container_id,None,status='unavailable',reason='container_not_running')
        data=json.loads(docker(['stats','--no-stream','--format','{{json .}}',container_id],timeout=12))
        metrics=parse_stats(data)
        missing=[key for key,value in metrics.items() if value is None]
        return evidence('runtime_metrics','docker_stats',container_id,metrics,
                        status='partial' if missing else 'completed',reason='missing_metrics' if missing else None)
    except (DockerError,ValueError,TypeError,AttributeError):
        return evidence('runtime_metrics','docker_stats',container_id,None,status='failed',reason='metrics_unavailable')


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def health_check(container_id,*,timeout=2):
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or not .1<=timeout<=5:raise ValueError('Health timeout must be 0.1-5 seconds')
    request_started=None;code=None;available=None;ready=None;observed='not_collected';checks=None
    try:
        info=inspect_container(container_id)
        if not info['host_port'] or info['host_ip']!='127.0.0.1':raise DockerError('No authorized loopback binding')
        url=f"http://127.0.0.1:{info['host_port']}/health"
        opener=request.build_opener(request.ProxyHandler({}),NoRedirect())
        try:
            request_started=time.monotonic();available=False
            response=opener.open(request.Request(url,headers={'Accept':'application/json'}),timeout=timeout)
        except error.HTTPError as failure:
            response=failure
        with response:
            code=response.code;available=True
            body=response.read(4097)
        if len(body)>4096:raise ValueError
        value=json.loads(body)
        if not isinstance(value,dict) or value.get('status') not in ('healthy','unhealthy'):raise ValueError
        checks=value.get('checks')
        if not isinstance(checks,dict) or set(checks)!={'configuration','database'} or not all(type(v) is bool for v in checks.values()):raise ValueError
        if code==200 and value['status']=='healthy' and all(checks.values()):ready=True;observed='healthy'
        elif code==503 and value['status']=='unhealthy' and not all(checks.values()):ready=False;observed='unhealthy'
        else:raise ValueError
    except (TimeoutError,socket.timeout):observed='timeout'
    except error.URLError as failure:observed='timeout' if isinstance(failure.reason,(TimeoutError,socket.timeout)) else 'unreachable'
    except (ConnectionError,HTTPException,OSError):observed='invalid_response' if available else 'unreachable';checks=None
    except (ValueError,TypeError,UnicodeError):observed='invalid_response';checks=None
    except DockerError:observed='not_collected'
    data={'http_status':code,'response_time_ms':round((time.monotonic()-request_started)*1000,3) if request_started is not None else None,
          'available':available,'ready':ready,'observed_status':observed,'checks':checks,
          'endpoint':'owned_container_loopback_health'}
    return evidence('http_health','http',container_id,data,
                    status='completed' if observed in ('healthy','unhealthy') else 'failed',reason=None if observed in ('healthy','unhealthy') else observed)


def parse_logs(raw,container_id,max_lines=100):
    if not isinstance(raw,bytes) or len(raw)>128*1024:raise ValueError('Log output limit')
    records=[]
    for line in raw.decode('utf-8',errors='replace').splitlines()[-max_lines:]:
        # Docker timestamp first, then the application's timestamp/level/message.
        stamp,_,message=line.partition(' ')
        match=re.search(r'\b(DEBUG|INFO|WARNING|ERROR|CRITICAL)\b',message)
        records.append({'timestamp':stamp if re.fullmatch(r'\d{4}-\d\d-\d\dT[^ ]{8,50}',stamp) else None,
                        'level':match[1] if match else None,'message':safe_text(message,1000),
                        'source':'docker_logs','container_id':container_id})
    return records


def collect_logs(container_id,*,max_lines=100):
    if type(max_lines) is not int or not 1<=max_lines<=200:raise ValueError('Log lines must be 1-200')
    try:
        inspect_container(container_id)
        # The shared Docker runner merges both log streams before bounded sanitization.
        raw=docker(['logs','--timestamps','--tail',str(max_lines),'--since=5m',container_id],timeout=10)
        return evidence('application_logs','docker_logs',container_id,parse_logs(raw,container_id,max_lines))
    except (DockerError,ValueError):return evidence('application_logs','docker_logs',container_id,None,status='failed',reason='logs_unavailable')


def monitor(container_id,*,duration=30,interval=5):
    if type(duration) not in (int,float) or not math.isfinite(duration) or not 1<=duration<=120:raise ValueError('Duration must be 1-120 seconds')
    if type(interval) not in (int,float) or not math.isfinite(interval) or not 1<=interval<=30 or duration/interval>120:raise ValueError('Interval must be 1-30 seconds')
    inspect_container(container_id)  # Fail closed before collection of an unauthorized target.
    started=time.monotonic();samples=[];next_sample=started
    while time.monotonic()<started+duration:
        try:state=evidence('container_status','docker_inspect',container_id,inspect_container(container_id))
        except DockerError:state=evidence('container_status','docker_inspect',container_id,None,status='failed',reason='inspection_unavailable')
        metrics=collect_metrics(container_id);health=health_check(container_id)
        samples.append({'container':state,'metrics':metrics,'health':health})
        next_sample+=interval
        remaining=min(next_sample,started+duration)-time.monotonic()
        if remaining>0:time.sleep(remaining)
    summaries={}
    for name in ('cpu_percent','memory_usage_bytes','memory_percent','process_count'):
        values=[s['metrics']['data'][name] for s in samples if s['metrics']['data'] and s['metrics']['data'].get(name) is not None]
        summaries[name]={'minimum':min(values) if values else None,'maximum':max(values) if values else None,
                         'average':sum(values)/len(values) if values else None,'available_samples':len(values),
                         'missing_samples':len(samples)-len(values)}
    return {'requested_duration_seconds':duration,'actual_duration_seconds':round(time.monotonic()-started,3),
            'interval_seconds':interval,'samples':samples,'metric_summaries':summaries,
            'limitations':['Docker CPU percent is per-core scale and can exceed 100; memory is Docker Stats working-set reporting.',
                           'Network/block I/O are cumulative counters, not rates; CLI byte strings have limited display precision.',
                           'Slow collectors can reduce sample count and extend the final sample beyond the requested duration.']}
