"""One bounded, explicitly enabled ICMP echo. No shell, scans or fallback protocols."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import math
from pathlib import Path
import platform
import re
import subprocess
import time


def utc():
    return datetime.now(timezone.utc).isoformat()


def validate_target(target):
    if not isinstance(target,str) or not target or len(target)>253 or target!=target.strip():
        raise ValueError('Invalid probe target')
    try:
        address=ipaddress.ip_address(target)
    except ValueError:
        if re.fullmatch(r'[0-9.]+',target):raise ValueError('Invalid IPv4 address') from None
        labels=target.rstrip('.').split('.')
        if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',label) for label in labels):
            raise ValueError('Use one IPv4 address or ASCII DNS hostname; no options, URLs or ports') from None
    else:
        if address.version!=4 or address.is_multicast or address.is_unspecified or str(address)=='255.255.255.255':
            raise ValueError('Use an authorized unicast IPv4 target; IPv6 is not implemented')
    return target


def empty_probe(status='disabled'):
    return {'probe_timestamp_utc':None,'probe_type':None,'probe_attempts':None,
            'probe_successes':None,'probe_rtt_ms':None,'probe_rtt_relation':None,
            'probe_loss_percent':None,'probe_status':status}


def parse_ping(text,returncode):
    """Accept actual ping summary counts; missing summary is never invented loss."""
    result=empty_probe('parse_error');result['probe_type']='icmp_rtt'
    match=re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received',text)
    if not match:
        result['probe_status']='unavailable' if re.search(r'permission|not permitted|not found|illegal option|invalid option|unknown host|cannot resolve',text,re.I) else 'parse_error'
        return result
    attempts,successes=map(int,match.groups())
    if attempts!=1 or not 0<=successes<=attempts:return result
    result.update(probe_attempts=attempts,probe_successes=successes,probe_loss_percent=100.0*(attempts-successes)/attempts)
    if successes==0:
        result['probe_status']='no_response';return result
    rtt=re.search(r'\btime([=<])\s*([0-9]+(?:\.[0-9]+)?)\s*ms',text)
    if rtt:
        value=float(rtt[2])
        if math.isfinite(value):result.update(probe_rtt_ms=value,probe_rtt_relation='lt' if rtt[1]=='<' else 'eq',probe_status='ok' if returncode==0 else 'partial')
    return result


class PingProbe:
    def __init__(self,target,timeout=1.0,system=None):
        self.target=validate_target(target)
        if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not math.isfinite(timeout) or not .2<=timeout<=2:
            raise ValueError('Probe timeout must be 0.2-2 seconds')
        self.timeout=timeout;self.system=system or platform.system()
        # Never search arbitrary PATH entries or pass the launching environment/keys.
        self.binary=next((str(p) for p in map(Path,('/sbin/ping','/bin/ping','/usr/bin/ping')) if p.is_file()),None)

    def public_config(self):
        return {'enabled':True,'type':'icmp_rtt','target_alias':'target_'+hashlib.sha256(self.target.encode()).hexdigest()[:12],
                'timeout_seconds':self.timeout,'attempts_per_cycle':1,'bound_to_selected_interface':True}

    def command(self,interface):
        if not isinstance(interface,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}',interface) or interface.startswith('-'):
            raise ValueError('Invalid interface for ping')
        if not self.binary:return None
        if self.system=='Darwin':return [self.binary,'-n','-c','1','-b',interface,'-W',str(math.ceil(self.timeout*1000)),'-t',str(math.ceil(self.timeout)),self.target]
        if self.system=='Linux':return [self.binary,'-n','-c','1','-I',interface,'-W',str(math.ceil(self.timeout)),self.target]
        return None

    def measure(self,interface,stop_event,budget=None):
        result=empty_probe();result.update(probe_type='icmp_rtt',probe_timestamp_utc=utc())
        command=self.command(interface)
        if not command:result['probe_status']='unavailable';return result
        if stop_event.is_set():result['probe_status']='cancelled';return result
        deadline=time.monotonic()+min(self.timeout,max(0,budget) if budget is not None else self.timeout)
        if deadline<=time.monotonic():result['probe_status']='timeout';return result
        process=None
        try:
            process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                     env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C','LANG':'C'},shell=False)
            while True:
                if stop_event.is_set():result['probe_status']='cancelled';break
                remaining=deadline-time.monotonic()
                if remaining<=0:result['probe_status']='timeout';break
                try:
                    output,_=process.communicate(timeout=min(.05,remaining))
                    parsed=parse_ping(output[:65536].decode('utf-8',errors='replace'),process.returncode)
                    result.update(parsed);result['probe_timestamp_utc']=utc();return result
                except subprocess.TimeoutExpired:continue
        except OSError:result['probe_status']='unavailable'
        finally:
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                    try:process.communicate(timeout=.25)
                    except subprocess.TimeoutExpired:
                        process.kill();process.communicate(timeout=.25)
        # No complete summary: attempt counts/loss stay missing, even after a timeout.
        return result
