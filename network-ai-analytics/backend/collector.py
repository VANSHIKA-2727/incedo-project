"""Interface-specific raw counters and supporting host metrics. No derived traffic rates."""
import argparse
import json
import math
from pathlib import Path
import platform
import re
import subprocess
import time
import psutil
from types import SimpleNamespace

COUNTERS=('bytes_sent','bytes_recv','packets_sent','packets_recv','errin','errout','dropin','dropout')
HOST_FIELDS=('cpu_percent','memory_total_bytes','memory_available_bytes','memory_percent',
             'storage_total_bytes','storage_used_bytes','storage_free_bytes','storage_percent')
SCHEMA_VERSION='1.0'
FIELDS=('schema_version','session_id','sample_index','timestamp_utc','elapsed_seconds','sample_duration_seconds','data_source','interface_name',
        *COUNTERS,*HOST_FIELDS,'probe_timestamp_utc','probe_type','probe_attempts','probe_successes','probe_rtt_ms','probe_rtt_relation',
        'probe_loss_percent','probe_status','network_status','cpu_status','memory_status','storage_status','sample_status','field_status','collection_warning')


def discover_interfaces():
    """No IP/MAC queries. Flags are evidence; virtual classification is only a hint."""
    try:stats=psutil.net_if_stats()
    except (OSError,psutil.Error):stats={}
    try:counters=psutil.net_io_counters(pernic=True,nowrap=False) or {}
    except (OSError,psutil.Error):counters={}
    rows=[]
    for name in sorted(set(stats)|set(counters)):
        item=stats.get(name);flags=set((getattr(item,'flags','') or '').split(','))
        speed=getattr(item,'speed',0)
        rows.append({'name':name,'available':item is not None,'is_up':bool(item.isup) if item else None,
                     'is_loopback':True if 'loopback' in flags or re.fullmatch(r'lo\d*',name) else False if flags else None,
                     'virtual_hint':bool(re.fullmatch(r'(?:utun|tun|tap|awdl|llw|bridge|vmenet|gif|stf)\d+',name)),
                     'reported_speed_mbps':speed if isinstance(speed,(int,float)) and speed>0 else None,
                     'counter_available':name in counters})
    return rows


def select_wifi_interface():
    """macOS hardware-port identification, filtered immediately to interface names."""
    if platform.system()!='Darwin':raise ValueError('--wifi discovery currently supports macOS; use --interface elsewhere')
    environment={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C','LANG':'C'}
    try:
        result=subprocess.run(['/usr/sbin/networksetup','-listallhardwareports'],capture_output=True,text=True,
                              timeout=5,env=environment,shell=False)
    except (OSError,subprocess.TimeoutExpired):raise ValueError('Wi-Fi discovery unavailable; select an interface explicitly') from None
    if result.returncode!=0 or len(result.stdout)>65536:raise ValueError('Wi-Fi discovery failed; select an interface explicitly')
    names=set()
    for block in result.stdout.split('\n\n'):
        port=re.search(r'^Hardware Port: (.+)$',block,re.M)
        device=re.search(r'^Device: ([A-Za-z0-9_.:-]+)$',block,re.M)
        if port and device and port[1].strip().casefold() in ('wi-fi','wifi','airport'):names.add(device[1])
    candidates=[row for row in discover_interfaces() if row['name'] in names and row['available'] and row['is_up'] and row['counter_available'] and not row['is_loopback']]
    if len(candidates)!=1:raise ValueError('Expected one active Wi-Fi interface; use --list-interfaces and select --interface explicitly')
    selected=dict(candidates[0]);selected['default_ipv4_route_interface']=None
    try:
        route=subprocess.run(['/sbin/route','-n','get','default'],capture_output=True,text=True,timeout=3,env=environment,shell=False)
        match=re.search(r'^\s*interface:\s*([A-Za-z0-9_.:-]+)\s*$',route.stdout,re.M)
        if route.returncode==0 and match:selected['default_ipv4_route_interface']=match[1]
    except (OSError,subprocess.TimeoutExpired):pass
    return selected


def validate_interface(name):
    if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}',name) or name.startswith('-'):raise ValueError('Invalid interface name')
    item=next((x for x in discover_interfaces() if x['name']==name),None)
    if not item:raise ValueError('Selected interface does not exist')
    if not item['available'] or not item['is_up']:raise ValueError('Select an available active interface')
    if not item['counter_available']:raise ValueError('Selected interface has no counters')
    return item


def read_darwin_counters(interface):
    """Read integer link totals; current Darwin route-sysctl byte totals can wrap/round."""
    if not isinstance(interface,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}',interface) or interface.startswith('-'):raise ValueError('Invalid interface name')
    result=subprocess.run(['/usr/sbin/netstat','-ibdn','-I',interface],capture_output=True,text=True,timeout=1,
                          env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C','LANG':'C'},shell=False)
    if result.returncode or len(result.stdout)>65536:raise OSError('Local interface counters unavailable')
    lines=result.stdout.splitlines()
    if not lines:raise OSError('Local interface counters unavailable')
    header=lines[0].split()
    if 'Ipkts' not in header:raise OSError('Unsupported interface counter header')
    columns=header[header.index('Ipkts'):]
    rows=[line.split() for line in lines[1:]]
    rows=[row for row in rows if row and row[0]==interface and any(token.startswith('<Link#') for token in row)]
    if len(rows)!=1 or len(rows[0])<len(columns)+3:raise OSError('No unique interface link counters')
    values=dict(zip(columns,rows[0][-len(columns):]))
    mapping={'bytes_recv':'Ibytes','bytes_sent':'Obytes','packets_recv':'Ipkts','packets_sent':'Opkts','errin':'Ierrs','errout':'Oerrs','dropin':'Drop'}
    if not all(column in values for column in ('Ibytes','Obytes','Ipkts','Opkts')):raise OSError('Incomplete interface counter header')
    return SimpleNamespace(**{key:int(values[column]) if re.fullmatch(r'[0-9]+',values.get(column,'')) else None for key,column in mapping.items()})


def integer(value):return type(value) is int and value>=0

def percentage(value):return type(value) in (int,float) and math.isfinite(value) and 0<=value<=100


class MetricsCollector:
    def __init__(self,storage_path,system=None):
        self.storage_path=str(storage_path);self.system=system or platform.system();self.cpu_ready=False

    def collect(self,interface):
        values={key:None for key in (*COUNTERS,*HOST_FIELDS)};status={key:'missing' for key in values};warnings=[]
        network_status='failed'
        try:
            stats=psutil.net_if_stats()
            if interface not in stats:network_status='interface_disappeared'
            elif not stats[interface].isup:network_status='interface_down'
            else:
                counts=read_darwin_counters(interface) if self.system=='Darwin' else (psutil.net_io_counters(pernic=True,nowrap=False) or {}).get(interface)
                if counts is None:network_status='counters_unavailable'
                else:
                    for key in COUNTERS:
                        if key=='dropout' and self.system in ('Darwin','NetBSD'):
                            status[key]='unsupported';continue
                        value=getattr(counts,key,None)
                        if integer(value):values[key]=value;status[key]='ok'
                    expected=[k for k in COUNTERS if status[k]!='unsupported']
                    network_status='ok' if all(status[k]=='ok' for k in expected) else 'partial' if any(status[k]=='ok' for k in expected) else 'failed'
        except (OSError,psutil.Error,subprocess.SubprocessError):warnings.append('counter_collection_failed')
        if network_status not in ('ok','partial'):
            for key in COUNTERS:status[key]='failed'
            if self.system in ('Darwin','NetBSD'):status['dropout']='unsupported'
            warnings.append(network_status)
        try:
            cpu=psutil.cpu_percent(interval=None)
            if not self.cpu_ready:self.cpu_ready=True;status['cpu_percent']='warmup'
            elif percentage(cpu):values['cpu_percent']=cpu;status['cpu_percent']='ok'
            else:status['cpu_percent']='failed'
        except (OSError,psutil.Error):status['cpu_percent']='failed'
        try:
            memory=psutil.virtual_memory()
            if not(integer(memory.total) and memory.total>0 and integer(memory.available) and memory.available<=memory.total and percentage(memory.percent)):raise ValueError
            values.update(memory_total_bytes=memory.total,memory_available_bytes=memory.available,memory_percent=memory.percent)
            for key in ('memory_total_bytes','memory_available_bytes','memory_percent'):status[key]='ok'
        except (OSError,psutil.Error,ValueError,AttributeError):
            for key in ('memory_total_bytes','memory_available_bytes','memory_percent'):status[key]='failed'
        try:
            disk=psutil.disk_usage(self.storage_path)
            if not(integer(disk.total) and disk.total>0 and all(integer(x) and x<=disk.total for x in (disk.used,disk.free)) and percentage(disk.percent)):raise ValueError
            values.update(storage_total_bytes=disk.total,storage_used_bytes=disk.used,storage_free_bytes=disk.free,storage_percent=disk.percent)
            for key in ('storage_total_bytes','storage_used_bytes','storage_free_bytes','storage_percent'):status[key]='ok'
        except (OSError,psutil.Error,ValueError,AttributeError):
            for key in ('storage_total_bytes','storage_used_bytes','storage_free_bytes','storage_percent'):status[key]='failed'
        cpu_status=status['cpu_percent'];memory_status=status['memory_percent'];storage_status=status['storage_percent']
        for name,value in (('cpu',cpu_status),('memory',memory_status),('storage',storage_status)):
            if value=='failed':warnings.append(name+'_collection_failed')
        return {**values,'field_status':status,'network_status':network_status,'cpu_status':cpu_status,
                'memory_status':memory_status,'storage_status':storage_status,'collection_warning':warnings}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--list-interfaces',action='store_true')
    choice=parser.add_mutually_exclusive_group()
    choice.add_argument('--interface')
    choice.add_argument('--wifi',action='store_true',help='Discover the single active macOS Wi-Fi hardware interface; print it before monitoring')
    parser.add_argument('--interval',type=float,default=5);parser.add_argument('--duration',type=float,default=60)
    parser.add_argument('--max-samples',type=int,default=1801)
    parser.add_argument('--storage-path',default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument('--output-dir',default=str(Path(__file__).resolve().parents[1]/'data/sessions'))
    parser.add_argument('--probe-target',help='Explicit authorization for one IPv4/DNS ICMP target; disabled otherwise')
    parser.add_argument('--probe-timeout',type=float,default=1);parser.add_argument('--max-probes',type=int,default=120)
    args=parser.parse_args(argv)
    if args.list_interfaces:
        rows=discover_interfaces();print(json.dumps(rows,indent=2));return 0 if rows else 2
    if not args.interface and not args.wifi:parser.error('Choose --interface from --list-interfaces, or --wifi on macOS')
    from backend.monitoring_session import SessionConfig,start_monitoring
    session=None
    try:
        if args.wifi:
            wifi=select_wifi_interface();args.interface=wifi['name']
            print('Selected Wi-Fi interface:',args.interface,'| IPv4 default-route interface:',wifi['default_ipv4_route_interface'] or 'unverified',flush=True)
            print('Scope: aggregate Wi-Fi interface traffic, including local-network and Internet traffic using this interface. No latency probe unless --probe-target is supplied.',flush=True)
        config=SessionConfig(args.interface,args.interval,args.duration,args.max_samples,args.storage_path,args.output_dir,args.probe_target,args.probe_timeout,args.max_probes,interface_selection='macos_wifi' if args.wifi else 'explicit')
        session=start_monitoring(config)
        info=session.snapshot()
        print('GO:',info['session_id'],'interface:',info['interface_name'],'start:',info['start_timestamp_utc'],flush=True)
        previous=-1
        while session.is_alive():
            info=session.snapshot()
            if info['sample_count']!=previous:
                print('Samples:',info['sample_count'],'status:',info['status'],flush=True);previous=info['sample_count']
            session.wait(.2)
    except KeyboardInterrupt:
        if session:session.stop()
    except (ValueError,OSError,RuntimeError,TimeoutError) as error:
        print('Monitoring could not start or finish:',str(error) if isinstance(error,(ValueError,RuntimeError,TimeoutError)) else 'Measurement/output I/O failed')
        if session:session.stop()
        return 2
    if not session:return 2
    info=session.snapshot();print('STOP:',info['status'],'collection:',info['collection_status'],'samples:',info['sample_count'])
    print('CSV:',info['csv_path']);print('Metadata:',info['metadata_path'])
    return 0 if info['status'] in ('completed','cancelled') and info['valid_sample_count'] else 2


if __name__=='__main__':raise SystemExit(main())
