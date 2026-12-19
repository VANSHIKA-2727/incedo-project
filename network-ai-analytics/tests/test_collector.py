"""Mocked fixtures are not live network observations; no external probes run here."""
import csv
from datetime import datetime
import json
import math
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock,patch
from backend.collector import COUNTERS,FIELDS,MetricsCollector,discover_interfaces,validate_interface,select_wifi_interface
from backend.monitoring_session import MonitoringSession,SessionConfig,safe_directory
from backend.network_probe import PingProbe,parse_ping,validate_target


def counts(n=100):return NS(**{k:n+i for i,k in enumerate(COUNTERS)})

def mock_row(network='ok',valid=True):
    row={k:None for k in FIELDS};row.update({k:100+i if valid else None for i,k in enumerate(COUNTERS)})
    row.update(cpu_percent=10 if valid else None,memory_percent=20 if valid else None,storage_percent=30 if valid else None,
        network_status=network,cpu_status='ok' if valid else 'failed',memory_status='ok' if valid else 'failed',storage_status='ok' if valid else 'failed',
        field_status={k:'ok' if valid else 'failed' for k in COUNTERS},collection_warning=[])
    return row

class DarwinCounterTests(unittest.TestCase):
    def test_large_link_totals_ignore_address_columns(self):
        from backend.collector import read_darwin_counters
        header='Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll Drop\n'
        for prefix in ('en0 1500 <Link#1> redacted','en0 1500 <Link#1>'):
            output=header+prefix+' 100 0 10675678612 200 0 1814628059 0 3\n'
            with patch('backend.collector.subprocess.run',return_value=NS(returncode=0,stdout=output)) as run:
                counts=read_darwin_counters('en0');self.assertEqual(counts.bytes_recv,10675678612);self.assertEqual(counts.dropin,3)
                self.assertFalse(run.call_args.kwargs['shell']);self.assertEqual(run.call_args.kwargs['timeout'],1)
    def test_unavailable_link_never_falls_back_to_rounded_bytes(self):
        from backend.collector import read_darwin_counters
        for output in ('','Name Mtu Network Address Ipkts Ibytes\nen0 1500 redacted 1 2\n'):
            with patch('backend.collector.subprocess.run',return_value=NS(returncode=0,stdout=output)):
                with self.assertRaises(OSError):read_darwin_counters('en0')
    def test_native_counter_failure_preserves_host_metrics(self):
        with patch('backend.collector.psutil.net_if_stats',return_value={'test0':NS(isup=True)}),patch('backend.collector.read_darwin_counters',side_effect=subprocess.TimeoutExpired('netstat',1)):
            row=MetricsCollector('.',system='Darwin').collect('test0');self.assertIsNone(row['bytes_recv']);self.assertEqual(row['network_status'],'failed');self.assertIsNotNone(row['memory_percent'])

class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.patches=[patch('backend.collector.psutil.net_if_stats',return_value={'test0':NS(isup=True,flags='up,running',speed=1000),'lo0':NS(isup=True,flags='up,loopback',speed=0),'utun0':NS(isup=True,flags='up',speed=0),'down0':NS(isup=False,flags='',speed=0)}),
            patch('backend.collector.psutil.net_io_counters',return_value={'test0':counts(),'lo0':counts(),'utun0':counts()}),
            patch('backend.collector.psutil.cpu_percent',return_value=12.5),
            patch('backend.collector.psutil.virtual_memory',return_value=NS(total=1000,available=400,percent=60.0)),
            patch('backend.collector.psutil.disk_usage',return_value=NS(total=2000,used=1200,free=800,percent=60.0))]
        self.patches.append(patch('backend.collector.read_darwin_counters',side_effect=lambda name:self.mocks[1].return_value.get(name)))
        self.mocks=[p.start() for p in self.patches]
        for p in self.patches:self.addCleanup(p.stop)
    def test_discovery_and_explicit_selection_without_addresses(self):
        with patch('backend.collector.psutil.net_if_addrs') as addresses:
            rows={x['name']:x for x in discover_interfaces()}
            self.assertTrue(rows['lo0']['is_loopback']);self.assertTrue(rows['utun0']['virtual_hint'])
            self.assertFalse(rows['down0']['counter_available']);self.assertEqual(rows['test0']['reported_speed_mbps'],1000)
            addresses.assert_not_called();self.assertEqual(validate_interface('test0')['name'],'test0')
        for name in ('missing','down0','-bad','a;sh','../test'):
            with self.subTest(name=name),self.assertRaises(ValueError):validate_interface(name)
    def test_large_integers_mapping_and_raw_decreases(self):
        large=2**63+1;self.mocks[1].return_value={'test0':counts(large)}
        c=MetricsCollector('.',system='Linux');row=c.collect('test0')
        for i,k in enumerate(COUNTERS):self.assertEqual(row[k],large+i)
        self.mocks[1].return_value={'test0':counts(1)};self.assertEqual(c.collect('test0')['bytes_sent'],1)
        self.mocks[1].assert_called_with(pernic=True,nowrap=False)
    def test_macos_unsupported_and_missing_counter(self):
        del self.mocks[1].return_value['test0'].errout
        row=MetricsCollector('.',system='Darwin').collect('test0')
        self.assertIsNone(row['dropout']);self.assertEqual(row['field_status']['dropout'],'unsupported')
        self.assertIsNone(row['errout']);self.assertEqual(row['network_status'],'partial')
    def test_cpu_warmup_and_host_mapping(self):
        c=MetricsCollector('.',system='Linux');first=c.collect('test0');second=c.collect('test0')
        self.assertIsNone(first['cpu_percent']);self.assertEqual(first['cpu_status'],'warmup')
        self.assertEqual(second['cpu_percent'],12.5);self.assertEqual(second['memory_available_bytes'],400)
        self.assertEqual(second['storage_free_bytes'],800);self.mocks[2].assert_called_with(interval=None)
    def test_independent_failures_preserve_counter_values(self):
        self.mocks[3].side_effect=OSError('private path');self.mocks[4].side_effect=OSError('private path')
        row=MetricsCollector('.').collect('test0')
        self.assertEqual(row['network_status'],'ok');self.assertEqual(row['memory_status'],'failed')
        self.assertEqual(row['storage_status'],'failed');self.assertIsNone(row['memory_percent']);self.assertNotIn('private path',str(row))
    def test_interface_down_disappeared_and_errors(self):
        for stats,status in (({},'interface_disappeared'),({'test0':NS(isup=False)},'interface_down')):
            self.mocks[0].return_value=stats;row=MetricsCollector('.').collect('test0')
            self.assertEqual(row['network_status'],status);self.assertIsNone(row['bytes_sent'])
        self.mocks[0].side_effect=OSError();self.assertEqual(MetricsCollector('.').collect('test0')['network_status'],'failed')
    def test_invalid_numeric_values_remain_missing(self):
        self.mocks[2].return_value=math.nan;self.mocks[3].return_value=NS(total=1,available=2,percent=150)
        self.mocks[1].return_value['test0'].bytes_sent=-1
        c=MetricsCollector('.');c.collect('test0');row=c.collect('test0')
        self.assertIsNone(row['cpu_percent']);self.assertEqual(row['cpu_status'],'failed')
        self.assertIsNone(row['memory_total_bytes']);self.assertIsNone(row['bytes_sent'])
    def test_cpu_failure_requires_a_fresh_warmup(self):
        self.mocks[2].side_effect=[OSError('unavailable'),0,12.5]
        c=MetricsCollector('.')
        self.assertEqual(c.collect('test0')['cpu_status'],'failed')
        self.assertEqual(c.collect('test0')['cpu_status'],'warmup')
        self.assertEqual(c.collect('test0')['cpu_percent'],12.5)
    def test_discovery_partial_and_missing_counters(self):
        self.mocks[0].side_effect=OSError();self.assertTrue(discover_interfaces())
        with self.assertRaises(ValueError):validate_interface('test0')
        self.mocks[0].side_effect=None;self.mocks[1].return_value={}
        with self.assertRaises(ValueError):validate_interface('test0')

class WifiSelectionTests(unittest.TestCase):
    def test_hardware_mapping_does_not_assume_en0_or_return_addresses(self):
        hardware='Hardware Port: Wi-Fi\nDevice: en7\nEthernet Address: PRIVATE-MAC\n\nHardware Port: Ethernet\nDevice: en0\n'
        with patch('backend.collector.platform.system',return_value='Darwin'),patch('backend.collector.subprocess.run',side_effect=[NS(returncode=0,stdout=hardware),NS(returncode=0,stdout='gateway: PRIVATE-IP\n interface: en7\n')]) as run,patch('backend.collector.discover_interfaces',return_value=[{'name':'en7','available':True,'is_up':True,'counter_available':True,'is_loopback':False}]):
            row=select_wifi_interface()
        self.assertEqual(row['name'],'en7');self.assertEqual(row['default_ipv4_route_interface'],'en7')
        self.assertNotIn('PRIVATE',str(row));self.assertFalse(run.call_args.kwargs['shell'])
    def test_missing_or_ambiguous_wifi_requires_explicit_selection(self):
        hardware='Hardware Port: Wi-Fi\nDevice: en7\n\nHardware Port: Wi-Fi\nDevice: en8\n'
        for names in ([],['en7','en8']):
            rows=[{'name':name,'available':True,'is_up':True,'counter_available':True,'is_loopback':False} for name in names]
            with patch('backend.collector.platform.system',return_value='Darwin'),patch('backend.collector.subprocess.run',return_value=NS(returncode=0,stdout=hardware)),patch('backend.collector.discover_interfaces',return_value=rows):
                with self.assertRaises(ValueError):select_wifi_interface()
    def test_discovery_failure_does_not_fall_back_to_loopback(self):
        with patch('backend.collector.platform.system',return_value='Darwin'),patch('backend.collector.subprocess.run',side_effect=OSError()):
            with self.assertRaises(ValueError):select_wifi_interface()
        with patch('backend.collector.platform.system',return_value='Linux'):
            with self.assertRaises(ValueError):select_wifi_interface()
    def test_vpn_route_is_reported_without_switching_wifi(self):
        with patch('backend.collector.platform.system',return_value='Darwin'),patch('backend.collector.subprocess.run',side_effect=[NS(returncode=0,stdout='Hardware Port: Wi-Fi\nDevice: en3\n'),NS(returncode=0,stdout=' interface: utun4\n')]),patch('backend.collector.discover_interfaces',return_value=[{'name':'en3','available':True,'is_up':True,'counter_available':True,'is_loopback':False}]):row=select_wifi_interface()
        self.assertEqual(row['name'],'en3');self.assertEqual(row['default_ipv4_route_interface'],'utun4')


class ProbeTests(unittest.TestCase):
    def test_targets(self):
        for target in ('127.0.0.1','example.test','host-name.test.'):self.assertEqual(validate_target(target),target)
        for target in ('-c10','x;id','https://host','host:80','a b','x\ny','../x','1.2.3.999','::1','224.0.0.1','0.0.0.0','255.255.255.255','@host',''):
            with self.subTest(target=target),self.assertRaises(ValueError):validate_target(target)
    def test_platform_arguments(self):
        p=PingProbe('example.test',.5,system='Darwin');p.binary='/sbin/ping';args=p.command('test0')
        self.assertEqual(args[args.index('-W')+1],'500');self.assertIn('-b',args)
        self.assertNotIn('example.test',str(p.public_config()))
        p.system='Linux';args=p.command('test0');self.assertEqual(args[args.index('-W')+1],'1')
        p.system='Windows';self.assertIsNone(p.command('test0'))
        with self.assertRaises(ValueError):p.command('-Ibad')
    def test_success_and_loss_counts(self):
        text='64 bytes: time=0.123 ms\n1 packets transmitted, 1 packets received, 0.0% packet loss'
        r=parse_ping(text,0);self.assertEqual(r['probe_status'],'ok');self.assertEqual(r['probe_attempts'],1)
        self.assertEqual(r['probe_successes'],1);self.assertEqual(r['probe_loss_percent'],0);self.assertEqual(r['probe_rtt_ms'],.123)
        r=parse_ping('1 packets transmitted, 0 received, 100% packet loss',2)
        self.assertEqual(r['probe_status'],'no_response');self.assertEqual(r['probe_loss_percent'],100)
        self.assertEqual(parse_ping(text.replace('time=0.123','time<1'),0)['probe_rtt_relation'],'lt')
    def test_malformed_and_unsupported_results(self):
        for text,status in (('nonsense','parse_error'),('ping: illegal option -- W','unavailable'),('Operation not permitted','unavailable'),('cannot resolve host','unavailable')):
            r=parse_ping(text,2);self.assertEqual(r['probe_status'],status);self.assertIsNone(r['probe_loss_percent'])
        r=parse_ping('1 packets transmitted, 1 received',0);self.assertEqual(r['probe_status'],'parse_error');self.assertEqual(r['probe_successes'],1);self.assertIsNone(r['probe_rtt_ms'])
        self.assertIsNone(parse_ping('2 packets transmitted, 1 received',0)['probe_attempts'])
    def test_subprocess_is_bounded_without_shell_or_launching_keys(self):
        process=Mock();process.communicate.return_value=(b'time=1.2 ms\n1 packets transmitted, 1 received',None);process.returncode=0;process.poll.return_value=0
        with patch('backend.network_probe.subprocess.Popen',return_value=process) as run:
            p=PingProbe('example.test',system='Darwin');p.binary='/sbin/ping'
            self.assertEqual(p.measure('test0',threading.Event())['probe_status'],'ok')
            self.assertFalse(run.call_args.kwargs['shell']);self.assertNotIn('GROQ_API_KEY',run.call_args.kwargs['env'])
            self.assertLessEqual(process.communicate.call_args.kwargs['timeout'],.05)
    def test_timeout_reaps_and_keeps_unknown_attempt_counts_missing(self):
        process=Mock();process.communicate.side_effect=[subprocess.TimeoutExpired(['ping'],.01),(b'',None)];process.poll.return_value=None
        with patch('backend.network_probe.subprocess.Popen',return_value=process),patch('backend.network_probe.time.monotonic',side_effect=[0,0,0,1]):
            p=PingProbe('example.test',.2,system='Darwin');p.binary='/sbin/ping';r=p.measure('test0',threading.Event())
        self.assertEqual(r['probe_status'],'timeout');self.assertIsNone(r['probe_attempts']);self.assertIsNone(r['probe_loss_percent']);process.terminate.assert_called_once()
    def test_cancellation_terminates_running_probe(self):
        event=threading.Event();process=Mock();process.poll.return_value=None
        def running(*args,**kwargs):
            if not event.is_set():event.set();raise subprocess.TimeoutExpired(['ping'],.01)
            return (b'',None)
        process.communicate.side_effect=running
        with patch('backend.network_probe.subprocess.Popen',return_value=process):
            p=PingProbe('example.test',system='Darwin');p.binary='/sbin/ping'
            result=p.measure('test0',event)
        self.assertEqual(result['probe_status'],'cancelled');process.terminate.assert_called_once()
        self.assertIsNone(result['probe_attempts'])
    def test_missing_binary_and_cancelled_start_no_child(self):
        p=PingProbe('example.test');p.binary=None
        with patch('backend.network_probe.subprocess.Popen') as run:
            self.assertEqual(p.measure('test0',threading.Event())['probe_status'],'unavailable');run.assert_not_called()
        p.binary='/sbin/ping';event=threading.Event();event.set()
        with patch('backend.network_probe.subprocess.Popen') as run:
            self.assertEqual(p.measure('test0',event)['probe_status'],'cancelled');run.assert_not_called()

class Clock:
    def __init__(self):self.now=0
    def monotonic(self):return self.now
class FastEvent:
    def __init__(self,clock):self.clock=clock;self.flag=False
    def is_set(self):return self.flag
    def set(self):self.flag=True
    def wait(self,seconds):self.clock.now+=seconds;return self.flag

class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.root=Path(tmp.name).resolve();self.addCleanup(tmp.cleanup)
        p=patch('backend.monitoring_session.validate_interface',return_value={'name':'test0'});p.start();self.addCleanup(p.stop)
        p=patch('backend.monitoring_session.MetricsCollector.collect',side_effect=lambda *a:mock_row());p.start();self.addCleanup(p.stop)
        self.clock=Clock();p=patch('backend.monitoring_session.time',self.clock);p.start();self.addCleanup(p.stop)
    def session(self,**kwargs):
        args={'interface':'test0','interval':1,'duration':3,'storage_path':str(self.root),'output_dir':str(self.root/'sessions')};args.update(kwargs)
        s=MonitoringSession(SessionConfig(**args));s._stop=FastEvent(self.clock);self.addCleanup(s.stop);return s
    def run_session(self,**kwargs):
        s=self.session(**kwargs);s.start();s.wait(2);self.assertFalse(s.is_alive());return s
    def read(self,s):
        info=s.snapshot()
        with open(info['csv_path'],newline='',encoding='utf-8') as file:rows=list(csv.DictReader(file))
        return rows,json.loads(Path(info['metadata_path']).read_text())
    def test_duration_csv_metadata_and_timezone(self):
        s=self.run_session();rows,meta=self.read(s)
        self.assertEqual(meta['status'],'completed');self.assertTrue(meta['finalized']);self.assertEqual(len(rows),3)
        self.assertEqual(meta['sample_count'],len(rows));self.assertEqual(meta['complete_samples'],3);self.assertEqual(list(rows[0]),list(FIELDS))
        self.assertEqual([r['sample_index'] for r in rows],['0','1','2']);self.assertEqual([float(r['elapsed_seconds']) for r in rows],[0,1,2])
        self.assertEqual(rows[0]['memory_total_bytes'],'');self.assertEqual(rows[0]['bytes_sent'],'100');self.assertIsNotNone(datetime.fromisoformat(rows[0]['timestamp_utc']).tzinfo)
        self.assertEqual(len({r['session_id'] for r in rows}),1);self.assertFalse(meta['probe']['enabled'])
        self.assertEqual(Path(meta['csv_path']).stat().st_mode&0o777,0o600);self.assertEqual(Path(meta['metadata_path']).stat().st_mode&0o777,0o600)
        values=s.get_samples();values[0]['bytes_sent']=999;self.assertEqual(s.get_samples()[0]['bytes_sent'],100)
    def test_sample_limit_unique_files_and_no_probe(self):
        with patch('backend.network_probe.subprocess.Popen') as process:
            a=self.run_session(max_samples=1);b=self.run_session(max_samples=1);process.assert_not_called()
        self.assertNotEqual(a.snapshot()['csv_path'],b.snapshot()['csv_path']);self.assertEqual(a.snapshot()['stop_reason'],'sample_limit')
        self.assertEqual(a.snapshot()['sample_count'],1);self.assertTrue(Path(a.snapshot()['csv_path']).exists())
    def test_duplicate_start_repeated_stop_and_cancel_before_start(self):
        s=self.run_session(max_samples=1)
        with self.assertRaises(RuntimeError):s.start()
        self.assertEqual(s.stop(),s.stop());early=self.session();self.assertEqual(early.stop()['status'],'cancelled')
    def test_configuration_limits(self):
        for option,value in (('interval',0),('interval',float('nan')),('interval',True),('duration',1801),('duration',0),('max_samples',0),('max_probes',121),('probe_timeout',3)):
            with self.subTest(option=option,value=value),self.assertRaises(ValueError):self.session(**{option:value}).start()
        with self.assertRaises(ValueError):self.session(storage_path=str(self.root/'missing')).start()
    def test_large_counter_integer_precision_survives_csv(self):
        def large(*args):
            row=mock_row();row['bytes_sent']=2**63+1;return row
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=large):s=self.run_session(max_samples=1)
        rows,metadata=self.read(s);self.assertEqual(rows[0]['bytes_sent'],'9223372036854775809')
    def test_partial_and_no_valid_measurements(self):
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=lambda *a:mock_row(network='partial')):
            s=self.run_session();self.assertEqual(s.snapshot()['collection_status'],'partial');self.assertEqual(s.snapshot()['partial_samples'],3)
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=lambda *a:mock_row(network='failed',valid=False)):
            s=self.run_session();self.assertEqual(s.snapshot()['status'],'failed');self.assertEqual(s.snapshot()['valid_sample_count'],0)
    def test_disappearance_preserves_rows(self):
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=[mock_row(),mock_row(network='interface_disappeared')]):s=self.run_session()
        rows,meta=self.read(s);self.assertEqual(len(rows),2);self.assertEqual(meta['status'],'failed');self.assertEqual(meta['collection_status'],'partial')
    def test_csv_write_failure_closes_file_preserving_prior_rows(self):
        s=self.session();original=s._write_sample;calls=[]
        def write(row):
            if calls:raise OSError('disk unavailable')
            calls.append(1);original(row)
        with patch.object(s,'_write_sample',side_effect=write):s.start();s.wait(2)
        rows,meta=self.read(s);self.assertEqual(len(rows),1);self.assertEqual(meta['sample_count'],1)
        self.assertEqual(meta['status'],'failed');self.assertEqual(meta['stop_reason'],'storage_write_failure');self.assertTrue(s._file.closed)
    def test_unsafe_output_paths_and_collisions(self):
        alias=self.root/'alias';alias.symlink_to(self.root/'target')
        for path in (alias,self.root/'..'/'escape',Path('/')):
            with self.assertRaises(ValueError):safe_directory(path)
        s=self.session();directory=self.root/'sessions';directory.mkdir();file=directory/f'session_{s.session_id}_raw.csv';file.write_text('prior')
        with self.assertRaises(FileExistsError):s.start()
        self.assertEqual(file.read_text(),'prior')
    def test_probe_limit_preserves_counters(self):
        response={'probe_timestamp_utc':None,'probe_type':'icmp_rtt','probe_attempts':1,'probe_successes':0,'probe_rtt_ms':None,'probe_rtt_relation':None,'probe_loss_percent':100.0,'probe_status':'no_response'}
        with patch('backend.network_probe.PingProbe.measure',return_value=response) as probe:s=self.run_session(probe_target='example.test',max_probes=1)
        probe.assert_called_once();self.assertEqual(s.snapshot()['probe_cycles'],1);self.assertEqual(s.get_samples()[-1]['probe_status'],'limit_reached')
    def test_probes_are_no_more_frequent_than_five_seconds(self):
        with patch('backend.network_probe.PingProbe.measure',return_value={'probe_timestamp_utc':None,'probe_type':'icmp_rtt','probe_attempts':1,'probe_successes':1,'probe_rtt_ms':1,'probe_rtt_relation':'eq','probe_loss_percent':0,'probe_status':'ok'}) as probe:
            s=self.run_session(duration=7,probe_target='example.test')
        self.assertEqual(probe.call_count,2);self.assertEqual([r['probe_status'] for r in s.get_samples()],['ok','not_due','not_due','not_due','not_due','ok','not_due'])
    def test_optional_probe_failure_preserves_successful_measurements(self):
        with patch('backend.network_probe.PingProbe.measure',side_effect=OSError('not available')):
            s=self.run_session(probe_target='example.test')
        self.assertEqual(s.snapshot()['status'],'completed');self.assertEqual(s.snapshot()['collection_status'],'partial')
        self.assertEqual(s.get_samples()[0]['probe_status'],'unavailable')
    def test_metadata_failure_leaves_explicit_unfinalized_session(self):
        s=self.session();original=s._metadata;calls=[]
        def metadata():
            if calls:raise OSError('write failure')
            calls.append(1);original()
        with patch.object(s,'_metadata',side_effect=metadata):s.start();s.wait(2)
        rows,meta=self.read(s);self.assertEqual(len(rows),1);self.assertFalse(meta['finalized'])
        self.assertFalse(s.snapshot()['finalized']);self.assertEqual(s.snapshot()['status'],'failed');self.assertFalse(s.is_alive())
    def test_host_only_data_does_not_claim_successful_network_collection(self):
        def host_only(*args):
            row=mock_row(network='failed')
            for key in COUNTERS:row[key]=None
            return row
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=host_only):s=self.run_session()
        self.assertEqual(s.snapshot()['status'],'failed');self.assertEqual(s.snapshot()['stop_reason'],'network_measurements_unavailable')

    def test_slow_cycles_skip_slots(self):
        def slow(*a):self.clock.now+=1.5;return mock_row()
        with patch('backend.monitoring_session.MetricsCollector.collect',side_effect=slow):s=self.run_session(duration=5)
        rows,_=self.read(s);self.assertEqual([float(r['elapsed_seconds']) for r in rows],[0,2,4]);self.assertIn('sampling_overrun',s.snapshot()['collection_warnings'])

class CancellationTests(unittest.TestCase):
    def test_stop_during_long_interval_and_parallel_start_prevention(self):
        with tempfile.TemporaryDirectory() as tmp,patch('backend.monitoring_session.validate_interface'),patch('backend.monitoring_session.MetricsCollector.collect',side_effect=lambda *a:mock_row()):
            root=Path(tmp).resolve();ready=threading.Event();config=SessionConfig('test0',60,120,storage_path=str(root),output_dir=str(root/'sessions'))
            s=MonitoringSession(config);original=s._write_sample
            def write(row):original(row);ready.set()
            with patch.object(s,'_write_sample',side_effect=write):s.start();self.assertTrue(ready.wait(1))
            try:
                with self.assertRaises(RuntimeError):MonitoringSession(config).start()
                start=__import__('time').monotonic();info=s.stop();self.assertLess(__import__('time').monotonic()-start,.5)
                self.assertEqual(info['status'],'cancelled');self.assertFalse(s.is_alive());self.assertTrue(s._file.closed)
                self.assertEqual(s.stop(),info);self.assertEqual(info['sample_count'],1)
            finally:s.stop()

if __name__=='__main__':unittest.main()
