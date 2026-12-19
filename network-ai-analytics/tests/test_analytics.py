"""Synthetic known-answer analytics and exported Phase 2 integration tests."""
import copy
import csv
import hashlib
import json
import math
from pathlib import Path
import tempfile
import unittest
from backend import analytics as a, preprocessing as p

FIX=Path(__file__).parent/'fixtures/preprocessing'

def rows(values, times=None, kind='counters'):
    times=times or list(range(len(values)))
    result=[]
    for i,(v,t) in enumerate(zip(values,times)):
        stamp='2026-01-01T00:00:%02d+00:00'%t
        r={'dataset_kind':kind,'timestamp_utc':stamp,'_stamp':p.parse_timestamp(stamp),'elapsed_seconds':t,'input_row_number':i+2,'interval_seconds':times[i]-times[i-1] if i else None,'interval_status':'ok' if i else 'first_sample','metric_status':{'rx_throughput_mbps':'ok'},'rx_throughput_mbps':v}
        result.append(r)
    return result

class StatisticsTests(unittest.TestCase):
    def test_known_statistics(self):
        s=a.descriptive_statistics([1,2,3,4,None])
        self.assertEqual(s['mean'],2.5);self.assertEqual(s['median'],2.5)
        self.assertAlmostEqual(s['standard_deviation'],math.sqrt(5/3))
        self.assertEqual([s[k] for k in ('minimum','maximum','p25','p75','p95','p99')],[1,4,1.75,3.25,3.8499999999999996,3.9699999999999998])
    def test_empty_single_constant(self):
        self.assertIsNone(a.descriptive_statistics([])['mean'])
        self.assertIsNone(a.descriptive_statistics([2])['standard_deviation'])
        self.assertEqual(a.descriptive_statistics([2,2])['standard_deviation'],0)
    def test_weighted_irregular(self):
        s=a.metric_summary(rows([None,2,8],[0,2,8]),'rx_throughput_mbps',a.AnalyticsConfig())
        self.assertEqual(s['statistics']['mean'],5);self.assertEqual(s['time_weighted_mean'],6.5)
    def test_historical_not_weighted(self):
        s=a.metric_summary(rows([2,8],kind='metrics'),'rx_throughput_mbps',a.AnalyticsConfig())
        self.assertIsNone(s['time_weighted_mean'])
    def test_gap_excluded(self):
        r=rows([None,2,100]);r[2]['interval_status']='sampling_gap'
        self.assertEqual(a.metric_summary(r,'rx_throughput_mbps',a.AnalyticsConfig())['statistics']['mean'],2)
    def test_peak_tie(self):
        self.assertEqual(a.identify_peak(rows([2,8,8]),'rx_throughput_mbps')['input_row_number'],3)
    def test_trend(self):
        self.assertEqual(a.trend(rows([1,3,5],kind='metrics'),'rx_throughput_mbps')['slope_per_second'],2)
        self.assertEqual(a.trend(rows([5,3,1],kind='metrics'),'rx_throughput_mbps')['classification'],'decreasing')
        self.assertEqual(a.trend(rows([2,2,2],kind='metrics'),'rx_throughput_mbps')['classification'],'approximately_stable')
        self.assertEqual(a.trend(rows([1]),'rx_throughput_mbps')['classification'],'insufficient_data')
    def test_correlations(self):
        for values,expected in (([2,4,6,8,10],1),([10,8,6,4,2],-1),([3]*5,None)):
            r=rows([1,2,3,4,5],kind='metrics')
            for row,v in zip(r,values):row['cpu_percent']=v;row['metric_status']['cpu_percent']='ok'
            self.assertIsNone(a.correlate(r,'rx_throughput_mbps','cpu_percent')['coefficient']) if expected is None else self.assertAlmostEqual(a.correlate(r,'rx_throughput_mbps','cpu_percent')['coefficient'],expected)
        self.assertIsNone(a.correlate(r[:2],'rx_throughput_mbps','cpu_percent')['coefficient'])
    def test_missing_pairs(self):
        r=rows([1,2,3,4,5],kind='metrics')
        for x in r:x['cpu_percent']=None
        self.assertEqual(a.correlate(r,'rx_throughput_mbps','cpu_percent')['paired_count'],0)
    def test_windows(self):
        r=rows([None,2,4,8],[0,10,30,40]);w=a.aggregate_windows(r,'rx_throughput_mbps',a.AnalyticsConfig())
        self.assertEqual(len(w),2);self.assertAlmostEqual(w[0]['average'],10/3)
        self.assertEqual(w[0]['valid_interval_seconds'],30);self.assertEqual(w[1]['valid_interval_seconds'],10)
    def test_empty_windows_omitted(self):
        w=a.aggregate_windows(rows([None,None,8],[0,30,59]),'rx_throughput_mbps',a.AnalyticsConfig(window_seconds=10))
        self.assertEqual(len(w),1);self.assertEqual(w[0]['crossing_intervals'],1)
    def test_exact_large_totals(self):
        r=rows([None,2,3]);n=9007199254740993
        for x in r[1:]:x['rx_bytes_delta']=n;x['metric_status']['rx_bytes_delta']='ok'
        self.assertEqual(a.observed_totals(r)['rx_bytes_delta']['total'],2*n)
        self.assertIsNone(a.observed_totals(r)['tx_drops_delta']['total'])
    def test_probe_counts(self):
        r=rows([1,2,3]);
        for x,attempts,successes in zip(r,[1,9,100],[0,9,0]):x.update(probe_type='icmp_rtt',probe_status='ok' if attempts!=100 else 'timeout',probe_attempts=attempts,probe_successes=successes,probe_loss_basis='counts')
        s=a.probe_summary(r);self.assertEqual(s['overall_loss_percent'],10);self.assertEqual(s['valid_attempts'],10)
        for x in r:x['probe_attempts']=0
        self.assertIsNone(a.probe_summary(r)['overall_loss_percent'])
    def test_censored_latency_excluded(self):
        r=rows([1]);r[0].update(probe_rtt_ms=1,probe_status='ok',probe_rtt_relation='lt');r[0]['metric_status']['probe_rtt_ms']='ok'
        self.assertIsNone(a.valid_value(r[0],'probe_rtt_ms'))
    def test_unsupported_not_zero(self):
        r=rows([1,2]);
        for x in r:x['metric_status']['tx_drops_per_second']='unsupported'
        s=a.metric_summary(r,'tx_drops_per_second',a.AnalyticsConfig());self.assertEqual(s['availability'],'unsupported');self.assertIsNone(s['statistics']['mean'])

class IntegrationTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
    def prepare(self,name='a_normal.csv'):
        result=p.process_dataset(FIX/name);paths=p.export_processed(result,self.root/'processed',self.root/'reports');return result,paths
    def test_all_existing_fixtures(self):
        for fixture in FIX.glob('*.csv'):
            with self.subTest(fixture=fixture.name):
                result,paths=self.prepare(fixture.name)
                if paths['processed_csv']:
                    report=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json']);json.dumps(report,allow_nan=False)
                    self.assertEqual(report['dataset_id'],result['quality']['dataset_id'])
    def test_known_fixture_totals(self):
        _,paths=self.prepare();report=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json']);s=report['network_analytics'][0]
        self.assertEqual(s['metrics']['rx_throughput_mbps']['time_weighted_mean'],8)
        self.assertEqual(s['observed_totals']['rx_bytes_delta']['total'],4000000)
        self.assertEqual(s['observed_totals']['rx_packets_delta']['total'],400)
        self.assertEqual(s['observed_totals']['rx_errors_delta']['total'],8)
    def test_integrity_export_unique(self):
        _,paths=self.prepare();path=Path(paths['processed_csv']);before=path.read_bytes();r=a.analyze_dataset(path,paths['data_quality_json'])
        output=a.export_analytics(r,self.root/'analytics');self.assertEqual(json.loads(Path(output).read_text())['schema_version'],'analytics-1.0')
        with self.assertRaises(p.ValidationError):a.export_analytics(r,self.root/'analytics')
        second=a.analyze_dataset(path,paths['data_quality_json']);self.assertNotEqual(r['analytics_id'],second['analytics_id']);self.assertEqual(r['evidence'],second['evidence']);self.assertEqual(before,path.read_bytes())
    def test_wrong_quality_rejected(self):
        _,paths=self.prepare();q=Path(paths['data_quality_json']);value=json.loads(q.read_text());value['dataset_id']='wrong';q.write_text(json.dumps(value))
        with self.assertRaises(p.ValidationError):a.analyze_dataset(paths['processed_csv'],q)
    def test_missing_quality_explicit(self):
        _,paths=self.prepare();r=a.analyze_dataset(paths['processed_csv']);self.assertIsNone(r['quality'])
    def test_metric_only_no_volume(self):
        _,paths=self.prepare('h_metric_only.csv');r=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json']);s=r['network_analytics'][0]
        self.assertEqual(s['metrics']['rx_throughput_mbps']['statistics']['mean'],6);self.assertIsNone(s['observed_totals']['rx_bytes_delta']['total'])
        self.assertEqual(len(s['probes']),2)
    def test_multiple_scope_isolation(self):
        _,paths=self.prepare('g_multiple_scopes.csv');r=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'])
        self.assertGreater(len(r['network_analytics']),1)
        self.assertTrue(all(c['coefficient'] is None for s in r['network_analytics'] for c in s['correlations']))
    def test_latency_loss_and_probe_correlations(self):
        result=p.process_dataset(FIX.parent/'analytics/latency_loss_relationships.csv')
        paths=p.export_processed(result,self.root/'processed',self.root/'reports')
        r=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'],config=a.AnalyticsConfig(probe_target_alias='synthetic-target'))
        probe=r['network_analytics'][0]['probes'][0];s=probe['latency']['statistics']
        self.assertEqual(s['mean'],4);self.assertEqual(s['median'],4)
        self.assertAlmostEqual(s['standard_deviation'],math.sqrt(2.5))
        self.assertAlmostEqual(s['p95'],5.8);self.assertAlmostEqual(s['p99'],5.96)
        self.assertAlmostEqual(probe['counts']['overall_loss_percent'],100/9)
        self.assertEqual(probe['counts']['valid_attempts'],18)
        self.assertEqual(probe['counts']['rtt_variation_ms'],1)
        self.assertAlmostEqual(probe['correlations'][0]['coefficient'],1)
        self.assertAlmostEqual(probe['correlations'][2]['coefficient'],-1)
    def test_host_deduplication_does_not_erase_owner(self):
        _,paths=self.prepare('g_multiple_scopes.csv');r=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'])
        counts=[h['metrics']['cpu_percent']['statistics']['count'] for h in r['host_analytics']]
        self.assertTrue(any(counts))
    def test_rate_tampering_rejected(self):
        _,paths=self.prepare();path=Path(paths['processed_csv'])
        with path.open(newline='') as f:rs=list(csv.DictReader(f))
        rs[-1]['rx_throughput_mbps']='999'
        with path.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=p.FIELDS);w.writeheader();w.writerows(rs)
        with self.assertRaises(p.ValidationError):a.analyze_dataset(path)
    def test_bad_metadata_rejected(self):
        _,paths=self.prepare();meta=self.root/'metadata.json';meta.write_text('{}')
        with self.assertRaises(p.ValidationError):a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'],meta)
    def test_config_limits(self):
        with self.assertRaises(p.ValidationError):a.AnalyticsConfig(window_seconds=0).validate()
        _,paths=self.prepare()
        with self.assertRaises(p.ValidationError):a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'],config=a.AnalyticsConfig(max_window_records=1))

if __name__=='__main__':unittest.main()
