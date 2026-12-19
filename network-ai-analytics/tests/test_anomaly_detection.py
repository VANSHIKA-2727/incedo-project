"""Known-answer synthetic evaluation; no live accuracy or network-health claims."""
import copy
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from backend.collector import HOST_FIELDS
from backend import anomaly_detection as d, analytics as a, preprocessing as p

FIX = Path(__file__).parent/'fixtures/anomalies'

def points(values, seconds=5):
    out=[]
    for i,value in enumerate(values):
        stamp=datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=i*seconds)
        out.append({'value':value,'timestamp_utc':stamp.isoformat(),'_stamp':stamp,'elapsed_seconds':i*seconds,'interval_seconds':seconds if i else None,'interval_status':'ok' if i else 'first_sample','reason':'ok' if value is not None else 'missing','input_row_numbers':[i+2]})
    return out

class DetectionUnitTests(unittest.TestCase):
    def setUp(self):self.config=d.load_config();self.rule=self.config['rules']['cpu_percent']
    def evaluate(self,values,metric='cpu_percent'):
        return d.evaluate_series({'metric':metric,'scope':{'host_id':'synthetic-host','data_source':'synthetic','session_id':'synthetic-session','scope_type':'host'},'points':points(values)},self.config['rules'][metric],self.config)
    def test_exact_threshold_boundaries(self):
        self.assertIsNone(d.threshold_detection(80,self.rule))
        self.assertEqual(d.threshold_detection(81,self.rule)['level'],'warning')
        self.assertEqual(d.threshold_detection(95,self.rule)['level'],'warning')
        self.assertEqual(d.threshold_detection(96,self.rule)['level'],'critical')
    def test_lower_threshold(self):
        self.rule.update(lower_warning=20,lower_critical=10)
        self.assertEqual(d.threshold_detection(9,self.rule)['direction'],'lower')
        self.assertEqual(d.threshold_detection(10,self.rule)['level'],'warning')
        self.assertIsNone(d.threshold_detection(20,self.rule))
    def test_disabled(self):
        self.rule['enabled']=False;self.assertIsNone(d.threshold_detection(99,self.rule));self.assertFalse(self.evaluate([99]*5)['events'])
    def test_known_past_baseline(self):
        self.config['rolling'].update(minimum_observations=3,window_observations=3,z_threshold=2)
        self.rule['minimum_absolute_deviation']=1
        hit,info=d.rolling_detection(10,points([1,2,3]),self.rule,self.config['rolling'])
        self.assertEqual(info['baseline_mean'],2);self.assertEqual(info['baseline_standard_deviation'],1)
        self.assertEqual(info['z_score'],8);self.assertEqual(hit['direction'],'upper')
    def test_current_and_future_excluded(self):
        self.config['rolling'].update(minimum_observations=3,window_observations=3,z_threshold=2)
        self.rule.update(minimum_absolute_deviation=1)
        r=self.evaluate([1,2,3,10,100]);hit=r['evaluations'][3]
        self.assertEqual(hit['baseline']['baseline_count'],3);self.assertEqual(hit['baseline']['baseline_mean'],2)
        other=self.evaluate([1,2,3,10,11]);self.assertEqual(hit['baseline'],other['evaluations'][3]['baseline'])
    def test_lower_tail(self):
        self.rule.update(tail='lower',minimum_absolute_deviation=1)
        self.config['rolling']['minimum_observations']=3
        hit,info=d.rolling_detection(0,points([8,9,10]),self.rule,self.config['rolling'])
        self.assertEqual(hit['direction'],'lower');self.assertEqual(info['z_score'],-9)
    def test_constant_and_near_constant(self):
        self.config['rolling']['minimum_observations']=3
        hit,info=d.rolling_detection(50,points([30,30,30]),self.rule,self.config['rolling'])
        self.assertIsNone(hit);self.assertEqual(info['availability'],'constant_or_near_constant_baseline')
        self.config['rolling']['constant_baseline']='absolute_deviation'
        hit,info=d.rolling_detection(50,points([30,30,30]),self.rule,self.config['rolling'])
        self.assertEqual(hit['method'],'constant_baseline_absolute_deviation');self.assertIsNone(info['z_score'])
        hit,_=d.rolling_detection(30.00001,points([30,30,30.0000000001]),self.rule,self.config['rolling']);self.assertIsNone(hit)
    def test_insufficient_baseline(self):
        hit,info=d.rolling_detection(90,points([1,2]),self.rule,self.config['rolling']);self.assertIsNone(hit);self.assertEqual(info['availability'],'insufficient_baseline')
    def test_missing_resets_baseline(self):
        r=self.evaluate([30,31]*6+[None,99]);self.assertEqual(r['evaluations'][-1]['baseline']['baseline_count'],0)
        self.assertEqual(r['coverage']['excluded_observations'],1)
    def test_gap_resets_baseline(self):
        ps=points([30,31]*6+[99]);ps[-1]['_stamp']+=timedelta(seconds=60);ps[-1]['elapsed_seconds']+=60
        r=d.evaluate_series({'metric':'cpu_percent','scope':{},'points':ps},self.rule,self.config)
        self.assertEqual(r['evaluations'][-1]['baseline']['baseline_count'],0)
    def test_sustained_and_recovered(self):
        r=self.evaluate([30,96,97,98,30,30]);event=r['events'][0]
        self.assertEqual(len(r['events']),1);self.assertTrue(event['sustained']);self.assertEqual(event['severity'],'critical')
        self.assertEqual(event['status'],'recovered');self.assertEqual(event['observed_abnormal_duration_seconds'],10)
        self.assertEqual(event['abnormal_observations'],3)
    def test_point_not_critical(self):
        event=self.evaluate([30,99,30,30])['events'][0]
        self.assertEqual(event['classification'],'point_anomaly');self.assertEqual(event['severity'],'high');self.assertEqual(event['observed_abnormal_duration_seconds'],0)
    def test_unknown_not_recovery(self):
        event=self.evaluate([96,97,None,30,30])['events'][0]
        self.assertEqual(event['status'],'continuity_unknown');self.assertIsNone(event['recovery_timestamp_utc'])
    def test_insufficient_recovery_unknown(self):
        event=self.evaluate([96,97,30])['events'][0];self.assertEqual(event['status'],'continuity_unknown')
    def test_ongoing(self):
        self.assertEqual(self.evaluate([96,97])['events'][0]['status'],'ongoing_at_end_of_observation')
    def test_minimum_duration(self):
        self.rule['minimum_duration_seconds']=20
        self.assertFalse(self.evaluate([96]*3)['events'][0]['sustained'])
        self.assertTrue(self.evaluate([96]*5)['events'][0]['sustained'])
    def test_recovery_margin(self):
        self.rule['recovery_margin']=5
        r=self.evaluate([96,79,74,74]);self.assertEqual(r['events'][0]['recovery_timestamp_utc'],points([0]*4)[3]['timestamp_utc'])
    def test_abnormal_not_baseline_by_default(self):
        self.config['rolling'].update(minimum_observations=3,window_observations=5)
        r=self.evaluate([30,31,32,99,33]);self.assertEqual(r['evaluations'][4]['baseline']['baseline_count'],3)
    def test_no_critical_from_zscore(self):
        level,reason=d.severity_classification([{'method':'rolling_z_score','level':'statistical'}],True);self.assertEqual(level,'medium')
    def test_numerical_overflow_no_infinity(self):
        self.config['rolling']['minimum_observations']=3
        hit,info=d.rolling_detection(1e308,points([1e308]*3),self.rule,self.config['rolling']);json.dumps(info,allow_nan=False);self.assertIsNone(hit)
    def test_critical_requires_critical_level_persistence(self):
        event=self.evaluate([99,81,82,30,30])['events'][0]
        self.assertTrue(event['sustained']);self.assertEqual(event['severity'],'high')
        self.assertFalse(event['critical_persistence_met'])
    def test_irregular_duration_uses_actual_time(self):
        ps=points([96,97,98]);ps[1].update(elapsed_seconds=2,_stamp=ps[0]['_stamp']+timedelta(seconds=2));ps[2].update(elapsed_seconds=9,_stamp=ps[0]['_stamp']+timedelta(seconds=9))
        for point in ps:point['timestamp_utc']=point['_stamp'].isoformat()
        r=d.evaluate_series({'metric':'cpu_percent','scope':{},'points':ps},self.rule,self.config)
        self.assertEqual(r['events'][0]['observed_abnormal_duration_seconds'],9)
    def test_zero_valid_values_are_not_missing(self):
        self.assertEqual(self.evaluate([0,0,0])['coverage']['valid_observations'],3)
    def test_opposite_directions_not_merged(self):
        self.rule.update(lower_warning=20,lower_critical=10)
        events=self.evaluate([99,5])['events'];self.assertEqual(len(events),2);self.assertEqual({e['direction'] for e in events},{'upper','lower'})
    def test_baseline_age_cap(self):
        self.config['rolling'].update(max_age_seconds=5,minimum_observations=3)
        r=self.evaluate([30,31,32,50]);self.assertEqual(r['evaluations'][-1]['baseline']['baseline_count'],1)
    def test_evaluation_undefined_denominators(self):
        result=d.evaluate_observation_labels(set(),set(),{1,2})
        self.assertIsNone(result['precision']);self.assertIsNone(result['recall']);self.assertIsNone(result['f1']);self.assertEqual(result['true_negative'],2)
        result=d.evaluate_observation_labels({1},set(),{1,2});self.assertIsNone(result['precision']);self.assertEqual(result['recall'],0);self.assertEqual(result['f1'],0)
        with self.assertRaises(p.ValidationError):d.evaluate_observation_labels({3},set(),{1,2})
    def test_evaluation_known_counts(self):
        result=d.evaluate_observation_labels({1,2},{2,3},{1,2,3,4})
        self.assertEqual([result[k] for k in ('true_positive','false_positive','true_negative','false_negative')],[1,1,1,1]);self.assertEqual(result['precision'],.5);self.assertEqual(result['recall'],.5);self.assertEqual(result['f1'],.5)
    def test_baseline_age_prefers_monotonic_elapsed(self):
        self.config['rolling'].update(minimum_observations=3,max_age_seconds=30)
        ps=points([30,31,32,33]);ps[-1]['_stamp']+=timedelta(seconds=3600);ps[-1]['timestamp_utc']=ps[-1]['_stamp'].isoformat()
        r=d.evaluate_series({'metric':'cpu_percent','scope':{},'points':ps},self.rule,self.config)
        self.assertEqual(r['evaluations'][-1]['baseline']['baseline_count'],3)
    def test_config_rejections(self):
        alterations=[lambda c:c['rules']['cpu_percent'].update(unit='ms'),lambda c:c['rules']['cpu_percent'].update(upper_critical=70),lambda c:c['rolling'].update(minimum_observations=21),lambda c:c['rules'].update(unknown={}),lambda c:c.update(max_gap_seconds=float('nan')),lambda c:c['rules']['cpu_percent'].update(enabled=1),lambda c:c['rules']['rx_throughput_mbps'].update(upper_warning=10)]
        for change in alterations:
            with self.subTest(change=change):
                c=copy.deepcopy(self.config);change(c)
                with self.assertRaises(p.ValidationError):d.validate_config(c)

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.config=d.load_config()
    def prepare(self,name):
        processed=p.process_dataset(FIX/name);paths=p.export_processed(processed,self.root/'processed',self.root/'quality')
        ar=a.analyze_dataset(paths['processed_csv'],paths['data_quality_json'],config=a.AnalyticsConfig(probe_target_alias='synthetic-target'))
        arpath=a.export_analytics(ar,self.root/'analytics');return paths,arpath
    def run_fixture(self,name,config=None):
        paths,ar=self.prepare(name)
        return d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=ar,config=config or self.config,probe_target_alias='synthetic-target')
    def test_normal_no_false_events(self):
        r=self.run_fixture('a_normal.csv');self.assertEqual(r['summary']['total_events'],0)
    def test_latency_spike(self):
        r=self.run_fixture('b_latency_spike.csv');ev=[e for e in r['events'] if e['metric']=='probe_rtt_ms']
        self.assertEqual(len(ev),1);self.assertEqual(ev[0]['maximum_observed_value'],300);self.assertFalse(ev[0]['sustained'])
    def test_sustained_latency(self):
        r=self.run_fixture('c_sustained_latency.csv');ev=[e for e in r['events'] if e['metric']=='probe_rtt_ms']
        self.assertEqual(len(ev),1);self.assertTrue(ev[0]['sustained']);self.assertEqual(ev[0]['status'],'recovered');self.assertEqual(ev[0]['abnormal_observations'],3)
    def test_traffic_both_directions(self):
        r=self.run_fixture('d_traffic_changes.csv');ev=[e for e in r['events'] if e['metric']=='rx_throughput_mbps']
        self.assertEqual({e['direction'] for e in ev},{'upper','lower'});self.assertTrue(all(e['severity']!='critical' for e in ev))
    def test_loss_count_weighted(self):
        r=self.run_fixture('e_probe_loss.csv');ev=[e for e in r['evidence'] if e['metric']=='probe_loss_percent']
        self.assertEqual(len(ev),1);self.assertAlmostEqual(ev[0]['observed_value'],100/18);self.assertEqual(ev[0]['probe_attempts'],18)
    def test_interface_error_drop_thresholds(self):
        for m in ('rx_errors_per_second','rx_drops_per_second'):
            self.config['rules'][m].update(upper_warning=5,upper_critical=15)
        r=self.run_fixture('f_interface_events.csv');self.assertEqual({e['metric'] for e in r['events']},{'rx_errors_per_second','rx_drops_per_second'})
    def test_resource(self):
        r=self.run_fixture('g_host_resources.csv');ev=[e for e in r['events'] if e['metric']=='cpu_percent'];self.assertEqual(len(ev),1);self.assertEqual(ev[0]['scope']['scope_type'],'host');self.assertEqual(ev[0]['severity'],'critical')
    def test_missing_no_fabricated_events(self):
        r=self.run_fixture('h_missing.csv');self.assertEqual(r['summary']['total_events'],0)
        self.assertTrue(any(c['coverage']['excluded_observations'] for c in r['detection_coverage']))
    def test_insufficient(self):
        r=self.run_fixture('i_short_constant.csv');self.assertEqual(r['summary']['total_events'],0)
        self.assertTrue(any(c['coverage'].get('baseline_availability',{}).get('insufficient_baseline') for c in r['detection_coverage']))
    def test_multiple_scope_isolation(self):
        r=self.run_fixture('j_multiple_scopes.csv');self.assertEqual(r['summary']['total_events'],0)
        self.assertFalse(any(c['coverage'].get('statistical_evaluated') for c in r['detection_coverage']))
    def test_deduplication_both_methods(self):
        r=self.run_fixture('k_overlap_methods.csv');ev=[e for e in r['events'] if e['metric']=='probe_rtt_ms'];self.assertEqual(len(ev),1);self.assertEqual(ev[0]['detection_methods'],['rolling_z_score','threshold'])
    def test_unknown_continuity(self):
        r=self.run_fixture('l_unknown_continuity.csv');ev=[e for e in r['events'] if e['metric']=='probe_rtt_ms'];self.assertEqual(ev[0]['status'],'continuity_unknown')
    def test_unknown_target_not_combined(self):
        paths,ar=self.prepare('b_latency_spike.csv');r=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'])
        self.assertFalse(any(e['metric'].startswith('probe_') for e in r['events']))
    def test_report_association(self):
        paths,ar=self.prepare('a_normal.csv');content=json.loads(Path(ar).read_text());content['processed_sha256']='wrong';Path(ar).write_text(json.dumps(content))
        with self.assertRaises(p.ValidationError):d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=ar)
    def test_export_integrity_unique_and_private(self):
        paths,ar=self.prepare('b_latency_spike.csv');inputs=[Path(paths['processed_csv']),Path(paths['data_quality_json']),Path(ar)];before=[q.read_bytes() for q in inputs]
        r=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=ar,probe_target_alias='synthetic-target')
        output=Path(d.export_anomalies(r,self.root/'anomalies'));self.assertEqual(output.stat().st_mode&0o777,0o600)
        self.assertEqual(json.loads(output.read_text())['schema_version'],d.VERSION)
        with self.assertRaises(p.ValidationError):d.export_anomalies(r,self.root/'anomalies')
        self.assertEqual(before,[q.read_bytes() for q in inputs])
        self.assertTrue(all(e['analytics_evidence_ids'] for e in r['evidence']))
    def test_output_failure_cleanup(self):
        r=self.run_fixture('a_normal.csv')
        with patch('backend.anomaly_detection.os.link',side_effect=OSError('mock write failure')):
            with self.assertRaises(p.ValidationError):d.export_anomalies(r,self.root/'failed')
        self.assertEqual(list((self.root/'failed').iterdir()),[])
    def test_relationships_scoped(self):
        r=self.run_fixture('g_host_resources.csv');self.assertIsInstance(r['related_observations'],list)
    def test_probe_failure_is_not_loss(self):
        paths,ar=self.prepare('h_missing.csv');loaded=a.load_processed(paths['processed_csv'],paths['data_quality_json'])
        series=d.select_series(loaded,self.config,'synthetic-target')
        loss=next(s for s in series if s['metric']=='probe_loss_percent')
        result=d.evaluate_series(loss,self.config['rules']['probe_loss_percent'],self.config)
        self.assertFalse(result['events']);self.assertGreater(result['coverage']['excluded_observations'],0)
    def test_single_unanswered_probe_insufficient(self):
        paths,ar=self.prepare('e_probe_loss.csv');loaded=a.load_processed(paths['processed_csv'],paths['data_quality_json'])
        loaded['rows']=loaded['rows'][:1]
        series=next(s for s in d.select_series(loaded,self.config,'synthetic-target') if s['metric']=='probe_loss_percent')
        result=d.evaluate_series(series,self.config['rules']['probe_loss_percent'],self.config)
        self.assertFalse(result['events']);self.assertEqual(result['coverage']['exclusion_reasons']['insufficient_probe_attempts'],1)
    def test_capacity_and_unsupported_detection_unavailable(self):
        r=self.run_fixture('a_normal.csv')
        for c in r['detection_coverage']:
            if c['metric'] in a.UTIL:self.assertEqual(c['coverage']['availability'],'unavailable')
    def test_related_observations_do_not_cross_sessions(self):
        def event(ident,metric,session,interface='en0'):
            return {'event_id':ident,'metric':metric,'scope':{'host_id':'h','data_source':'synthetic','session_id':session,'interface_name':interface},'start_timestamp_utc':'2026-01-01T00:00:00+00:00','last_abnormal_timestamp_utc':'2026-01-01T00:00:10+00:00','minimum_observed_value':1,'maximum_observed_value':10}
        events=[event('one','rx_throughput_mbps','a'),event('two','probe_rtt_ms','b'),event('three','probe_rtt_ms','a','en1')]
        related,cap=d.related_observations(events,{'network_analytics':[]},100);self.assertFalse(related)
        events.append(event('four','probe_rtt_ms','a'));related,cap=d.related_observations(events,{'network_analytics':[]},100)
        self.assertEqual(len(related),1);self.assertEqual(related[0]['event_ids'],['four','one'])
    def test_host_deduplication_across_interfaces(self):
        paths,ar=self.prepare('a_normal.csv');loaded=a.load_processed(paths['processed_csv'],paths['data_quality_json'])
        duplicated=[]
        for row in loaded['rows']:
            other=copy.deepcopy(row);other['interface_name']='en1'
            for metric in HOST_FIELDS:other[metric]=None;other['metric_status'][metric]='duplicate_host_sample'
            duplicated.extend([row,other])
        loaded['rows']=duplicated;series=d.select_series(loaded,self.config,'synthetic-target')
        cpu=[s for s in series if s['metric']=='cpu_percent'];self.assertEqual(len(cpu),1);self.assertEqual(len(cpu[0]['points']),26);self.assertEqual(sum(p['value'] is not None for p in cpu[0]['points']),26)
    def test_partial_counter_input_separate_quality(self):
        fixture=FIX.parent/'preprocessing/c_discontinuity.csv';result=p.process_dataset(fixture);paths=p.export_processed(result,self.root/'processed',self.root/'quality')
        r=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'])
        self.assertEqual(r['status'],'partial');self.assertEqual(r['summary']['total_events'],0)
        self.assertTrue(r['data_quality']['counter_discontinuities_by_counter'])
    def test_rule_evidence_limit(self):
        self.config['max_evidence']=1
        with self.assertRaises(p.ValidationError):self.run_fixture('c_sustained_latency.csv')
    def test_unknown_json_keys_rejected(self):
        c=copy.deepcopy(self.config);c['unexpected']='ignored?'
        with self.assertRaises(p.ValidationError):d.validate_config(c)
    def test_deterministic_evidence_and_new_run_id(self):
        paths,ar=self.prepare('b_latency_spike.csv')
        one=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=ar,probe_target_alias='synthetic-target')
        two=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=ar,probe_target_alias='synthetic-target')
        self.assertNotEqual(one['detection_id'],two['detection_id']);self.assertEqual(one['events'],two['events']);self.assertEqual(one['evidence'],two['evidence'])
    def test_capacity_changes_break_series(self):
        paths,ar=self.prepare('a_normal.csv');loaded=a.load_processed(paths['processed_csv'],paths['data_quality_json'])
        for i,row in enumerate(loaded['rows']):
            row.update(capacity_mbps=100 if i!=10 else 200,capacity_source='synthetic-config',capacity_scope='link',rx_bandwidth_utilization_percent=90)
            row['metric_status']['rx_bandwidth_utilization_percent']='ok'
        scopes=[s for s in d.select_series(loaded,self.config,'synthetic-target') if s['metric']=='rx_bandwidth_utilization_percent']
        self.assertEqual(len(scopes),2)
        hundred=next(s for s in scopes if s['scope']['capacity_mbps']==100)
        self.assertTrue(hundred['points'][10]['_scope_break'])
    def test_incompatible_latency_types_are_unavailable(self):
        paths,ar=self.prepare('b_latency_spike.csv');loaded=a.load_processed(paths['processed_csv'],paths['data_quality_json'])
        for row in loaded['rows']:row['probe_type']='tcp_connect'
        latency=[s for s in d.select_series(loaded,self.config,'synthetic-target') if s['metric']=='probe_rtt_ms']
        self.assertTrue(all(p['value'] is None for s in latency for p in s['points']))
    def test_synthetic_observation_accuracy(self):
        # Independent labels: only row 20 in B and rows 20,21,22 in C have abnormal RTT.
        tp=fp=tn=fn=0
        for name,expected in [('a_normal.csv',set()),('b_latency_spike.csv',{22}),('c_sustained_latency.csv',{22,23,24})]:
            report=self.run_fixture(name)
            predicted={row for e in report['evidence'] if e['metric']=='probe_rtt_ms' for row in e['source_reference']['input_row_numbers']}
            with (FIX/name).open(newline='') as f:n=len(list(csv.DictReader(f)))
            universe=set(range(2,n+2));tp+=len(predicted&expected);fp+=len(predicted-expected);fn+=len(expected-predicted);tn+=len(universe-(predicted|expected))
        self.assertEqual((tp,fp,tn,fn),(4,0,75,0))
        precision=tp/(tp+fp) if tp+fp else None;recall=tp/(tp+fn) if tp+fn else None
        self.assertEqual((precision,recall,2*precision*recall/(precision+recall)),(1,1,1))

if __name__=='__main__':unittest.main()
