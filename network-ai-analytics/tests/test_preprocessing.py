"""Independent expected values on explicitly synthetic data; no new network traffic."""
import copy
import csv
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from backend.preprocessing import FIELDS,ProcessingConfig,ValidationError,process_dataset,export_processed,load_dataset,calculate_derived,counter_difference

FIXTURES=Path(__file__).parent/'fixtures/preprocessing'

class ProcessingTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.root=Path(temporary.name).resolve();self.addCleanup(temporary.cleanup)
    def fixture(self,name,**kwargs):return process_dataset(FIXTURES/name,**kwargs)
    def rows(self,values,kind='counters',name='synthetic.csv'):
        records=[]
        for i,update in enumerate(values):
            row={'schema_version':'historical-1.0','dataset_kind':kind,'host_id':'test-host','session_id':'test-session','interface_name':'test0','data_source':'synthetic',
                 'timestamp_utc':f'2026-01-01T00:00:{i:02d}+00:00','sample_index':i}
            row.update(update);records.append(row)
        path=self.root/name;fields=list(dict.fromkeys(k for row in records for k in row))
        with path.open('w',newline='',encoding='utf-8') as file:
            writer=csv.DictWriter(file,fieldnames=fields);writer.writeheader();writer.writerows(records)
        return path
    def process(self,values,kind='counters',**kwargs):return process_dataset(self.rows(values,kind),**kwargs)

    def test_normal_byte_packet_error_drop_rates_and_units(self):
        result=self.fixture('a_normal.csv');data=result['data'];row=data.iloc[1]
        self.assertIsNone(data.iloc[0]['rx_throughput_mbps']);self.assertIsNone(data.iloc[0]['interval_seconds'])
        expected={'rx_bytes_delta':2000000,'tx_bytes_delta':1000000,'rx_throughput_mbps':8,'tx_throughput_mbps':4,
                  'rx_packets_per_second':100,'tx_packets_per_second':50,'rx_errors_per_second':2,'tx_errors_per_second':1,'rx_drops_per_second':1,'tx_drops_per_second':0,'rx_megabytes':2,'tx_megabytes':1}
        for field,value in expected.items():self.assertAlmostEqual(row[field],value,msg=field)
        self.assertEqual(row['cpu_percent'],20);self.assertEqual(result['quality']['status'],'completed')
    def test_irregular_intervals_use_actual_time(self):
        data=self.fixture('b_irregular.csv')['data'];self.assertEqual(data.iloc[1]['interval_seconds'],2);self.assertEqual(data.iloc[2]['interval_seconds'],5)
        self.assertAlmostEqual(data.iloc[1]['rx_throughput_mbps'],8);self.assertAlmostEqual(data.iloc[2]['rx_throughput_mbps'],8)
    def test_decrease_is_independent_and_recovers(self):
        result=self.fixture('c_discontinuity.csv');data=result['data']
        self.assertIsNone(data.iloc[2]['rx_throughput_mbps']);self.assertEqual(data.iloc[2]['bytes_recv'],500)
        self.assertAlmostEqual(data.iloc[2]['tx_throughput_mbps'],.008);self.assertAlmostEqual(data.iloc[3]['rx_throughput_mbps'],.008)
        self.assertEqual(result['quality']['counter_discontinuities_by_counter'],{'bytes_recv':1});self.assertEqual(result['quality']['status'],'partial')
    def test_missing_sample_is_not_bridged_or_zero_filled(self):
        data=self.fixture('d_missing.csv')['data']
        self.assertIsNone(data.iloc[1]['rx_throughput_mbps']);self.assertIsNone(data.iloc[2]['rx_throughput_mbps']);self.assertAlmostEqual(data.iloc[3]['rx_throughput_mbps'],.008)
        self.assertAlmostEqual(data.iloc[1]['tx_throughput_mbps'],.008);self.assertIsNone(data.iloc[1]['cpu_percent'])
    def test_invalid_values_and_timestamp_preserve_other_metrics(self):
        result=self.fixture('e_invalid.csv');q=result['quality'];data=result['data']
        self.assertEqual(q['invalid_timestamps'],1);self.assertEqual(q['rejected_rows'],1)
        self.assertEqual(q['invalid_measurements_by_field']['bytes_recv'],2);self.assertEqual(q['invalid_measurements_by_field']['cpu_percent'],1)
        self.assertIsNone(data.iloc[1]['bytes_recv']);self.assertEqual(data.iloc[-1]['cpu_percent'],20)
    def test_duplicates_and_conflicts_do_not_get_averaged_or_bridged(self):
        result=self.fixture('f_duplicates.csv');q=result['quality'];data=result['data']
        self.assertEqual(q['exact_duplicate_rows'],1);self.assertEqual(q['conflicting_duplicate_rows'],2);self.assertEqual(q['rejected_rows'],2)
        self.assertEqual(q['output_rows'],3);self.assertIsNone(data.iloc[-1]['rx_throughput_mbps'])
        self.assertEqual(q['total_input_rows'],q['output_rows']+q['rejected_rows']+q['exact_duplicate_rows'])
    def test_multiple_hosts_sessions_interfaces_are_isolated(self):
        result=self.fixture('g_multiple_scopes.csv');data=result['data']
        self.assertEqual(len(result['quality']['scopes']),4)
        self.assertTrue(all(v is None for v in data.iloc[:4]['rx_throughput_mbps']))
        for i,rate in enumerate((.008,.016,.024,.032),4):self.assertAlmostEqual(data.iloc[i]['rx_throughput_mbps'],rate)
        self.assertIsNone(data.iloc[1]['cpu_percent']);self.assertEqual(data.iloc[0]['host_sample_id'],data.iloc[1]['host_sample_id'])
        self.assertEqual(data['cpu_percent'].notna().sum(),6)
    def test_metric_only_historical_rates_are_not_differenced(self):
        result=self.fixture('h_metric_only.csv');data=result['data']
        self.assertEqual(list(data['rx_throughput_mbps']),[8,4]);self.assertEqual(list(data['probe_rtt_ms']),[5,6])
        self.assertTrue(all(v is None for v in data['rx_bytes_delta']));self.assertEqual(result['quality']['data_sources'],['synthetic'])
    def test_large_counter_differences_are_exact(self):
        data=self.fixture('i_large_counters.csv')['data']
        self.assertEqual(data.iloc[0]['bytes_recv'],9007199254740993)
        self.assertEqual(data.iloc[1]['rx_bytes_delta'],1);self.assertAlmostEqual(data.iloc[1]['rx_throughput_mbps'],.000008)
        self.assertIsInstance(data.iloc[0]['bytes_recv'],int)
    def test_timezone_normalization_and_naive_timestamp_rejection(self):
        r=self.process([{'timestamp_utc':'2026-01-01T05:30:00+05:30','bytes_recv':0},{'timestamp_utc':'2026-01-01T00:00:01Z','bytes_recv':100}])
        self.assertEqual(r['data'].iloc[0]['timestamp_utc'],'2026-01-01T00:00:00+00:00');self.assertEqual(r['data'].iloc[1]['interval_seconds'],1)
        r=self.process([{'timestamp_utc':'2026-01-01T00:00:00','bytes_recv':1}]);self.assertEqual(r['quality']['status'],'failed')
    def test_unsupported_timestamp_precision_is_rejected_not_silently_truncated(self):
        r=self.process([{'timestamp_utc':'2026-01-01T00:00:00.123456789Z','bytes_recv':1}])
        self.assertEqual(r['quality']['invalid_timestamps'],1);self.assertEqual(r['quality']['status'],'failed')

    def test_out_of_order_timestamps_have_no_negative_or_bridged_rate(self):
        r=self.process([{'timestamp_utc':'2026-01-01T00:00:10Z','bytes_recv':1000},{'timestamp_utc':'2026-01-01T00:00:05Z','bytes_recv':2000},{'timestamp_utc':'2026-01-01T00:00:15Z','bytes_recv':3000}])
        self.assertEqual(r['quality']['out_of_order_samples'],1)
        self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps']);self.assertIsNone(r['data'].iloc[2]['rx_throughput_mbps'])
    def test_monotonic_elapsed_preferred_and_clock_mismatch_reported(self):
        r=self.process([{'elapsed_seconds':0,'bytes_recv':0},{'elapsed_seconds':2,'bytes_recv':2000000}])
        self.assertEqual(r['data'].iloc[1]['interval_seconds'],2);self.assertEqual(r['data'].iloc[1]['interval_time_basis'],'session_monotonic')
        self.assertAlmostEqual(r['data'].iloc[1]['rx_throughput_mbps'],8)
        r=self.process([{'elapsed_seconds':0,'bytes_recv':0},{'elapsed_seconds':5,'bytes_recv':5000000}])
        self.assertEqual(r['quality']['clock_inconsistencies'],1);self.assertAlmostEqual(r['data'].iloc[1]['rx_throughput_mbps'],8)
    def test_nonpositive_invalid_elapsed_is_not_replaced_by_timestamp_time(self):
        for value in (0,-1,'NaN'):
            with self.subTest(value=value):
                r=self.process([{'elapsed_seconds':0,'bytes_recv':0},{'elapsed_seconds':value,'bytes_recv':1000}]);self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps'])
    def test_invalid_elapsed_pair_does_not_silently_fall_back_to_wall_clock(self):
        r=self.process([{'bytes_recv':0,'elapsed_seconds':'NaN'},{'bytes_recv':1000,'elapsed_seconds':'NaN'}])
        self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps']);self.assertEqual(r['data'].iloc[1]['interval_status'],'invalid_elapsed_time')

    def test_reversed_sample_indices_are_flagged_without_crossing_rate(self):
        r=self.process([{'sample_index':2,'bytes_recv':0},{'sample_index':1,'bytes_recv':1000}])
        self.assertEqual(r['quality']['out_of_order_samples'],1);self.assertEqual(r['data'].iloc[1]['interval_status'],'invalid_sample_order')
        self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps'])
    def test_phase1_aggregate_counter_scope_rejects_internet_capacity(self):
        from backend.collector import FIELDS as RAW
        path=self.root/'mock_phase1.csv'
        with path.open('w',newline='') as file:
            writer=csv.DictWriter(file,fieldnames=RAW);writer.writeheader()
            writer.writerow({'schema_version':'1.0','session_id':'contract-test','interface_name':'test0','data_source':'live','timestamp_utc':'2026-01-01T00:00:00Z','sample_index':0,'elapsed_seconds':0,'bytes_recv':0})
        with self.assertRaisesRegex(ValidationError,'Internet-service capacity'):
            process_dataset(path,config=ProcessingConfig(capacity_mbps=100,capacity_source='user',capacity_scope='internet'))

    def test_historical_clock_reversal_does_not_double_count_overlapping_windows(self):
        values=[{'timestamp_utc':f'2026-01-01T00:00:{second:02d}Z','bytes_recv':i*1000} for i,second in enumerate((0,10,5,6,7,11,12))]
        r=self.process(values)
        self.assertEqual(r['quality']['out_of_order_samples'],3)
        for index in (2,3,4,5):self.assertIsNone(r['data'].iloc[index]['rx_throughput_mbps'])
        self.assertAlmostEqual(r['data'].iloc[6]['rx_throughput_mbps'],.008)

    def test_data_sources_remain_separate_with_same_host_and_interface(self):
        r=self.process([{'timestamp_utc':'2026-01-01T00:00:00Z','bytes_recv':0,'data_source':'synthetic'},
                        {'timestamp_utc':'2026-01-01T00:00:00Z','bytes_recv':0,'data_source':'historical'},
                        {'timestamp_utc':'2026-01-01T00:00:01Z','bytes_recv':1000,'data_source':'synthetic'},
                        {'timestamp_utc':'2026-01-01T00:00:01Z','bytes_recv':2000,'data_source':'historical'}])
        self.assertEqual(len(r['quality']['scopes']),2);self.assertAlmostEqual(r['data'].iloc[2]['rx_throughput_mbps'],.008);self.assertAlmostEqual(r['data'].iloc[3]['rx_throughput_mbps'],.016)
    def test_metric_only_capacity_does_not_require_a_counter_baseline(self):
        r=self.process([{'rx_throughput_mbps':8}],kind='metrics',config=ProcessingConfig(capacity_mbps=100,capacity_source='user',capacity_scope='link'))
        self.assertEqual(r['data'].iloc[0]['rx_bandwidth_utilization_percent'],8);self.assertIsNone(r['data'].iloc[0]['rx_bytes_delta'])
    def test_overflowing_rate_is_unavailable_but_exact_delta_is_preserved(self):
        values,states,_=calculate_derived({'bytes_recv':0},{'bytes_recv':10**99},1e-300)
        self.assertEqual(values['rx_bytes_delta'],10**99);self.assertIsNone(values['rx_throughput_mbps']);self.assertEqual(states['rx_throughput_mbps'],'derived_value_overflow')

    def test_long_gap_excluded_then_new_baseline_recovers(self):
        r=self.process([{'timestamp_utc':'2026-01-01T00:00:00Z','bytes_recv':0},{'timestamp_utc':'2026-01-01T00:00:20Z','bytes_recv':20000000},{'timestamp_utc':'2026-01-01T00:00:25Z','bytes_recv':25000000}],config=ProcessingConfig(expected_interval=5))
        self.assertEqual(r['quality']['sampling_gaps'],1);self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps']);self.assertAlmostEqual(r['data'].iloc[2]['rx_throughput_mbps'],8)
    def test_actual_zero_traffic_not_first_sample_zero(self):
        r=self.process([{'bytes_recv':100},{'bytes_recv':100}]);self.assertIsNone(r['data'].iloc[0]['rx_throughput_mbps']);self.assertEqual(r['data'].iloc[1]['rx_throughput_mbps'],0)
    def test_unsupported_counter_and_host_failure_do_not_erase_other_values(self):
        r=self.process([{'bytes_recv':0,'dropout':0,'field_status':json.dumps({'dropout':'unsupported'}),'cpu_percent':0,'cpu_status':'warmup'},
                        {'bytes_recv':1000,'dropout':0,'field_status':json.dumps({'dropout':'unsupported'}),'cpu_percent':20,'cpu_status':'ok'}])
        self.assertIsNone(r['data'].iloc[1]['tx_drops_per_second']);self.assertEqual(r['data'].iloc[1]['metric_status']['tx_drops_per_second'],'unsupported')
        self.assertAlmostEqual(r['data'].iloc[1]['rx_throughput_mbps'],.008);self.assertIsNone(r['data'].iloc[0]['cpu_percent'])
    def test_counter_numeric_validation_never_floats_first(self):
        for value in ('1.5','-1','inf','NaN','2e3'):
            r=self.process([{'bytes_recv':value,'cpu_percent':20}]);self.assertIsNone(r['data'].iloc[0]['bytes_recv']);self.assertEqual(r['quality']['invalid_measurements_by_field']['bytes_recv'],1)
    def test_resource_values_are_independent_and_not_forced_to_sum(self):
        r=self.process([{'bytes_recv':10,'memory_total_bytes':100,'memory_available_bytes':101,'memory_percent':20,'storage_total_bytes':1000,'storage_used_bytes':500,'storage_free_bytes':400,'storage_percent':55}])
        row=r['data'].iloc[0];self.assertIsNone(row['memory_available_bytes']);self.assertEqual(row['memory_percent'],20);self.assertEqual(row['storage_free_bytes'],400)
    def test_probe_loss_from_valid_counts_and_inconsistent_supplied_loss(self):
        r=self.process([{'bytes_recv':10,'probe_type':'icmp_rtt','probe_status':'ok','probe_attempts':4,'probe_successes':3,'probe_loss_percent':0,'probe_rtt_ms':2}])
        row=r['data'].iloc[0];self.assertEqual(row['probe_loss_percent'],25);self.assertEqual(row['probe_loss_basis'],'counts');self.assertEqual(row['probe_rtt_ms'],2)
        self.assertEqual(r['quality']['invalid_measurements_by_field']['probe_loss_percent'],1)
    def test_disabled_failed_zero_attempts_and_bad_counts_do_not_invent_loss(self):
        cases=[{'probe_status':x,'probe_attempts':1,'probe_successes':0} for x in ('disabled','unavailable','parse_error','timeout')]
        cases += [{'probe_status':'ok','probe_attempts':0,'probe_successes':0},{'probe_status':'ok','probe_attempts':1,'probe_successes':2},{'probe_status':'ok','probe_attempts':-1,'probe_successes':0}]
        for case in cases:
            with self.subTest(case=case):
                r=self.process([{'bytes_recv':10,'probe_type':'icmp_rtt',**case}]);self.assertIsNone(r['data'].iloc[0]['probe_loss_percent'])
    def test_probe_types_and_upper_bound_are_preserved_not_mixed(self):
        r=self.process([{'rx_throughput_mbps':8,'probe_type':'tcp_connect','probe_rtt_ms':3,'probe_status':'ok'},
                        {'rx_throughput_mbps':4,'probe_type':'icmp_rtt','probe_rtt_ms':1,'probe_rtt_relation':'lt','probe_status':'ok'}],kind='metrics')
        self.assertEqual(list(r['data']['probe_type']),['tcp_connect','icmp_rtt']);self.assertEqual(r['data'].iloc[1]['probe_rtt_relation'],'lt')
        self.assertTrue(all(v is None for v in r['data']['probe_loss_percent']))
    def test_negative_or_nonfinite_latency_is_masked(self):
        for value in (-1,'NaN','inf'):
            r=self.process([{'bytes_recv':10,'probe_type':'icmp_rtt','probe_rtt_ms':value}]);self.assertIsNone(r['data'].iloc[0]['probe_rtt_ms'])
    def test_capacity_requires_provenance_and_unknown_stays_missing(self):
        r=self.fixture('a_normal.csv');self.assertIsNone(r['data'].iloc[1]['rx_bandwidth_utilization_percent'])
        r=self.fixture('a_normal.csv',config=ProcessingConfig(capacity_mbps=100,capacity_source='user-configured',capacity_scope='link'))
        self.assertAlmostEqual(r['data'].iloc[1]['rx_bandwidth_utilization_percent'],8);self.assertEqual(r['data'].iloc[1]['capacity_source'],'user-configured')
        for config in (ProcessingConfig(capacity_mbps=0),ProcessingConfig(capacity_mbps=100),ProcessingConfig(capacity_mbps=math.nan),ProcessingConfig(capacity_source='guessed')):
            with self.assertRaises(ValidationError):self.fixture('a_normal.csv',config=config)
    def test_invalid_row_capacity_is_not_used_and_utilization_not_clipped(self):
        r=self.process([{'bytes_recv':0,'capacity_mbps':0,'capacity_source':'test','capacity_scope':'link'},{'bytes_recv':1000000,'capacity_mbps':.5,'capacity_source':'test','capacity_scope':'link'}])
        self.assertIsNone(r['data'].iloc[0]['capacity_mbps']);self.assertAlmostEqual(r['data'].iloc[1]['rx_bandwidth_utilization_percent'],1600)
    def test_global_capacity_for_multiple_interfaces_rejected(self):
        with self.assertRaises(ValidationError):self.fixture('g_multiple_scopes.csv',config=ProcessingConfig(capacity_mbps=100,capacity_source='test',capacity_scope='link'))
    def test_conflicting_host_metrics_are_masked_across_interfaces(self):
        r=self.process([{'bytes_recv':0,'cpu_percent':10},{'timestamp_utc':'2026-01-01T00:00:00Z','interface_name':'test1','bytes_recv':0,'cpu_percent':20}])
        self.assertTrue(all(v is None for v in r['data']['cpu_percent']));self.assertEqual(r['quality']['invalid_measurements_by_field']['cpu_percent'],2)
    def test_header_encoding_format_and_limits(self):
        for text in ('','a,b\n','a,a\n1,2\n','x\n1\n','schema_version,session_id\n1.0,a\n','a,b\n"unterminated'):
            path=self.root/'bad.csv';path.write_text(text)
            with self.subTest(text=text),self.assertRaises(ValidationError):process_dataset(path)
        with self.assertRaises(ValidationError):process_dataset(self.root/'missing.csv')
        path=self.rows([{'bytes_recv':1},{'bytes_recv':2}]);path.write_bytes(b'\xef\xbb\xbf'+path.read_bytes());self.assertEqual(process_dataset(path)['quality']['output_rows'],2)
        with self.assertRaises(ValidationError):process_dataset(path,config=ProcessingConfig(max_rows=1))
        with self.assertRaises(ValidationError):process_dataset(path,config=ProcessingConfig(max_file_bytes=10))
        path.write_bytes(b'\xff');
        with self.assertRaises(ValidationError):process_dataset(path)
    def test_malformed_width_is_reported_and_breaks_chain(self):
        path=self.rows([{'bytes_recv':0},{'bytes_recv':1000},{'bytes_recv':2000}]);lines=path.read_text().splitlines();lines[2]+=',extra';path.write_text('\n'.join(lines)+'\n')
        r=process_dataset(path);self.assertEqual(r['quality']['rejected_rows'],1);self.assertIsNone(r['data'].iloc[1]['rx_throughput_mbps'])
    def test_historical_requires_host_scope_and_no_counter_rate_ambiguity(self):
        path=self.rows([{'bytes_recv':0}]);text=path.read_text().replace('host_id,','').replace('test-host,','');path.write_text(text)
        with self.assertRaises(ValidationError):process_dataset(path)
        with self.assertRaises(ValidationError):self.process([{'bytes_recv':0,'rx_throughput_mbps':1}])
        with self.assertRaises(ValidationError):self.process([{'bytes_recv':0}],kind='metrics')
    def test_original_input_unchanged_and_unique_valid_outputs(self):
        path=self.rows([{'bytes_recv':9007199254740993},{'bytes_recv':9007199254740994}]);before=hashlib.sha256(path.read_bytes()).hexdigest()
        a=process_dataset(path);b=process_dataset(path)
        out=self.root/'processed';reports=self.root/'reports';first=export_processed(a,out,reports);second=export_processed(b,out,reports)
        self.assertNotEqual(first['processed_csv'],second['processed_csv']);self.assertEqual(before,hashlib.sha256(path.read_bytes()).hexdigest())
        with open(first['processed_csv'],newline='') as file:reader=csv.DictReader(file);self.assertEqual(tuple(reader.fieldnames),FIELDS);rows=list(reader)
        self.assertEqual(rows[0]['bytes_recv'],'9007199254740993');self.assertEqual(rows[0]['rx_throughput_mbps'],'');self.assertEqual(rows[1]['rx_bytes_delta'],'1')
        text=Path(first['data_quality_json']).read_text();self.assertNotIn('NaN',text);self.assertNotIn('Infinity',text)
        q=json.loads(text);self.assertEqual(q['input_sha256'],before);self.assertEqual(q['dataset_id'],a['quality']['dataset_id'])
    def test_failure_and_collision_do_not_leave_partial_output_pair(self):
        r=self.fixture('a_normal.csv');out=self.root/'output';reports=self.root/'reports'
        actual_link=__import__('os').link;calls=[]
        def fail_second_link(source,target):
            if calls:raise OSError('write failure')
            calls.append(1);return actual_link(source,target)
        with patch('backend.preprocessing.os.link',side_effect=fail_second_link):
            with self.assertRaises(ValidationError):export_processed(r,out,reports)
        self.assertFalse(list(out.iterdir()));self.assertFalse(list(reports.iterdir()))
        first=export_processed(r,out,reports);before=Path(first['processed_csv']).read_bytes()
        with self.assertRaises(ValidationError):export_processed(r,out,reports)
        self.assertEqual(Path(first['processed_csv']).read_bytes(),before)
    def test_public_calculation_helpers_reject_nonpositive_time_and_noninteger_counters(self):
        for seconds in (0,-1,float('nan'),float('inf'),True):
            values,_,_=calculate_derived({'bytes_recv':0},{'bytes_recv':1000},seconds)
            self.assertIsNone(values['rx_throughput_mbps'])
        self.assertEqual(counter_difference(1.0,2),(None,'invalid_counter'))
    def test_supplied_failed_metric_only_rate_is_unavailable(self):
        r=self.process([{'rx_throughput_mbps':8,'network_status':'failed','cpu_percent':20}],kind='metrics')
        self.assertIsNone(r['data'].iloc[0]['rx_throughput_mbps']);self.assertEqual(r['data'].iloc[0]['cpu_percent'],20)
    def test_unavailable_field_status_is_not_read_as_a_zero_measurement(self):
        r=self.process([{'bytes_recv':0,'field_status':'invalid-json','cpu_percent':10}])
        self.assertEqual(r['quality']['status'],'failed');self.assertIn('field_status',r['quality']['invalid_measurements_by_field'])
    def test_historical_schema_cannot_claim_live_provenance(self):
        r=self.process([{'bytes_recv':0,'data_source':'live'}]);self.assertEqual(r['quality']['status'],'failed')

    def test_no_valid_measurement_produces_failed_quality_only(self):
        r=self.process([{'bytes_recv':'NaN'}]);self.assertEqual(r['quality']['status'],'failed')
        paths=export_processed(r,self.root/'out',self.root/'quality');self.assertIsNone(paths['processed_csv']);self.assertEqual(json.loads(Path(paths['data_quality_json']).read_text())['status'],'failed')
    def test_metadata_scope_mismatch_and_invalid_json_are_rejected(self):
        path=self.rows([{'bytes_recv':0}]);meta=self.root/'meta.json';meta.write_text('{bad')
        with self.assertRaises(ValidationError):process_dataset(path,metadata_path=meta)
        meta.write_text(json.dumps({'schema_version':'1.0','session_id':'different','interface_name':'test0','data_source':'synthetic'}))
        with self.assertRaises(ValidationError):process_dataset(path,metadata_path=meta)
    def test_valid_header_with_malformed_quotes_and_wrong_extension(self):
        p=self.rows([{'bytes_recv':10}]);header=p.read_text().splitlines()[0]
        p.write_text(header+'\n"unterminated')
        with self.assertRaisesRegex(ValidationError,'Malformed CSV'):process_dataset(p)
        other=self.root/'wrong.txt';other.write_text(header+'\n')
        with self.assertRaisesRegex(ValidationError,'extension'):process_dataset(other)
    def test_nonstandard_json_and_metadata_status_values_rejected(self):
        path=self.rows([{'bytes_recv':10}]);meta=self.root/'meta.json'
        meta.write_text('{"schema_version":"1.0","collection_status":NaN}')
        with self.assertRaises(ValidationError):process_dataset(path,metadata_path=meta)
        meta.write_text('{"schema_version":"1.0","collection_status":"invented"}')
        with self.assertRaises(ValidationError):process_dataset(path,metadata_path=meta)
    def test_unsafe_output_paths_and_formula_text_are_handled_without_execution(self):
        r=self.process([{'bytes_recv':10,'collection_warning':'=1+1'}]);alias=self.root/'alias';alias.symlink_to(self.root/'real')
        with self.assertRaises(ValueError):export_processed(r,alias,self.root/'reports')
        out=export_processed(r,self.root/'good',self.root/'reports')
        with open(out['processed_csv'],newline='') as file:rows=list(csv.DictReader(file))
        self.assertEqual(rows[0]['collection_warning'],"'=1+1")

    def test_unfinished_metadata_and_disabled_probe_are_not_treated_as_complete(self):
        path=self.rows([{'bytes_recv':0,'probe_type':'icmp_rtt','probe_status':'ok','probe_attempts':1,'probe_successes':1,'probe_rtt_ms':2},
                        {'bytes_recv':1000,'probe_type':'icmp_rtt','probe_status':'ok','probe_attempts':1,'probe_successes':1,'probe_rtt_ms':2}])
        meta=self.root/'meta.json';meta.write_text(json.dumps({'schema_version':'1.0','session_id':'test-session','interface_name':'test0','data_source':'synthetic',
            'finalized':False,'status':'running','collection_status':'collecting','sample_count':2,'interval_seconds':1,'probe':{'enabled':False}}))
        r=process_dataset(path,metadata_path=meta);self.assertEqual(r['quality']['status'],'partial')
        self.assertTrue(all(v is None for v in r['data']['probe_loss_percent']));self.assertTrue(all(v is None for v in r['data']['probe_rtt_ms']))
        self.assertIn('probe_attempts',r['quality']['invalid_measurements_by_field'])
    def test_complete_metadata_row_count_mismatch_is_partial(self):
        path=self.rows([{'bytes_recv':0},{'bytes_recv':1000}]);meta=self.root/'meta.json'
        meta.write_text(json.dumps({'schema_version':'1.0','session_id':'test-session','interface_name':'test0','data_source':'synthetic',
            'finalized':True,'status':'completed','collection_status':'complete','sample_count':100}))
        r=process_dataset(path,metadata_path=meta);self.assertEqual(r['quality']['status'],'partial');self.assertIn('metadata_sample_count_mismatch',r['quality']['warnings'])

    def test_bounded_quality_diagnostics_and_source_provenance(self):
        values=[{'timestamp_utc':'invalid','bytes_recv':i} for i in range(150)]
        r=self.process(values);self.assertEqual(r['quality']['rejected_rows'],150);self.assertEqual(len(r['quality']['row_issues']),100);self.assertEqual(r['quality']['row_issue_details_omitted'],50)
        r=self.process([{'rx_throughput_mbps':8,'data_source':'historical'}],kind='metrics');self.assertEqual(r['quality']['data_sources'],['historical'])
        r=self.fixture('a_normal.csv');self.assertEqual(r['quality']['data_sources'],['synthetic'])

if __name__=='__main__':unittest.main()
