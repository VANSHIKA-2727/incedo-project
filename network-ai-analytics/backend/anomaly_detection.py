"""Explainable threshold and past-only rolling detection over Phase 2 measurements."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
import argparse
import copy
import hashlib
import json
import math
import os
import re
import uuid
from backend import analytics as analytics, preprocessing as prep
from backend.collector import HOST_FIELDS
from backend.monitoring_session import ROOT, safe_directory, exclusive_file

VERSION = 'anomalies-1.0'
METRICS = (*analytics.RATES, *analytics.UTIL, 'probe_rtt_ms', 'probe_loss_percent',
           'cpu_percent', 'memory_percent', 'storage_percent')
RULE_KEYS = {'enabled', 'unit', 'upper_warning', 'upper_critical', 'lower_warning',
             'lower_critical', 'minimum_consecutive', 'minimum_duration_seconds',
             'recovery_observations', 'recovery_margin', 'statistical',
             'minimum_absolute_deviation', 'tail', 'operational_basis'}
LEVELS = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}


def stable_id(prefix, value):
    return prefix + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()[:24]


def number(value, name, low=0, high=None):
    if not analytics.finite(value) or value < low or (high is not None and value > high):
        raise prep.ValidationError('Invalid configuration value: ' + name)


def integer(value, name, low=1, high=10000):
    if type(value) is not int or not low <= value <= high:
        raise prep.ValidationError('Invalid integer configuration: ' + name)


def validate_config(config):
    """Strict schema; typos and unknown settings are rejected rather than ignored."""
    allowed = {'schema_version', 'description', 'max_gap_seconds', 'rolling', 'probe_loss', 'rules', 'max_evidence', 'max_relationships'}
    if not isinstance(config, dict) or set(config) != allowed or config['schema_version'] != 'anomaly-config-1.0':
        raise prep.ValidationError('Expected complete anomaly-config-1.0 configuration')
    if not isinstance(config['description'], str) or len(config['description']) > 500:
        raise prep.ValidationError('Use a short configuration description')
    number(config['max_gap_seconds'], 'max_gap_seconds', .001, 86400)
    integer(config['max_evidence'], 'max_evidence', 1, 100000)
    integer(config['max_relationships'], 'max_relationships', 1, 10000)
    rolling = config['rolling']
    if not isinstance(rolling, dict) or set(rolling) != {'window_observations', 'minimum_observations', 'z_threshold', 'standard_deviation_floor', 'max_age_seconds', 'constant_baseline', 'include_abnormal'}:
        raise prep.ValidationError('Invalid rolling configuration fields')
    integer(rolling['window_observations'], 'window_observations', 2, 1000)
    integer(rolling['minimum_observations'], 'minimum_observations', 2, rolling['window_observations'])
    number(rolling['z_threshold'], 'z_threshold', .01, 100)
    number(rolling['standard_deviation_floor'], 'standard_deviation_floor', 0)
    number(rolling['max_age_seconds'], 'max_age_seconds', .001, 86400)
    if rolling['constant_baseline'] not in ('unavailable', 'absolute_deviation') or type(rolling['include_abnormal']) is not bool:
        raise prep.ValidationError('Invalid baseline policy')
    loss = config['probe_loss']
    if not isinstance(loss, dict) or set(loss) != {'window_seconds', 'minimum_attempts'}:
        raise prep.ValidationError('Invalid probe loss configuration')
    number(loss['window_seconds'], 'loss window_seconds', .001, 3600)
    integer(loss['minimum_attempts'], 'minimum_attempts', 2, 1000000)
    if not isinstance(config['rules'], dict) or not config['rules'] or set(config['rules']) - set(METRICS):
        raise prep.ValidationError('Unsupported or empty detection metric configuration')
    for metric, rule in config['rules'].items():
        if not isinstance(rule, dict) or set(rule) != RULE_KEYS:
            raise prep.ValidationError('Invalid rule fields: ' + metric)
        if type(rule['enabled']) is not bool or type(rule['statistical']) is not bool or rule['unit'] != analytics.UNITS[metric]:
            raise prep.ValidationError('Invalid enabled flag, statistical flag or unit: ' + metric)
        if rule['tail'] not in ('upper', 'lower', 'both'):
            raise prep.ValidationError('Invalid statistical tail')
        for field in ('upper_warning', 'upper_critical', 'lower_warning', 'lower_critical'):
            if rule[field] is not None:
                number(rule[field], field, 0, 100 if rule['unit'] == '%' and metric not in analytics.UTIL else None)
        uw, uc, lw, lc = (rule[k] for k in ('upper_warning', 'upper_critical', 'lower_warning', 'lower_critical'))
        if uc is not None and (uw is None or uc <= uw):
            raise prep.ValidationError('Critical upper threshold must exceed warning')
        if lc is not None and (lw is None or lc >= lw):
            raise prep.ValidationError('Critical lower threshold must be below warning')
        if lw is not None and uw is not None and lw >= uw:
            raise prep.ValidationError('Lower warning must be below upper warning')
        integer(rule['minimum_consecutive'], 'minimum_consecutive', 1, 1000)
        integer(rule['recovery_observations'], 'recovery_observations', 1, 1000)
        number(rule['minimum_duration_seconds'], 'minimum_duration_seconds')
        number(rule['recovery_margin'], 'recovery_margin')
        number(rule['minimum_absolute_deviation'], 'minimum_absolute_deviation', .000000000001)
        if not isinstance(rule['operational_basis'], str) or len(rule['operational_basis']) > 200:
            raise prep.ValidationError('Invalid operational basis label')
        if metric in ('rx_throughput_mbps', 'tx_throughput_mbps') and any(rule[k] is not None for k in ('upper_warning', 'upper_critical', 'lower_warning', 'lower_critical')) and not rule['operational_basis']:
            raise prep.ValidationError('Fixed throughput thresholds require an explicit operational basis')
        if uw is not None and lw is not None and lw + rule['recovery_margin'] >= uw - rule['recovery_margin']:
            raise prep.ValidationError('Recovery margin leaves no recovery band')
    return copy.deepcopy(config)


def bounded_json(path):
    try:return analytics.read_json(path)
    except RecursionError:raise prep.ValidationError('Excessively nested JSON input') from None


def load_config(path=None):
    return validate_config(bounded_json(path or ROOT / 'config/anomaly_thresholds.json'))


def threshold_detection(value, rule):
    """Strict boundaries: a value equal to a threshold does not exceed it."""
    if not rule['enabled'] or not analytics.finite(value):
        return None
    for direction, warning, critical, compare in (
        ('upper', rule['upper_warning'], rule['upper_critical'], lambda a,b: a>b),
        ('lower', rule['lower_warning'], rule['lower_critical'], lambda a,b: a<b),
    ):
        if critical is not None and compare(value, critical):
            return {'method': 'threshold', 'direction': direction, 'level': 'critical', 'threshold': critical}
        if warning is not None and compare(value, warning):
            return {'method': 'threshold', 'direction': direction, 'level': 'warning', 'threshold': warning}
    return None


def rolling_detection(value, previous, rule, settings):
    """Previous is bounded, compatible history; current is never added here."""
    import numpy as np
    info = {'method': 'rolling_z_score', 'availability': 'disabled' if not rule['statistical'] else 'insufficient_baseline',
            'baseline_count': len(previous), 'baseline_mean': None, 'baseline_standard_deviation': None,
            'baseline_time_range': [previous[0]['timestamp_utc'], previous[-1]['timestamp_utc']] if previous else None,
            'baseline_source_row_numbers':[row for point in previous for row in point['input_row_numbers']], 'z_score': None, 'z_threshold': settings['z_threshold'], 'minimum_absolute_deviation': rule['minimum_absolute_deviation']}
    if not rule['statistical'] or len(previous) < settings['minimum_observations']:
        return None, info
    # The detector needs only mean/sample deviation. Computing median and four
    # percentiles for every point/window was most of the rolling-baseline cost.
    values = np.asarray([point['value'] for point in previous],dtype=float)
    with np.errstate(all='ignore'):
        mean=float(np.mean(values))
        sd=float(np.std(values,ddof=1)) if len(values)>1 else None
    mean=mean if analytics.finite(mean) else None
    sd=sd if analytics.finite(sd) else None
    info.update(baseline_mean=mean, baseline_standard_deviation=sd)
    if mean is None or sd is None:
        info['availability'] = 'numerical_limit'; return None, info
    deviation = value - mean
    if not analytics.finite(deviation):
        info['availability'] = 'numerical_limit'; return None, info
    if sd <= settings['standard_deviation_floor']:
        info['availability'] = 'constant_or_near_constant_baseline'
        if settings['constant_baseline'] != 'absolute_deviation':
            return None, info
        exceeds = abs(deviation) >= rule['minimum_absolute_deviation']
        method = 'constant_baseline_absolute_deviation'
    else:
        z = deviation / sd
        if not analytics.finite(z):
            info['availability'] = 'numerical_limit'; return None, info
        info.update(z_score=z, availability='available')
        exceeds = abs(z) > settings['z_threshold'] and abs(deviation) >= rule['minimum_absolute_deviation']
        method = 'rolling_z_score'
    direction = 'upper' if deviation > 0 else 'lower'
    if exceeds and rule['tail'] in ('both', direction):
        return {**info, 'method': method, 'direction': direction, 'level': 'statistical'}, info
    return None, info


def point_from_row(row, metric, common=None):
    value = analytics.valid_value(row, metric)
    stamp = row['_stamp']
    if metric.startswith('probe_') and row.get('probe_timestamp_utc'):
        parsed = prep.parse_timestamp(row['probe_timestamp_utc'])
        if parsed is None:
            value = None
        else:
            stamp = parsed
    result=dict(common) if common is not None else {
        'timestamp_utc':row['_stamp'].isoformat(),'_stamp':row['_stamp'],
        'input_row_numbers':[int(row['input_row_number'])],'interval_seconds':row.get('interval_seconds'),
        'interval_status':row.get('interval_status'),'elapsed_seconds':row.get('elapsed_seconds'),'_row':row}
    if stamp!=row['_stamp']:result.update(timestamp_utc=stamp.isoformat(),_stamp=stamp)
    result.update(value=value,reason=row['metric_status'].get(metric,'missing'))
    return result


def select_series(loaded, config, probe_target_alias=None):
    """Network scope, host deduplication and explicit target/type/capacity isolation."""
    if probe_target_alias is not None and (not isinstance(probe_target_alias, str) or not prep.TOKEN.fullmatch(probe_target_alias)):
        raise prep.ValidationError('Use an opaque probe target alias')
    groups = {}; hosts = defaultdict(dict)
    previous_identity = {}; base_orders = defaultdict(int)
    def append(scope, metric, point):
        key = (tuple(sorted(scope.items())),metric)
        if key not in groups:
            groups[key] = {'scope': scope, 'metric': metric, 'points': []}
        groups[key]['points'].append(point)
    for row in loaded['rows']:
        base = {k: row[k] for k in analytics.SCOPE}
        basekey = tuple(base.values()); order = base_orders[basekey]; base_orders[basekey] += 1
        row = dict(row); row['_base_order'] = order
        common={'timestamp_utc':row['_stamp'].isoformat(),'_stamp':row['_stamp'],
                'input_row_numbers':[int(row['input_row_number'])],'interval_seconds':row.get('interval_seconds'),
                'interval_status':row.get('interval_status'),'elapsed_seconds':row.get('elapsed_seconds'),'_row':row}
        for metric in config['rules']:
            if metric in HOST_FIELDS:
                continue
            scope = dict(base)
            compatible = True
            if metric.startswith('probe_'):
                scope.update(measurement_type=row.get('probe_type') or 'unavailable',
                             probe_target=probe_target_alias or ('associated_session_target' if loaded.get('metadata') and loaded['metadata'].get('probe', {}).get('enabled') else 'unknown_target_not_asserted'))
                compatible = not scope['probe_target'].startswith('unknown_target_')
                # Type-specific demonstration thresholds apply only to ICMP RTT/loss.
                compatible = compatible and scope['measurement_type'] == 'icmp_rtt'
            if metric in analytics.UTIL:
                scope.update(capacity_mbps=row.get('capacity_mbps'), capacity_source=row.get('capacity_source'), capacity_scope=row.get('capacity_scope'))
                compatible = bool(row.get('capacity_mbps') and row.get('capacity_source') and row.get('capacity_scope') in ('link', 'internet'))
            point = point_from_row(row, metric,common)
            if not compatible:
                point.update(value=None, reason='capacity_or_probe_scope_unavailable')
            # Returning to an old target/type/capacity must not bridge intervening scopes.
            identity = tuple(sorted(scope.items()))
            prev = previous_identity.get((basekey, metric))
            point['_scope_break'] = prev is not None and prev != identity
            previous_identity[(basekey, metric)] = identity
            append(scope, metric, point)
        hostkey = tuple(row[k] for k in analytics.SCOPE[:3])
        sample = row.get('host_sample_id') or row['timestamp_utc']
        if sample not in hosts[hostkey]:
            hosts[hostkey][sample] = dict(row)
            hosts[hostkey][sample]['metric_status'] = dict(row['metric_status'])
        else:
            owner = hosts[hostkey][sample]
            for metric in HOST_FIELDS:
                a, b = analytics.valid_value(owner, metric), analytics.valid_value(row, metric)
                if a is None and b is not None and owner['metric_status'].get(metric) == 'duplicate_host_sample':
                    owner[metric] = b; owner['metric_status'][metric] = 'ok'
                elif a is not None and b is not None and a != b:
                    owner[metric] = None; owner['metric_status'][metric] = 'conflicting_host_sample'
    for key, samples in hosts.items():
        scope = dict(zip(analytics.SCOPE[:3], key)); scope['scope_type'] = 'host'
        for metric in config['rules']:
            if metric in HOST_FIELDS:
                for row in samples.values():
                    append(scope, metric, point_from_row(row, metric))
    return list(groups.values())


def continuity(previous, point, max_gap):
    if previous is None or point.get('_scope_break'):
        return False
    if previous['value'] is None or point['value'] is None:
        return False
    # Prefer actual monotonic time; probe timestamp still has to advance.
    start = prep.parse_timestamp(point.get('window_start_utc','')) or point['_stamp']
    wall = (start - previous['_stamp']).total_seconds()
    if wall <= 0:
        return False
    a, b = previous.get('elapsed_seconds'), point.get('window_start_elapsed',point.get('elapsed_seconds'))
    dt = b-a if analytics.finite(a) and analytics.finite(b) else wall
    return 0 < dt <= max_gap and point.get('interval_status') not in ('sampling_gap', 'nonpositive_interval', 'invalid_elapsed_time', 'out_of_order_timestamp', 'invalid_sample_order', 'first_sample')


def loss_windows(points, config):
    """Nonoverlapping count windows, flushed on gaps or failures; no percentage means."""
    output = []; pending = []; previous = None
    def flush():
        if not pending:
            return
        attempts = sum(p['_row']['probe_attempts'] for p in pending)
        successes = sum(p['_row']['probe_successes'] for p in pending)
        last = dict(pending[-1]); last['_row'] = pending[-1]['_row']
        last.update(value=(attempts-successes)/attempts*100 if attempts >= config['probe_loss']['minimum_attempts'] else None,
                    reason='count_window' if attempts >= config['probe_loss']['minimum_attempts'] else 'insufficient_probe_attempts',
                    attempts=attempts, successes=successes, unanswered=attempts-successes,
                    window_start_utc=pending[0]['timestamp_utc'], window_start_elapsed=pending[0].get('elapsed_seconds'), interval_seconds=None,
                    input_row_numbers=[n for p in pending for n in p['input_row_numbers']],
                    elapsed_seconds=pending[-1].get('elapsed_seconds'))
        output.append(last); pending.clear()
    for point in points:
        row = point['_row']; attempts, successes = row.get('probe_attempts'), row.get('probe_successes')
        known = point['value'] is not None and row.get('probe_loss_basis') == 'counts' and type(attempts) is int and type(successes) is int and 0 <= successes <= attempts and attempts > 0
        continuous = continuity(previous, point, config['max_gap_seconds'])
        if pending and not continuous:
            flush()
        if not known:
            flush(); excluded = dict(point); excluded.update(value=None, reason='probe_counts_unavailable' if point['value'] is not None else point['reason']); output.append(excluded); previous = None; continue
        if pending and (point['_stamp'] - pending[0]['_stamp']).total_seconds() >= config['probe_loss']['window_seconds']:
            flush()
        pending.append(point); previous = point
    flush()
    return output


def severity_classification(detections, sustained, critical_persistence=False):
    threshold = [d for d in detections if d['method'] == 'threshold']
    critical = any(d['level'] == 'critical' for d in threshold)
    if critical:
        return ('critical' if sustained and critical_persistence else 'high', 'Configured critical threshold exceeded with required critical-level persistence' if sustained and critical_persistence else 'Configured critical threshold exceeded, but critical-level persistence requirement not met')
    if threshold:
        return ('high' if sustained else 'medium', 'Configured warning threshold exceeded' + (' with required persistence' if sustained else ' in observed point(s)'))
    return ('medium' if sustained else 'low', 'Past-only statistical deviation' + (' with required persistence' if sustained else '; no critical or business-impact claim'))


def sustained_anomaly(count, duration, rule):
    return count >= rule['minimum_consecutive'] and duration >= rule['minimum_duration_seconds']


def recovery_supported(value, rule):
    margin = rule['recovery_margin']
    return (rule['upper_warning'] is None or value <= rule['upper_warning'] - margin) and (rule['lower_warning'] is None or value >= rule['lower_warning'] + margin)


def group_events(evaluations, series, rule, config):
    """Merge matching direction/method points. Missing data closes continuity, not recovery."""
    events = []; active = None; previous = None
    def finish(status):
        nonlocal active
        if active is None:
            return
        active['status'] = status
        active['sustained'] = sustained_anomaly(active['abnormal_observations'], active['observed_abnormal_duration_seconds'], rule)
        active['classification'] = 'sustained_anomaly' if active['sustained'] else 'point_anomaly'
        active['severity'], active['severity_reason'] = severity_classification(active['_detections'], active['sustained'], active['critical_persistence_met'])
        active['detection_methods'] = sorted({d['method'] for d in active['_detections']})
        active.pop('_detections'); active.pop('_recovery'); active.pop('_last_abnormal'); active.pop('_critical_run'); active.pop('_critical_duration')
        events.append(active); active = None
    for evaluation in evaluations:
        point = evaluation['point']; detections = evaluation['detections']; is_valid = point['value'] is not None
        linked = continuity(previous, point, config['max_gap_seconds'])
        if active is not None and (not linked or not is_valid):
            finish('continuity_unknown')
        if not is_valid:
            previous = point; continue
        if detections:
            direction = detections[0]['direction']
            if active is not None and (active['direction'] != direction or active['_recovery']):
                finish('continuity_unknown')
            if active is None:
                event_id = stable_id('event_', [series['scope'], series['metric'], point['input_row_numbers'], direction])
                active = {'event_id': event_id, 'scope': series['scope'], 'metric': series['metric'], 'unit': analytics.UNITS[series['metric']],
                          'category': 'unusual_traffic_behaviour' if 'throughput' in series['metric'] else 'host_resource_observation' if series['metric'] in HOST_FIELDS else 'interface_event_activity' if 'errors_' in series['metric'] or 'drops_' in series['metric'] else 'probe_observation' if series['metric'].startswith('probe_') else 'capacity_utilization',
                          'direction': direction, 'start_timestamp_utc': point.get('window_start_utc',point['timestamp_utc']), 'last_abnormal_timestamp_utc': point['timestamp_utc'],
                          'recovery_timestamp_utc': None, 'observed_abnormal_duration_seconds': 0., 'abnormal_observations': 0,
                          'minimum_observed_value': point['value'], 'maximum_observed_value': point['value'], 'evidence_ids': [],
                          'unknown_duration_excluded': True, 'critical_persistence_met':False, '_critical_run':0, '_critical_duration':0., '_detections': [], '_recovery': 0, '_last_abnormal': None}
            duration=0.
            if active['_last_abnormal'] is not None:
                last = active['_last_abnormal']; a,b = last.get('elapsed_seconds'), point.get('elapsed_seconds')
                duration = b-a if analytics.finite(a) and analytics.finite(b) else (point['_stamp']-last['_stamp']).total_seconds()
                active['observed_abnormal_duration_seconds'] += duration
            if any(d['method']=='threshold' and d['level']=='critical' for d in detections):
                if active['_critical_run']:active['_critical_duration']+=duration
                active['_critical_run']+=1
                if sustained_anomaly(active['_critical_run'],active['_critical_duration'],rule):active['critical_persistence_met']=True
            else:
                active['_critical_run']=0;active['_critical_duration']=0.
            active['_last_abnormal'] = point
            active['abnormal_observations'] += 1
            active['last_abnormal_timestamp_utc'] = point['timestamp_utc']
            active['minimum_observed_value'] = min(active['minimum_observed_value'], point['value'])
            active['maximum_observed_value'] = max(active['maximum_observed_value'], point['value'])
            active['_detections'].extend(detections)
            active['evidence_ids'].append(evaluation['evidence_id'])
            evaluation['event_id'] = active['event_id']
        elif active is not None:
            # A valid non-anomalous measurement in the recovery band is required.
            active['_recovery'] = active['_recovery'] + 1 if recovery_supported(point['value'], rule) else 0
            if active['_recovery'] >= rule['recovery_observations']:
                active['recovery_timestamp_utc'] = point['timestamp_utc']; finish('recovered')
        previous = point
    finish('ongoing_at_end_of_observation' if active and active['_recovery'] == 0 else 'continuity_unknown')
    return events


def evaluate_series(series, rule, config):
    points = loss_windows(series['points'], config) if series['metric'] == 'probe_loss_percent' else series['points']
    history = deque(maxlen=config['rolling']['window_observations']); previous = None; evaluations = []
    coverage = Counter(); excluded = Counter(); baseline = Counter()
    for point in points:
        coverage['total_observations'] += 1
        if point['value'] is None:
            excluded[point['reason']] += 1; history.clear(); previous = point
            evaluations.append({'point': point, 'detections': []}); continue
        coverage['valid_observations'] += 1
        if not rule['enabled']:
            evaluations.append({'point': point, 'detections': []}); previous = point; continue
        if not continuity(previous, point, config['max_gap_seconds']):
            history.clear()
        while history:
            start_elapsed,end_elapsed=history[0].get('elapsed_seconds'),point.get('elapsed_seconds')
            age=end_elapsed-start_elapsed if analytics.finite(start_elapsed) and analytics.finite(end_elapsed) else (point['_stamp']-history[0]['_stamp']).total_seconds()
            if age<=config['rolling']['max_age_seconds']:break
            history.popleft()
        threshold = threshold_detection(point['value'], rule)
        statistical, info = rolling_detection(point['value'], list(history), rule, config['rolling'])
        baseline[info['availability']] += 1
        detections = [d for d in (threshold, statistical) if d is not None]
        # An unusual point can only have one direction; contradictory low-level rules are rejected by config ordering.
        if len({d['direction'] for d in detections}) > 1:
            # Preserve separate threshold and baseline evidence; threshold chooses the event direction.
            info['opposing_statistical_detection'] = statistical
            detections = [threshold]
        evidence_id = stable_id('ae_', [series['scope'], series['metric'], point['input_row_numbers']])
        evaluations.append({'point': point, 'detections': detections, 'baseline': info, 'evidence_id': evidence_id})
        coverage['threshold_evaluated'] += int(any(rule[k] is not None for k in ('upper_warning','upper_critical','lower_warning','lower_critical')))
        coverage['statistical_evaluated'] += int(info['availability'] == 'available' or (info['availability']=='constant_or_near_constant_baseline' and config['rolling']['constant_baseline']=='absolute_deviation'))
        if not detections or config['rolling']['include_abnormal']:
            history.append(point)
        previous = point
    events = group_events(evaluations, series, rule, config) if rule['enabled'] else []
    coverage = {key:coverage[key] for key in ('total_observations','valid_observations','threshold_evaluated','statistical_evaluated')}
    coverage.update(excluded_observations=sum(excluded.values()), exclusion_reasons=dict(excluded), baseline_availability=dict(baseline),
                    threshold_enabled=rule['enabled'] and any(rule[k] is not None for k in ('upper_warning','upper_critical','lower_warning','lower_critical')),
                    statistical_enabled=rule['enabled'] and rule['statistical'], input_rows=len(series['points']),valid_input_observations=sum(p['value'] is not None for p in series['points']), evaluation_points=len(points))
    coverage['valid_observation_percent'] = coverage['valid_observations']/coverage['total_observations']*100 if coverage['total_observations'] else None
    coverage['availability'] = 'disabled' if not rule['enabled'] else 'insufficient_data' if not coverage.get('valid_observations') and coverage['valid_input_observations'] else 'unavailable' if not coverage.get('valid_observations') else 'insufficient_data' if not coverage.get('threshold_evaluated') and not coverage.get('statistical_evaluated') else 'partially_available' if coverage['excluded_observations'] or baseline.get('insufficient_baseline') else 'available'
    return {'scope': series['scope'], 'metric': series['metric'], 'coverage': coverage, 'events': events, 'evaluations': evaluations}


def validate_analytics(report, loaded):
    if report.get('schema_version') != 'analytics-1.0' or any(report.get(k) != loaded[k] for k in ('dataset_id','processing_id','processed_sha256')) or report.get('input_measurement_count') != len(loaded['rows']):
        raise prep.ValidationError('Analytics report does not match processed dataset')
    if not re.fullmatch('[a-f0-9]{32}',str(report.get('analytics_id',''))):
        raise prep.ValidationError('Invalid analytics identifier')
    scopes = {tuple(row[k] for k in analytics.SCOPE) for row in loaded['rows']}
    try:
        reported = {tuple(s['scope'][k] for k in analytics.SCOPE) for s in report['network_analytics']}
        if reported != scopes:
            raise ValueError()
        host_scopes={tuple(row[k] for k in analytics.SCOPE[:3]) for row in loaded['rows']}
        if {tuple(s['scope'][k] for k in analytics.SCOPE[:3]) for s in report['host_analytics']}!=host_scopes:raise ValueError()
        ids = set()
        for evidence in report['evidence']:
            ident = evidence['evidence_id']
            if not re.fullmatch('ev_[a-f0-9]{20}', ident) or ident in ids or evidence.get('dataset_id') != loaded['dataset_id'] or evidence.get('processing_id') != loaded['processing_id'] or evidence.get('source_reference',{}).get('processed_sha256') != loaded['processed_sha256']:
                raise ValueError()
            escope=evidence.get('scope',{})
            if tuple(escope.get(k) for k in analytics.SCOPE[:3]) not in host_scopes:raise ValueError()
            if 'interface_name' in escope and tuple(escope.get(k) for k in analytics.SCOPE) not in scopes:raise ValueError()
            ids.add(ident)
    except (KeyError,TypeError,ValueError):
        raise prep.ValidationError('Invalid analytics scope or evidence association') from None
    return report


def analytical_references(report, scope, metric):
    refs = []
    for e in report['evidence']:
        escope = e.get('scope',{})
        keys = analytics.SCOPE[:3] if scope.get('scope_type') == 'host' else analytics.SCOPE
        if not all(escope.get(k) == scope.get(k) for k in keys):
            continue
        if e.get('metric') == metric or (metric in HOST_FIELDS and e.get('value_reference','').startswith('/host_analytics/')) or (metric.startswith('probe_') and e.get('statistic_type')=='probes') or (metric in analytics.UTIL and e.get('statistic_type')=='capacities'):
            refs.append(e['evidence_id'])
    return refs


def related_observations(events, report, limit):
    """Overlap only, never a causal inference. Bounded sweep rather than all pairs."""
    output = []; active = defaultdict(lambda: defaultdict(list)); comparisons=0
    allowed_pairs={frozenset(pair) for pair in analytics.PAIRS}
    for event in sorted(events,key=lambda e:(e['start_timestamp_utc'],e['event_id'])):
        start = prep.parse_timestamp(event['start_timestamp_utc'])
        bucket=active[tuple(event['scope'].get(k) for k in analytics.SCOPE[:3])]
        candidates=[]
        for metric in list(bucket):
            bucket[metric]=[e for e in bucket[metric] if prep.parse_timestamp(e['last_abnormal_timestamp_utc'])>=start]
            if frozenset((metric,event['metric'])) in allowed_pairs:candidates.extend(bucket[metric])
        for other in candidates:
            comparisons+=1
            if comparisons>max(1000,limit*100):return output,True
            a,b = event['scope'],other['scope']
            if event['metric']==other['metric'] or any(a.get(k)!=b.get(k) for k in analytics.SCOPE[:3]):
                continue
            if a.get('interface_name') and b.get('interface_name') and a['interface_name']!=b['interface_name']:
                continue
            if a.get('probe_target') and b.get('probe_target') and (a['probe_target']!=b['probe_target'] or a.get('measurement_type')!=b.get('measurement_type')):
                continue
            correlations=[];correlation_refs=[]
            for s in report['network_analytics']:
                if all(s['scope'].get(k)==a.get(k) for k in analytics.SCOPE[:3]) and (not a.get('interface_name') or s['scope'].get('interface_name')==a['interface_name']) and (not b.get('interface_name') or s['scope'].get('interface_name')==b['interface_name']):
                    for c in s.get('correlations',[]):
                        if set(c['metrics'])=={event['metric'],other['metric']}:
                            correlations.append(c)
                            correlation_refs.extend(e['evidence_id'] for e in report.get('evidence',[]) if e.get('statistic_type')=='correlations' and e.get('scope')==s['scope'])
                    for probe in s.get('probes',[]):
                        probe_event=event if event['scope'].get('probe_target') else other if other['scope'].get('probe_target') else None
                        if probe_event and probe.get('target_scope')==probe_event['scope'].get('probe_target') and probe.get('measurement_type')==probe_event['scope'].get('measurement_type'):
                            for c in probe.get('correlations',[]):
                                if set(c['metrics'])=={event['metric'],other['metric']}:
                                    correlations.append(c)
                                    correlation_refs.extend(e['evidence_id'] for e in report.get('evidence',[]) if e.get('statistic_type')=='probes' and e.get('scope')==s['scope'])
            output.append({'event_ids':sorted([event['event_id'],other['event_id']]), 'overlap_start_utc':event['start_timestamp_utc'],
                           'overlap_end_utc':min(event['last_abnormal_timestamp_utc'],other['last_abnormal_timestamp_utc']),
                           'observed_value_ranges':{e['event_id']:[e['minimum_observed_value'],e['maximum_observed_value']] for e in (event,other)},
                           'analytical_correlations':correlations, 'analytics_evidence_ids':sorted(set(correlation_refs)), 'limitation':'Compatible temporal overlap only; correlation and overlap do not establish causation.'})
            if len(output)>=limit:
                return output, True
        bucket[event['metric']].append(event)
    return output, False


def detect_anomalies(path, quality_report=None, metadata_path=None, analytics_report=None, config=None, probe_target_alias=None):
    config = load_config() if config is None else validate_config(config)
    try:loaded = analytics.load_processed(path,quality_report,metadata_path)
    except RecursionError:raise prep.ValidationError('Excessively nested processed metadata') from None
    if analytics_report:
        analytical = validate_analytics(bounded_json(analytics_report), loaded)
    else:
        analytical = analytics.analyze_dataset(path,quality_report,metadata_path,analytics.AnalyticsConfig(probe_target_alias=probe_target_alias))
        validate_analytics(analytical,loaded)
    series = select_series(loaded,config,probe_target_alias)
    report = {'schema_version':VERSION,'detection_id':uuid.uuid4().hex,'dataset_id':loaded['dataset_id'],
              'processing_id':loaded['processing_id'],'analytics_id':analytical['analytics_id'],
              'processed_sha256':loaded['processed_sha256'],'generated_timestamp_utc':datetime.now(timezone.utc).isoformat(),
              'monitoring_scopes':analytical['quality'].get('scopes',[]) if analytical.get('quality') else [dict(zip(analytics.SCOPE,k)) for k in sorted({tuple(row[x] for x in analytics.SCOPE) for row in loaded['rows']})], 'data_sources':sorted({row['data_source'] for row in loaded['rows']}),'configuration':config,
              'probe_target_assertion':probe_target_alias,'detection_coverage':[],'events':[],'evidence':[],
              'data_quality':{k:loaded['quality'].get(k) for k in ('schema_version','status','dataset_id','processing_id','total_input_rows','output_rows','rejected_rows','invalid_timestamps','duplicate_timestamp_rows','sampling_gaps','counter_discontinuities_by_counter','invalid_measurements_by_field','missing_measurements_by_field','unsupported_metrics','warnings','source_collection_status','source_session_status','source_finalized','source_session_duration_seconds','monitoring_scope')} if loaded['quality'] else None,'limitations':['Demonstration policies are not universal SLAs or real-world accuracy guarantees.',
              'No detected anomalies means only none within evaluated measurements and configured rules; unavailable coverage is not healthy performance.',
              'Statistical baselines exclude current/future observations, reset on invalid continuity and omit detected abnormal points by default.',
              'No external probes, AI interpretation, root causes, business impact or remediation are generated.',
              'Instantaneous persistence duration measures time between consecutive abnormal observations, not proven continuous service downtime.']}
    for item in series:
        result = evaluate_series(item, config['rules'][item['metric']], config)
        report['detection_coverage'].append({k:result[k] for k in ('scope','metric','coverage')})
        refs = analytical_references(analytical,item['scope'],item['metric'])
        report['events'].extend(result['events'])
        for ev in result['evaluations']:
            if not ev['detections']:
                continue
            if len(report['evidence'])>=config['max_evidence']:
                raise prep.ValidationError('Anomaly evidence limit exceeded; reduce the input or enabled rules')
            point = ev['point']
            report['evidence'].append({'evidence_id':ev['evidence_id'],'event_id':ev['event_id'],'dataset_id':loaded['dataset_id'],
                'processing_id':loaded['processing_id'],'scope':item['scope'],'metric':item['metric'],'unit':analytics.UNITS[item['metric']],
                'timestamp_utc':point['timestamp_utc'],'observed_value':point['value'],'interval_seconds':point.get('interval_seconds'),'supporting_counter_deltas':{delta:point['_row'].get(delta) for counter,(delta,rate,factor) in prep.DERIVATION.items() if rate==item['metric']},
                'probe_window_start_utc':point.get('window_start_utc'),'probe_attempts':point.get('attempts'),
                'probe_responses':point.get('successes'),'detections':ev['detections'],'baseline':ev.get('baseline'),
                'source_reference':{'processed_sha256':loaded['processed_sha256'],'input_row_numbers':point['input_row_numbers']},
                'analytics_evidence_ids':refs,'coverage_reference':len(report['detection_coverage'])-1,
                'limitations':['Association/outlier evidence is not proof of cause, outage or affected users.']})
    report['related_observations'],truncated = related_observations(report['events'],analytical,config['max_relationships'])
    if truncated:report['limitations'].append('Related-observation output reached its configured cap; the event and evidence lists are complete.')
    event_index={e['event_id']:e for e in report['events']}
    for evidence in report['evidence']:
        event=event_index[evidence['event_id']];evidence['severity']=event['severity'];evidence['severity_reason']=event['severity_reason'];evidence['abnormal_observation_count']=event['abnormal_observations']
    summary={'total_events':len(report['events']),'by_severity':dict(Counter(e['severity'] for e in report['events'])),
             'by_category':dict(Counter(e['category'] for e in report['events'])),
             'point_anomalies':sum(not e['sustained'] for e in report['events']),'sustained_anomalies':sum(e['sustained'] for e in report['events']),
             'by_status':dict(Counter(e['status'] for e in report['events']))}
    report['summary']=summary
    report['detection_methods_used']={'threshold_evaluations':sum(c['coverage']['threshold_evaluated'] for c in report['detection_coverage']),'statistical_evaluations':sum(c['coverage']['statistical_evaluated'] for c in report['detection_coverage'])}
    evaluated=sum(c['coverage'].get('threshold_evaluated',0)+c['coverage'].get('statistical_evaluated',0) for c in report['detection_coverage'])
    incomplete=any(c['coverage']['availability'] not in ('available','disabled') for c in report['detection_coverage'])
    valid_enabled=sum(max(c['coverage']['valid_observations'],c['coverage']['valid_input_observations']) for c in report['detection_coverage'] if c['coverage']['availability']!='disabled')
    report['status']=('partial' if valid_enabled else 'failed') if not evaluated else 'partial' if loaded['quality'] and loaded['quality'].get('status')=='partial' else 'completed_with_limitations' if incomplete or not loaded['quality'] or truncated else 'completed'
    report['conclusion']='No anomalies detected within evaluated measurements and configured rules.' if not report['events'] and evaluated else 'Insufficient detection coverage; no network health conclusion.' if not evaluated else 'Observed configured or statistical deviations; see events and coverage limitations.'
    return report


def evaluate_observation_labels(expected, predicted, eligible):
    """Evaluate independently labeled observations, not grouped events or live health."""
    expected, predicted, eligible = set(expected), set(predicted), set(eligible)
    if not expected <= eligible or not predicted <= eligible:
        raise prep.ValidationError('Evaluation labels must belong to the eligible observation universe')
    tp, fp, fn = len(expected & predicted), len(predicted - expected), len(expected - predicted)
    tn = len(eligible - (expected | predicted))
    precision = tp/(tp+fp) if tp+fp else None
    recall = tp/(tp+fn) if tp+fn else None
    return {'true_positive':tp,'false_positive':fp,'true_negative':tn,'false_negative':fn,
            'precision':precision,'recall':recall,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
            'evaluation_unit':'independently labeled eligible observations, not grouped events'}


def export_anomalies(report, output_dir=None):
    directory=safe_directory(output_dir or ROOT/'reports');ident=report.get('detection_id','')
    if not re.fullmatch('[a-f0-9]{32}',ident):raise prep.ValidationError('Invalid anomaly run identifier')
    target=directory/f'anomalies_{ident}.json';temp=directory/('.anomalies_'+uuid.uuid4().hex+'.tmp')
    try:
        with exclusive_file(temp) as stream:
            json.dump(report,stream,indent=2,allow_nan=False);stream.write('\n')
        if temp.stat().st_size>50*1024*1024:raise prep.ValidationError('Anomaly report exceeds 50 MiB limit')
        os.link(temp,target)
    except (OSError,ValueError,TypeError):raise prep.ValidationError('Anomaly output failed; existing reports preserved') from None
    finally:temp.unlink(missing_ok=True)
    return str(target)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',required=True);parser.add_argument('--quality-report');parser.add_argument('--metadata')
    parser.add_argument('--analytics-report');parser.add_argument('--config');parser.add_argument('--probe-target-alias');parser.add_argument('--output-dir')
    args=parser.parse_args(argv)
    try:
        report=detect_anomalies(args.input,args.quality_report,args.metadata,args.analytics_report,load_config(args.config),args.probe_target_alias)
        output=export_anomalies(report,args.output_dir)
        print('Dataset:',report['dataset_id'],'| status:',report['status'])
        print('Evaluated series:',len(report['detection_coverage']),'| events:',report['summary']['total_events'],'| sustained:',report['summary']['sustained_anomalies'])
        print('Severity:',report['summary']['by_severity']);print(report['conclusion'])
        for c in report['detection_coverage']:
            print(c['metric'],c['scope'].get('interface_name','host'),':',c['coverage']['availability'],'| threshold checks:',c['coverage'].get('threshold_evaluated',0),'| statistical checks:',c['coverage'].get('statistical_evaluated',0))
        print('Anomaly JSON:',output)
        return 2 if report['status']=='failed' else 0
    except (prep.ValidationError,OSError,ValueError) as error:
        print('Detection rejected:',str(error) if isinstance(error,prep.ValidationError) else 'Input/output unavailable');return 2

if __name__=='__main__':raise SystemExit(main())
