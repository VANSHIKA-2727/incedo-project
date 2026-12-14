"""Independent CSV oracle for published AI numbers; not production analytics.

Requires a source imported without rejected/duplicate rows; otherwise independent
reimplementation of import policy would be needed. Prints no raw category/phone data.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.engine import digest

FIELDS = {'operator': 'operator', 'city': 'city', 'tower': 'tower_id',
          'network': 'network_type', 'reason': 'drop_reason'}


def token(role, value):
    return value if role in ('date', 'hour') else role + '_' + hashlib.sha256((role + '\0' + value).encode()).hexdigest()[:24]


def audit(source, report_path):
    report = json.loads(report_path.read_text())
    assert digest(source) == report['investigation_metadata']['provenance']['source_sha256'], 'Source fingerprint differs'
    claims = [o for f in report['findings'] for o in f['observation']]
    refs = {o['evidence_id'] for o in claims}
    snapshots = report['evidence_snapshots']
    selected = {ref: [] for ref in refs}
    rows = []
    with source.open(newline='', encoding='utf-8-sig') as stream:
        for row in csv.DictReader(stream):
            status = row.get('call_status', 'DROPPED')
            entry = (status, float(row['signal_strength_dbm']), float(row['call_duration_before_drop']))
            rows.append(entry)
            for ref in refs:
                snapshot = snapshots[ref]
                if snapshot.get('dimension') in ('reason', 'hour', 'date', 'reason_network') and status != 'DROPPED':
                    continue
                labels = snapshot.get('identity', {})
                matches = True
                for role, label in labels.items():
                    value = row['timestamp'][:10] if role == 'date' else row['timestamp'][11:13] if role == 'hour' else row[FIELDS[role]]
                    if token(role, value) != label:
                        matches = False
                        break
                if matches:
                    selected[ref].append(entry)
    assert len(rows) == report['investigation_metadata']['accepted_records'], 'Audit requires every source row accepted'
    all_drops = sum(e[0] == 'DROPPED' for e in rows)
    checked = []
    for claim in claims:
        entries = selected[claim['evidence_id']]
        snapshot = snapshots[claim['evidence_id']]
        path = claim['metric_path']
        if path[0] == 'counts':
            statuses = {'observed_dropped': 'DROPPED', 'observed_success': 'SUCCESS', 'observed_failed': 'FAILED'}
            expected = len(entries) if path[1] == 'total_records' else sum(e[0] == statuses[path[1]] for e in entries)
        elif path[0] == 'incident_share':
            expected = 100 * sum(e[0] == 'DROPPED' for e in entries) / all_drops if all_drops else None
        elif path[0] == 'attempt_rates':
            metric = snapshot['attempt_rates'][path[1]]
            statuses = {'success': 'SUCCESS', 'drop': 'DROPPED', 'failure': 'FAILED'}
            expected = 100 * sum(e[0] == statuses[path[1]] for e in entries) / len(entries) if metric['available'] else None
        else:
            key = path[1] if path[0] == 'duration' else path[0]
            status_filter = {'before_drop': 'DROPPED', 'duration_before_drop': 'DROPPED',
                             'successful_call': 'SUCCESS', 'failed_attempt_recorded': 'FAILED'}.get(key)
            values = [e[1] if key in ('signal', 'signal_reported_dbm') else e[2] for e in entries
                      if status_filter is None or e[0] == status_filter]
            operation = path[-2] if path[-1] == 'value' else path[-1]
            expected = (len(values) if operation == 'observations' else None if not values else
                        min(values) if operation == 'minimum' else max(values) if operation == 'maximum' else
                        math.fsum(values) / len(values))
        actual = snapshot
        for key in path:
            actual = actual[key]
        assert actual == claim['value'], 'Published number differs from snapshot'
        assert (expected is None and actual is None) or (expected is not None and actual is not None and
               math.isclose(expected, actual, rel_tol=1e-12, abs_tol=1e-9)), 'Independent source calculation differs'
        checked.append({'dimension': snapshot.get('dimension', 'overall'), 'sample_size': len(entries),
                        'path': path, 'source_value': expected, 'published_value': actual})
    return {'accepted_source_rows': len(rows), 'published_claims_checked': len(claims), 'claims': checked,
            'conclusion': 'Numerical agreement does not establish a causal explanation or a link between separate dimensions.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.input, args.report), indent=2))
