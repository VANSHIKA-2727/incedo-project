"""Independent standard-library oracle for the original dropped-event CSV.
No dataset upload. Reads the source, not C-derived reference statistics.
Run: python3 tests/reference_analytics.py data/dropped_call_records.csv build/analytics_full.tsv
"""
import collections
import csv
import datetime
import math
import re
import sys


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def close(actual, expected):
    check(actual != '-', 'Unavailable value where reference expects an observation')
    check(math.isclose(float(actual), expected, rel_tol=1e-10, abs_tol=1e-9),
          f'Numeric mismatch: {actual} vs {expected}')


def run(source, output):
    dims = ['operator', 'city', 'tower', 'network', 'reason', 'hour', 'date',
            'operator_city', 'operator_network', 'tower_network', 'reason_network']
    groups = {name: collections.defaultdict(list) for name in dims}
    accepted, ids, phones = [], set(), set()
    with open(source, newline='', encoding='utf-8-sig') as file:
        reader = csv.DictReader(file)
        required = ['drop_id','timestamp','operator','calling_number','called_number',
                    'tower_id','city','call_duration_before_drop','drop_reason',
                    'signal_strength_dbm','network_type']
        check(set(required) <= set(reader.fieldnames), 'Missing required columns')
        capacities = [64,19,32,32,32,64,128,None,64,None,16]
        for row in reader:
            # Independently establish that the entire original set is accepted.
            # A discrepancy must fail, rather than silently changing the oracle set.
            check(None not in row, 'Unexpected source field count')
            check(all(row[k] and row[k].strip() for k in required), 'Missing value')
            for k, limit in zip(required, capacities):
                if limit:
                    check(len(row[k].encode()) <= limit, 'Source exceeds fixed capacity')
            check(re.fullmatch(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', row['timestamp']), 'Timestamp syntax')
            stamp = datetime.datetime.strptime(row['timestamp'], '%Y-%m-%d %H:%M:%S')
            check(stamp.second <= 59, 'Leap second')
            check(row['drop_id'] not in ids, 'Duplicate source ID')
            ids.add(row['drop_id'])
            duration, signal = float(row['call_duration_before_drop']), float(row['signal_strength_dbm'])
            check(math.isfinite(duration) and duration >= 0 and math.isfinite(signal), 'Invalid numeric source')
            check(row['operator'] in {'MTN','Airtel','Glo','9mobile'}, 'Source category warning')
            check(row['network_type'] in {'2G','3G','4G','5G'}, 'Source category warning')
            check(row['drop_reason'] in {'weak_signal','network_congestion','tower_overload',
                  'equipment_failure','interference','handover_failure'}, 'Source reason warning')
            check(duration <= 86400 and -150 <= signal <= 0, 'Source range warning')
            observation = (duration, signal, row['timestamp'])
            accepted.append(observation)
            phones.update([row['calling_number'],row['called_number']])
            op, city, tower, net, reason = (row[k] for k in ['operator','city','tower_id','network_type','drop_reason'])
            keys = [(op,), (city,), (tower,op,city), (net,), (reason,),
                    (row['timestamp'][11:13],), (row['timestamp'][:10],),
                    (op,city), (op,net), (tower,op,city,net), (reason,net)]
            for name, key in zip(dims, keys):
                groups[name][key].append(observation)
    count = len(accepted)
    ordered = {name: sorted(g, key=lambda key: (-len(g[key]),key)) for name,g in groups.items()}
    seen = collections.Counter()
    metadata = collections.Counter()
    dimensions = set()
    with open(output, newline='', encoding='utf-8') as file:
        for fields in csv.reader(file, delimiter='\t'):
            check(not (set(fields) & phones), 'Phone data exposed in inspection output')
            tag = fields[0]
            metadata[tag] += 1
            if tag == 'P': check(list(map(int,fields[1:])) == [count,count,0,0,0,0,0,0,0], 'Import counters')
            elif tag == 'S': check(list(map(int,fields[1:])) == [count,0,count,0,0,0], 'Summary counts')
            elif tag == 'R': check(fields[1:] == ['-','-','-'], 'Original attempt rates must be unavailable')
            elif tag == 'M':
                column = 0 if fields[1] == 'duration_before_drop' else 1
                values = [r[column] for r in accepted]
                check(int(fields[2]) == count, 'Metric observation count')
                close(fields[3],min(values));close(fields[4],max(values));close(fields[5],math.fsum(values)/count)
            elif tag == 'X':
                check(fields[1] == min(r[2] for r in accepted), 'Earliest timestamp')
                check(fields[2] == max(r[2] for r in accepted), 'Latest timestamp')
                check(fields[3] == ordered['hour'][0][0] and fields[4] == ordered['date'][0][0], 'Peak/tie rule')
            elif tag == 'D':
                name = fields[1]
                dimensions.add(name)
                check(list(map(int,fields[2:])) == [len(groups[name]),count,count], 'Dimension totals')
            elif tag == 'G':
                name = fields[1]
                key = ordered[name][seen[name]]
                check(fields[2:6] == list(key) + ['']*(4-len(key)), 'Group identity/ranking')
                observations = groups[name][key]
                n = len(observations)
                check(list(map(int,fields[6:10])) == [n,0,n,0], 'Group status counts')
                close(fields[10],100*n/count)
                close(fields[11],math.fsum(r[0] for r in observations)/n)
                close(fields[12],math.fsum(r[1] for r in observations)/n)
                check(fields[13] == '-', 'Grouped attempted-call rate')
                close(fields[14],min(r[0] for r in observations));close(fields[15],max(r[0] for r in observations))
                close(fields[16],min(r[1] for r in observations));close(fields[17],max(r[1] for r in observations))
                check(list(map(int,fields[18:20])) == [n,n], 'Group observations')
                check(fields[20:22] == ['-','-'], 'Grouped success/failure rates')
                seen[name] += 1
    check(all(metadata[tag] == 1 for tag in ['P','S','R','X']), 'Missing/duplicate summary metadata')
    check(metadata['M'] == 2 and dimensions == set(dims) and metadata['D'] == len(dims), 'Missing dimensions/metrics')
    for name in dims:
        check(seen[name] == len(groups[name]), f'Missing groups: {name}; run inspector with --all')
    print(f'PASS: independent Python reference: {count} accepted source records, '
          f'{sum(seen.values())} groups across {len(dims)} dimensions; counts, ranking, '
          'shares, means, ranges, temporal peaks, unavailable rates and phone privacy agree')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: python3 tests/reference_analytics.py source.csv full-inspection.tsv')
    run(*sys.argv[1:])
