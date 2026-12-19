"""Stream C JSON group arrays; retain only metadata and selected evidence.

All free-text identities are opaque, role-specific hashes. No raw category text,
source filename, CSV record, or phone field can enter the provider boundary.
Repeated group queries scan the file: deliberately no database or large index.
"""
import copy
import hashlib
import json
import math
import re

ROLES = {
    'operator': ('operator',), 'city': ('city',),
    'tower': ('tower', 'operator', 'city'), 'network': ('network',),
    'reason': ('reason',), 'hour': ('hour',), 'date': ('date',),
    'operator_city': ('operator', 'city'), 'operator_network': ('operator', 'network'),
    'tower_network': ('tower', 'operator', 'city', 'network'),
    'reason_network': ('reason', 'network'),
}
LIMITATIONS = [
    'Incident counts and incident shares do not establish abnormal failure probability.',
    'Recorded reasons are unverified labels, not independent physical root cause evidence.',
    'No utilization, traffic exposure, interference counters, alarms or infrastructure logs.',
    'Wall-clock timestamps have unspecified timezone and unknown missing-period coverage.',
    'Reported dBm means are arithmetic means, not average linear radio power.',
    'Source origin is unverified unless explicitly declared synthetic by the user.',
    'Opaque group labels protect free text; reason labels cannot be interpreted semantically.',
    'Comparisons are descriptive: no significance tests or confidence percentages are available.',
]


def require(condition):
    if not condition:
        raise ValueError('Invalid C evidence schema or unsupported evidence request.')


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError('Non-finite JSON evidence.')


class _Stream:
    """Incremental JSON reader; consume one group at a time (bounded buffer)."""
    def __init__(self, stream, callback):
        self.stream, self.callback = stream, callback
        self.buffer, self.pos, self.eof = '', 0, False
        self.decoder = json.JSONDecoder(object_pairs_hook=unique, parse_constant=reject_constant)

    def fill(self):
        self.buffer = self.buffer[self.pos:]
        self.pos = 0
        chunk = self.stream.read(65536)
        self.eof = not chunk
        self.buffer += chunk
        require(len(self.buffer) <= 1024 * 1024)

    def peek(self):
        while True:
            while self.pos < len(self.buffer) and self.buffer[self.pos] in ' \r\n\t':
                self.pos += 1
            if self.pos < len(self.buffer):
                return self.buffer[self.pos]
            if self.eof:
                return ''
            self.fill()

    def take(self, char):
        require(self.peek() == char)
        self.pos += 1

    def atom(self):
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer, self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise ValueError('Malformed C JSON evidence.') from None
                self.fill()
                continue
            # raw_decode can accept a number prefix when a chunk ends in
            # an unfinished exponent. Require a token delimiter before accepting.
            if (end == len(self.buffer) or self.buffer[end] not in ' \r\n\t,:]}') and not self.eof:
                self.fill()
                continue
            self.pos = end
            return value

    def value(self, path=()):
        require(len(path) <= 16)
        char = self.peek()
        if char == '{':
            self.take('{')
            result = {}
            if self.peek() == '}':
                self.take('}')
                return result
            while True:
                key = self.atom()
                require(isinstance(key, str) and key not in result)
                self.take(':')
                result[key] = self.value(path + (key,))
                if self.peek() == '}':
                    self.take('}')
                    return result
                self.take(',')
        if char == '[':
            self.take('[')
            groups = bool(path and path[-1] == 'groups')
            result, count = [], 0
            if self.peek() == ']':
                self.take(']')
                return 0 if groups else result
            while True:
                if groups:
                    self.callback(path, self.atom())
                else:
                    result.append(self.value(path))
                    require(len(result) <= 128)
                count += 1
                if self.peek() == ']':
                    self.take(']')
                    return count if groups else result
                self.take(',')
        return self.atom()


def count(value):
    require(type(value) is int and value >= 0)
    return value


def counts(value):
    keys = ('total_records', 'observed_success', 'observed_dropped', 'observed_failed')
    result = {key: count(value[key]) for key in keys}
    require(result['total_records'] == sum(result[k] for k in keys[1:]))
    return result


def metric(value, unit):
    require(value['unit'] == unit and type(value['available']) is bool)
    number = value['value']
    if value['available']:
        require(type(number) in (int, float) and math.isfinite(number))
        if unit == 'percent':
            require(0 <= number <= 100)
    else:
        require(number is None)
    # Do not forward arbitrary reason text from JSON.
    result = {'value': number, 'available': value['available'], 'unit': unit}
    if not value['available']:
        result['reason'] = 'not_available_in_this_view'
    return result


def measurement(value, unit):
    n = count(value['observations'])
    result = {key: metric(value[key], unit) for key in ('minimum', 'maximum', 'mean')}
    require(all(v['available'] == (n > 0) for v in result.values()))
    if n:
        require(result['minimum']['value'] <= result['mean']['value'] + 1e-8 and
                result['mean']['value'] <= result['maximum']['value'] + 1e-8)
    return {'observations': n, **result}


def rates(value, eligible):
    result = {key: metric(value[key], 'percent') for key in ('success', 'drop', 'failure')}
    require(eligible or not any(v['available'] for v in result.values()))
    return result


def identity(role, text):
    require(isinstance(text, str))
    if role == 'hour':
        require(re.fullmatch(r'(?:[01][0-9]|2[0-3])', text))
        return text
    if role == 'date':
        require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', text))
        return text
    return role + '_' + hashlib.sha256((role + '\0' + text).encode()).hexdigest()[:24]


class EvidenceStore:
    """Local validated view. Returned snapshots belong to this investigation only."""
    def __init__(self, path, provenance, synthetic=False):
        self.path = path
        self.provenance = dict(provenance)
        self.registry = {}
        self.synthetic = synthetic
        # Validate each group exactly once. Until root metadata is complete,
        # permit all-status rates provisionally; reconcile the final policy below.
        self.eligible = True
        self.top_groups = {dimension: [] for dimension in ROLES}
        self._group_rates_seen = False
        self._group_denominator_seen = False

        def validate_and_cache(path, raw):
            cache = self.top_groups[path[-2]]
            group = self._group(path[-2], raw, retain=len(cache) < 20)
            self._group_rates_seen |= any(m['available'] for m in group['attempt_rates'].values())
            self._group_denominator_seen |= group['rate_denominator_attempts'] is not None
            if len(cache) < 20:
                cache.append(group)
        self.metadata = self._scan(validate_and_cache)
        data = self.metadata
        require(data['schema_version'] == '1.0.0')
        dataset = data['dataset']
        require(dataset['type'] in ('dropped_only', 'synthetic_attempts'))
        require(type(dataset['rates_eligible']) is bool and type(dataset['attempts_complete']) is bool)
        self.eligible = dataset['rates_eligible']
        require(not self.eligible or (dataset['type'] == 'synthetic_attempts' and dataset['attempts_complete']))
        require(not dataset['attempts_complete'] or dataset['type'] == 'synthetic_attempts')
        require(self.eligible or not (self._group_rates_seen or self._group_denominator_seen))
        self.dimensions = {}
        for section in ('grouped_analytics', 'temporal_analytics', 'composite_analytics'):
            for dimension, table in data[section].items():
                if dimension not in ROLES:
                    continue
                require(dimension not in self.dimensions)
                require(table['truncated'] is False)
                require(count(table['total_groups']) == count(table['included_groups']) == table['groups'])
                self.dimensions[dimension] = section
        self.overall()  # Validate all provider-visible root metrics.

    def _scan(self, callback):
        try:
            with self.path.open(encoding='utf-8') as stream:
                reader = _Stream(stream, callback)
                data = reader.value()
                require(reader.peek() == '')
                return data
        except (KeyError, TypeError, UnicodeError, RecursionError) as exc:
            raise ValueError('Invalid C evidence schema.') from exc

    def _register(self, kind, data):
        encoded = json.dumps(data, sort_keys=True, allow_nan=False, separators=(',', ':'))
        key = 'ev_' + hashlib.sha256((self.provenance['c_report_sha256'] + kind + encoded).encode()).hexdigest()
        result = {'evidence_id': key, **data}
        require(len(json.dumps(result).encode()) <= 20000)
        self.registry[key] = copy.deepcopy(result)
        return result

    def overall(self):
        data = self.metadata
        dataset = data['dataset']
        overall = data['overall_analytics']
        values = counts(overall['counts'])
        require(count(dataset['accepted_records']) == values['total_records'])
        imported = {key: count(data['import_statistics'][key]) for key in (
            'total_rows', 'valid_records', 'invalid_records', 'malformed_records',
            'duplicate_ids', 'missing_required_fields', 'warning_records', 'file_io_errors')}
        require(imported['valid_records'] == values['total_records'])
        denominator = overall['rate_denominator_attempts']
        require(denominator is None or count(denominator) == values['total_records'])
        if not self.eligible:
            require(denominator is None)
        result = {
            'dataset_id': 'dataset_' + self.provenance['source_sha256'],
            'dataset_type': dataset['type'], 'accepted_records': values['total_records'],
            'source_origin': 'user_declared_synthetic' if self.synthetic else 'unverified',
            'attempts_complete': dataset['attempts_complete'], 'rates_eligible': self.eligible,
            'counts': values, 'attempt_rates': rates(overall['attempt_rates'], self.eligible),
            'rate_denominator_attempts': denominator, 'import_statistics': imported,
            'signal': measurement(data['signal_analytics'], 'dBm'),
            'duration': {key: measurement(data['duration_analytics'][key], 'seconds') for key in (
                'all_status_recorded', 'before_drop', 'successful_call', 'failed_attempt_recorded')},
            'dimensions': sorted(self.dimensions),
            'dimension_group_counts': {dim: data[section][dim]['total_groups']
                                       for dim, section in self.dimensions.items()},
            'scope': 'Accepted input records only; no inferred network population or temporal coverage.',
        }
        return self._register('overview', result)

    def _group(self, dimension, raw, *, retain=True):
        require(dimension in ROLES and len(raw['identity']) == len(ROLES[dimension]))
        labels = {}
        for role, text in zip(ROLES[dimension], raw['identity']):
            # Validate every identity, including UTF-8 and temporal syntax. Only
            # retained/provider-visible groups need an opaque hash allocation.
            require(isinstance(text, str))
            if retain or role in ('hour', 'date'):
                labels[role] = identity(role, text)
            else:
                text.encode('utf-8')
        eligible = self.eligible and dimension not in ('reason', 'hour', 'date', 'reason_network')
        denominator = raw['rate_denominator_attempts']
        require(denominator is None or type(denominator) is int and denominator >= 0)
        require(eligible or denominator is None)
        return {
            'dimension': dimension, 'identity': labels, 'counts': counts(raw['counts']),
            'incident_share': metric(raw['incident_share'], 'percent'),
            'incident_share_denominator': count(raw['incident_share_denominator']),
            'duration_all_status_recorded': measurement(raw['duration_all_status_recorded'], 'seconds'),
            'duration_before_drop': measurement(raw['duration_before_drop'], 'seconds'),
            'signal_reported_dbm': measurement(raw['signal_reported_dbm'], 'dBm'),
            'attempt_rates': rates(raw['attempt_rates'], eligible),
            'rate_denominator_attempts': denominator,
        }

    def grouped(self, dimension, limit=3, filters=None):
        require(isinstance(dimension, str) and type(limit) is int and 1 <= limit <= 5)
        filters = {} if filters is None else filters
        require(isinstance(filters, dict))
        if dimension not in self.dimensions:
            return self._register('unavailable', {'available': False, 'reason': 'dimension_unavailable'})
        require(all(role in ROLES[dimension] and isinstance(value, str) and (
            re.fullmatch(role + r'_[0-9a-f]{24}', value) if role not in ('hour', 'date')
            else re.fullmatch(r'[0-9:-]{2,10}', value)) for role, value in filters.items()))
        selected = self.select_groups(dimension, limit, filters)
        # Register individual groups so stable numerical references do not depend
        # on query limit or response order.
        return self._register('query', {
            'available': True, 'dimension': dimension, 'limit': limit, 'filters': filters,
            'groups': [self._register('group', group) for group in selected],
            'empty': not selected, 'ranking': 'C incident count descending, identity ascending'})

    def select_groups(self, dimension, limit=5, filters=None):
        """Bounded top groups from a per-investigation cache; rare filters scan locally.

        No shared cache, database, or duplicated numerical aggregation. Ranking and
        values remain exactly those emitted by C. Normal chart/tool queries need no I/O.
        """
        require(dimension in self.dimensions and type(limit) is int and 1 <= limit <= 20)
        filters = filters or {}
        require(isinstance(filters, dict) and all(k in ROLES[dimension] and isinstance(v, str) for k,v in filters.items()))
        cached = self.top_groups[dimension]
        matches = [group for group in cached if all(group['identity'][k] == v for k,v in filters.items())]
        total = self.metadata[self.dimensions[dimension]][dimension]['total_groups']
        if not filters or len(matches) >= limit or len(cached) == total:
            return copy.deepcopy(matches[:limit])
        selected = []
        def select(path, raw):
            if path[-2] == dimension and len(selected) < limit:
                group = self._group(dimension, raw)
                if all(group['identity'][key] == value for key, value in filters.items()):
                    selected.append(group)
        self._scan(select)
        return selected

    def limitations(self):
        notes = list(LIMITATIONS)
        if not self.eligible:
            notes.append('Complete attempted-call denominator unavailable: success/drop/failure rates unavailable.')
        if self.synthetic:
            notes.append('User declares synthetic data: findings do not establish real network conditions.')
        return self._register('limitations', {'limitations': notes})
