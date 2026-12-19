"""Session-owned dashboard results and privacy-safe exports. No global cache.

The upload is removed immediately after C completes. The session retains only
analytics/report files in an owned temporary directory, released on switch, clear,
or object collection after session expiry. Downloads retain the C schema/numbers,
but mask category identities and source names to cover accidental PII in free text.
"""
from contextlib import ExitStack
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from backend.engine import analytics_report, ROOT
from backend.evidence import EvidenceStore, ROLES, _Stream, identity, require

COLUMNS = ('drop_id', 'timestamp', 'operator', 'calling_number', 'called_number',
           'tower_id', 'city', 'call_duration_before_drop', 'drop_reason',
           'signal_strength_dbm', 'network_type')
CSV_DIMENSIONS = {'operator_analytics': 'operator', 'city_analytics': 'city',
                  'tower_analytics': 'tower', 'network_analytics': 'network',
                  'drop_reason_analytics': 'reason', 'hourly_analytics': 'hour',
                  'daily_analytics': 'date', 'operator_city_analytics': 'operator_city',
                  'operator_network_analytics': 'operator_network',
                  'tower_network_analytics': 'tower_network', 'reason_network_analytics': 'reason_network'}


def upload_limit_mb():
    try:
        value = int(os.environ.get('TELECOM_UPLOAD_LIMIT_MB', '50'))
        if not 1 <= value <= 200:
            raise ValueError
        return value
    except ValueError:
        raise ValueError('TELECOM_UPLOAD_LIMIT_MB must be an integer from 1 to 200.') from None


def safe_name(name):
    # Names are display-only; never used for disk paths or downloads. Reject
    # digit runs/email-like or control text rather than risk showing identifiers.
    name = str(name).replace('\\', '/').rsplit('/', 1)[-1]
    if re.search(r'\d{7,}|@|[\x00-\x1f\x7f]', name):
        return 'uploaded.csv'
    return re.sub(r'[^A-Za-z0-9._ -]', '_', name)[:80] or 'uploaded.csv'


def check_upload(name, size):
    if not str(name).lower().endswith('.csv'):
        raise ValueError('Unsupported file type. Upload a compatible .csv file.')
    if size > upload_limit_mb() * 1024 * 1024:
        raise ValueError('File-size limit exceeded. Choose a smaller CSV.')
    if size == 0:
        raise ValueError('The uploaded file is empty. Include the required CSV header and records.')


def template(mode):
    require(mode in ('dropped-only', 'synthetic-attempts'))
    return (','.join(COLUMNS + (('call_status',) if mode == 'synthetic-attempts' else ())) + '\n').encode()


def selection_key(content_hash, mode, complete, synthetic):
    implementation=hashlib.sha256()
    for path in (ROOT/'build/call_analytics',Path(__file__),ROOT/'backend/evidence.py'):
        implementation.update(path.read_bytes() if path.is_file() else b'unavailable')
    return hashlib.sha256(json.dumps([content_hash,mode,complete,synthetic,implementation.hexdigest()]).encode()).hexdigest()


def invalidate(state, key):
    """Dataset bytes OR interpretation changed: discard all previous results."""
    if state.get('dataset_key') != key:
        old = state.pop('analysis', None)
        if old:
            old.close()
        for name in ('ai_report', 'analysis_error', 'ai_error', 'external_authorized', 'pdf_report', 'pdf_report_key'):
            state.pop(name, None)
        state['dataset_key'] = key


def _safe_json(source, target):
    """Stream-transform labels only; preserve C schema, metrics and group order."""
    with source.open(encoding='utf-8') as stream, target.open('x', encoding='utf-8') as out:
        reader = _Stream(stream, lambda *_: None)

        def write(path=()):
            if path and path[-1] == 'groups':
                reader.take('[')
                out.write('[')
                first = True
                while reader.peek() != ']':
                    if not first:
                        reader.take(',')
                        out.write(',')
                    group = reader.atom()
                    group['identity'] = [identity(role, text) for role, text in
                                         zip(ROLES[path[-2]], group['identity'])]
                    out.write(json.dumps(group, ensure_ascii=False, allow_nan=False))
                    first = False
                reader.take(']')
                out.write(']')
            elif reader.peek() == '{':
                reader.take('{')
                out.write('{')
                first = True
                while reader.peek() != '}':
                    if not first:
                        reader.take(',')
                        out.write(',')
                    key = reader.atom()
                    reader.take(':')
                    out.write(json.dumps(key) + ':')
                    write(path + (key,))
                    first = False
                reader.take('}')
                out.write('}')
            else:
                value = reader.atom()
                if path == ('dataset', 'source_name'):
                    value = 'selected_dataset.csv'
                out.write(json.dumps(value, ensure_ascii=False, allow_nan=False))
        write()
        require(reader.peek() == '')


def _safe_csv(source, target):
    dimension = CSV_DIMENSIONS.get(source.stem)
    with source.open(newline='', encoding='utf-8') as stream, target.open('x', newline='', encoding='utf-8') as out:
        reader = csv.DictReader(stream)
        writer = csv.DictWriter(out, fieldnames=reader.fieldnames)
        writer.writeheader()
        for row in reader:
            if dimension:
                for index, role in enumerate(ROLES[dimension], 1):
                    text = row['identity_' + str(index)]
                    # C's spreadsheet-escape prefix is not part of an identity.
                    if text.startswith("'") and len(text) > 1 and text[1] in '=+-@\t\r':
                        text = text[1:]
                    row['identity_' + str(index)] = identity(role, text)
            else:
                row['source_name'] = 'selected_dataset.csv'
            writer.writerow(row)


class Analysis:
    """One current dataset. Owns the C context and all temporary analytics files."""
    def __init__(self, source, mode='dropped-only', complete=False, synthetic=False, *, export_all=False, progress=None):
        self.resources = ExitStack()
        self.closed = False
        self.groups = {}
        try:
            if progress:progress('Running C validation, analytics and complete output serialization')
            path, provenance = self.resources.enter_context(analytics_report(
                source, mode, complete, report_formats='all' if export_all else 'json'))
            if progress:progress('Validating all analytical groups and preparing bounded views')
            self.store = EvidenceStore(path, provenance, synthetic)
            self.overview = self.store.overall()
            self.limitations = self.store.limitations()['limitations']
            self.downloads = {}
            self.pdf_bytes = None
            if export_all:
                directory = Path(self.resources.enter_context(tempfile.TemporaryDirectory(prefix='telecom-downloads-')))
                self.downloads = {'analytics.json': directory / 'analytics.json'}
                _safe_json(path, self.downloads['analytics.json'])
                for csv_path in sorted(path.parent.glob('*.csv')):
                    target = directory / csv_path.name
                    _safe_csv(csv_path, target)
                    self.downloads[csv_path.name] = target
        except Exception:
            self.close()
            raise

    @classmethod
    def uploaded(cls, name, content, mode='dropped-only', complete=False, synthetic=False, *, progress=None):
        check_upload(name, len(content))
        with tempfile.TemporaryDirectory(prefix='telecom-upload-') as directory:
            source = Path(directory) / 'input.csv'
            source.write_bytes(content)
            return cls(source, mode, complete, synthetic, progress=progress)

    def grouped(self, dimension, limit=5, filters=None):
        require(type(limit) is int and 1 <= limit <= 20)
        return self.store.select_groups(dimension, limit, filters)

    def close(self):
        if not self.closed:
            self.resources.close()
            self.closed = True
            self.groups.clear()

    def __del__(self):
        self.close()
