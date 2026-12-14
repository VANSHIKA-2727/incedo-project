"""The agent's entire capability boundary: three read-only analytics tools."""
import json
from backend.evidence import ROLES, require

SCHEMAS = [
    {'type': 'function', 'function': {
        'name': 'get_overall_statistics',
        'description': 'Get C counts, eligible rates, signal/duration metrics, provenance and available dimensions.',
        'parameters': {'type': 'object', 'properties': {}, 'additionalProperties': False}}},
    {'type': 'function', 'function': {
        'name': 'get_grouped_evidence',
        'description': 'Get up to five C-ranked groups. Filters use opaque identity tokens from prior results, '
                       'and only roles in this existing dimension. Incident share is not failure probability.',
        'parameters': {'type': 'object', 'properties': {
            'dimension': {'type': 'string', 'enum': list(ROLES)},
            'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5},
            'filters': {'type': 'object', 'description': 'Exact role-to-token matches within the selected dimension.',
                        'additionalProperties': {'type': 'string'}}},
            'required': ['dimension'], 'additionalProperties': False}}},
    {'type': 'function', 'function': {
        'name': 'get_data_limitations',
        'description': 'Get denominator, privacy, source-origin and causal limitations.',
        'parameters': {'type': 'object', 'properties': {}, 'additionalProperties': False}}},
]


class Tools:
    def __init__(self, evidence):
        self.evidence = evidence
        self.trace = []

    def call(self, name, arguments, origin='model'):
        """Invalid raw arguments are neither executed nor persisted in the trace."""
        try:
            require(isinstance(arguments, dict))
            if name == 'get_grouped_evidence':
                require(set(arguments) <= {'dimension', 'limit', 'filters'} and 'dimension' in arguments)
                result = self.evidence.grouped(**arguments)
            elif name in ('get_overall_statistics', 'get_data_limitations'):
                require(not arguments)
                result = (self.evidence.overall() if name == 'get_overall_statistics'
                          else self.evidence.limitations())
            else:
                raise ValueError('Tool not approved.')
            require(len(json.dumps(result, allow_nan=False).encode()) <= 20000)
            ids = [result['evidence_id']] + [group['evidence_id'] for group in result.get('groups', [])]
            self.trace.append({'tool': name, 'arguments': arguments, 'origin': origin,
                               'status': 'ok', 'evidence_ids': ids})
            return result
        except (ValueError, TypeError, KeyError, OSError):
            self.trace.append({'tool': name if name in (
                'get_grouped_evidence', 'get_overall_statistics', 'get_data_limitations') else 'unapproved',
                'arguments': {}, 'origin': origin, 'status': 'invalid_request', 'evidence_ids': []})
            return {'error': 'Invalid or unavailable analytical request.'}
