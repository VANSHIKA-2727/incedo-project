"""Conservative semantic presentation review; no analytics recomputation or LLM."""
import copy

UNDETERMINED = 'No meaningful physical cause established.'


def review_report(report):
    """Keep checked observations, qualify causal suggestions and separate scopes.

    Existing C evidence contains no independent infrastructure/traffic evidence.
    Matching scalar values establishes numerical accuracy, not causal validity.
    This idempotent review also protects legacy reports displayed in the UI.
    """
    result = copy.deepcopy(report)
    snapshots = result.get('evidence_snapshots', {})
    for finding in result.get('findings', []):
        dimensions = sorted({snapshots.get(o['evidence_id'], {}).get('dimension', 'overall')
                             for o in finding.get('observation', [])})
        notes = [
            'Numerical observations were checked against C evidence. This does not validate a physical explanation.',
            'Raw incident counts do not establish anomaly, comparative reliability or failure probability.',
        ]
        if len([dimension for dimension in dimensions if dimension != 'overall']) > 1:
            notes.append('These observations come from separate analytical views. They must not be treated as a new joined group or causal relationship.')
            finding['title'] = 'Observations from separate analytical views'
        identities = {tuple(sorted(snapshots[o['evidence_id']]['identity'].items()))
                      for o in finding.get('observation', [])
                      if snapshots.get(o['evidence_id'], {}).get('identity')}
        if len(identities) > 1:
            notes.append('These observations refer to different analytical groups. Numerical agreement does not establish a shared event, co-occurrence or a measured relationship between groups.')
            if len(dimensions) == 1:
                finding['title'] = 'Observations from separate analytical groups'
        if finding.get('possible_cause') != UNDETERMINED:
            finding.setdefault('model_proposed_status', finding.get('investigation_status'))
            finding['investigation_status'] = 'insufficient_evidence'
            finding['hypothesis_status'] = 'Unverified investigation hypothesis; not an established contributing factor.'
            notes.append('The model-proposed cause is a question for further investigation, not a supported causal conclusion. Signal units alone do not define a universal coverage-quality threshold.')
        else:
            finding['hypothesis_status'] = 'No physical cause established.'
        finding['interpretation_notes'] = notes
        finding['causal_evidence_status'] = 'not_established'
    result.setdefault('verification', {})['semantic_review'] = (
        'Descriptive numbers and physical hypotheses are distinguished. '
        'Separate group views are not treated as joined data; proposed physical causes remain unverified.')
    result['verification']['root_cause_confirmed'] = False
    metadata = result['investigation_metadata']
    if result.get('findings'):
        result['executive_summary'] = (
            f"{len(result['findings'])} findings contain checked numerical observations from "
            f"{metadata['accepted_records']:,} accepted records. "
            'Physical root cause remains undetermined; model hypotheses require independent operational evidence.')
    return result
