"""One-command local C analysis and optional external AI investigation."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from backend.engine import ROOT, EngineError, analytics_report
from backend.evidence import EvidenceStore
from ai.tools import Tools
from ai.agent import OpenAIProvider, investigate
from ai.review import review_report


def setting(name, default=None):
    """Environment first, then deployment/local Streamlit secrets; never log values."""
    value = os.environ.get(name)
    if value:
        return value
    try:
        import streamlit as st
        value = st.secrets[name]
        return value if isinstance(value, str) and value else default
    except Exception:
        return default


def make_report(store, tools, result, model, live=False):
    overall = store.overall()
    findings = result.get('findings', [])
    return review_report({
        'schema_version': '1.0.0',
        'investigation_metadata': {
            'dataset_id': overall['dataset_id'], 'dataset_type': overall['dataset_type'],
            'accepted_records': overall['accepted_records'], 'source_origin': overall['source_origin'],
            'scope': overall['scope'], 'investigation_status': result['status'],
            'termination_reason': result.get('reason'), 'model': model,
            'provider_error': result.get('provider_error'),
            'validation_issues': result.get('validation_issues', []),
            'validation_repairs': result.get('validation_repairs', 0),
            'live_ai_executed': live and result.get('steps', 0) > 0,
            'execution_mode': 'live_provider' if live else 'local_only_or_mocked',
            'provenance': store.provenance,
        },
        'executive_summary': (
            'Local evidence preparation only. No AI request or AI investigation was executed.'
            if result['status'] == 'not_run' else
            ' '.join(f["title"] + ': ' + '.'.join(f['observation'][0]['metric_path']) +
                     ' = ' + str(f['observation'][0]['value']) + ' ' + f['observation'][0]['unit'] + '.'
                     for f in findings[:2]) + ' No physical cause is confirmed.'
            if findings else
            'No verified AI findings published. Evidence is insufficient or investigation did not complete.'),
        'findings': findings, 'investigation_trace': tools.trace,
        'evidence_snapshots': store.registry, 'limitations': store.limitations()['limitations'],
        'verification': {
            'method': 'Exact scalar comparison against selected C-generated evidence; no second LLM verifier.',
            'causal_conclusions': 'Not independently verified.',
            'raw_dataset_and_free_text_sent': False,
        },
    })


def markdown(report):
    metadata = report['investigation_metadata']
    lines = ['# Telecom investigation', '', '**Status:** ' + metadata['investigation_status'],
             '', report['executive_summary'], '',
             'Dataset: `' + metadata['dataset_id'] + '`',
             'Accepted records: ' + str(metadata['accepted_records']),
             'Dataset type: ' + metadata['dataset_type'],
             'Source origin: ' + metadata['source_origin'], '', '## Findings', '']
    if not report['findings']:
        lines.append('No verified findings available.')
    for finding in report['findings']:
        lines += ['### ' + finding['finding_id'] + ': ' + finding['title'], '',
                  'Status: ' + finding['investigation_status'], '', finding['possible_cause'], '']
        for observation in finding['observation']:
            lines.append('- `' + '.'.join(observation['metric_path']) + '` = ' +
                         str(observation['value']) + ' ' + observation['unit'] +
                         ' (available: ' + str(observation['available']) + '); `' + observation['evidence_id'] + '`')
        for title, key in (('Affected groups', 'affected_analytical_groups'),
                           ('Supporting evidence', 'supporting_observations'),
                           ('Contradictory evidence', 'contradictory_observations'),
                           ('Alternative explanations', 'alternative_explanations'),
                           ('Missing information', 'missing_information'),
                           ('Recommended actions', 'recommended_actions')):
            lines += ['', '**' + title + '**', '']
            lines += ['- ' + (json.dumps(value, sort_keys=True) if isinstance(value, dict) else value)
                      for value in finding[key]] or ['- Not available.']
        lines += ['', finding['causal_verification'], '']
        lines += ['- ' + note for note in finding.get('interpretation_notes', [])]
        lines += ['', 'Hypothesis status: ' + finding.get('hypothesis_status', 'Unverified.'), '']
    lines += ['', '## Actual tool execution trace', '']
    for trace in report['investigation_trace']:
        lines.append('- ' + trace['tool'] + ' ' + json.dumps(trace['arguments'], sort_keys=True) +
                     ': ' + trace['status'] + ' (' + trace['origin'] + '); evidence: ' +
                     ', '.join(trace['evidence_ids']))
    lines += ['', '## Limitations', ''] + ['- ' + note for note in report['limitations']]
    lines += ['', 'Full selected evidence snapshots and SHA-256 provenance are in the accompanying JSON.', '']
    return '\n'.join(lines)


def save_reports(report, output_dir=None):
    """Exclusive new directory; rollback partial writes. Never overwrite reports."""
    if output_dir is None:
        (ROOT / 'reports').mkdir(exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix='investigation-', dir=ROOT / 'reports'))
    else:
        directory = Path(output_dir).expanduser().resolve()
        directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        with (directory / 'ai_investigation.json').open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write('\n')
        with (directory / 'ai_investigation.md').open('x', encoding='utf-8') as stream:
            stream.write(markdown(report))
    except Exception:
        shutil.rmtree(directory)
        raise
    return directory


def run_investigation(store, *, authorized=False, model=None, provider=None,
                      max_steps=6, max_calls=12, api_timeout=45, provider_name='openai', on_progress=None):
    """Investigate existing validated evidence without running C again.

    External calls require authorization and environment configuration. Tests may
    inject a provider; resulting metadata explicitly marks it as mocked/local.
    A separate registry keeps dashboard queries out of the AI report/trace.
    """
    import copy
    if provider_name not in ('openai', 'groq', 'ollama'):
        raise ValueError('Unsupported provider.')
    if not authorized and provider_name != 'ollama':
        raise ValueError('Authorization required before external investigation.')
    live = provider is None
    model = model or (os.environ.get('OLLAMA_MODEL', 'qwen3:4b') if provider_name == 'ollama'
                      else setting('GROQ_MODEL', 'openai/gpt-oss-20b') if provider_name == 'groq'
                      else os.environ.get('OPENAI_MODEL'))
    if live and provider_name == 'ollama':
        from ai.local_provider import OllamaProvider
        provider = OllamaProvider(model, timeout=api_timeout)
    elif live and provider_name == 'groq':
        if not setting('GROQ_API_KEY'):
            raise ValueError('Configure GROQ_API_KEY locally or in deployment secrets.')
        if not re.fullmatch(r'[a-zA-Z0-9._:/-]{1,120}', model):
            raise ValueError('Invalid model identifier.')
        provider = OpenAIProvider(setting('GROQ_API_KEY'), model, api_timeout, service='groq')
    elif live:
        if not os.environ.get('OPENAI_API_KEY') or not model:
            raise ValueError('Configure OPENAI_API_KEY and OPENAI_MODEL locally.')
        if not re.fullmatch(r'[a-zA-Z0-9._:/-]{1,120}', model):
            raise ValueError('Invalid model identifier.')
        provider = OpenAIProvider(os.environ['OPENAI_API_KEY'], model, api_timeout)
    if on_progress is not None and isinstance(provider, OpenAIProvider):
        provider.progress = on_progress
    view = copy.copy(store)
    view.registry = {}
    tools = Tools(view)
    result = investigate(tools, provider, max_steps, max_calls)
    report = make_report(view, tools, result, model or 'mock-provider', live=live)
    metadata = report['investigation_metadata']
    metadata['provider'] = provider_name if live else 'mock'
    metadata['execution_mode'] = ('local_ollama' if provider_name == 'ollama' else 'live_provider') if live else 'local_only_or_mocked'
    metadata['external_ai_executed'] = live and provider_name != 'ollama' and result.get('steps', 0) > 0
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--dataset-type', choices=('dropped-only', 'synthetic-attempts'), default='dropped-only')
    parser.add_argument('--complete-attempts', action='store_true', help='Explicitly assert complete attempted-call coverage.')
    parser.add_argument('--synthetic-source', action='store_true', help='Declare synthetic origin; never inferred from filename.')
    parser.add_argument('--prepare-only', action='store_true', help='Local evidence only; does not run or simulate AI.')
    parser.add_argument('--allow-external', action='store_true', help='Authorize sending selected masked evidence to the selected cloud provider.')
    parser.add_argument('--provider', choices=('groq', 'openai', 'ollama'), default=setting('AI_PROVIDER', 'groq'))
    parser.add_argument('--model')
    parser.add_argument('--output-dir', type=Path, help='New directory only; default unique directory under reports/.')
    parser.add_argument('--max-steps', type=int, default=6)
    parser.add_argument('--max-tool-calls', type=int, default=12)
    parser.add_argument('--engine-timeout', type=float, default=120)
    parser.add_argument('--api-timeout', type=float, help='Per-request timeout; default local 240s, OpenAI 45s.')
    args = parser.parse_args(argv)
    args.api_timeout = (240 if args.provider == 'ollama' else 45) if args.api_timeout is None else args.api_timeout
    args.model = args.model or (os.environ.get('OLLAMA_MODEL', 'qwen3:4b') if args.provider == 'ollama' else setting('GROQ_MODEL', 'openai/gpt-oss-20b') if args.provider == 'groq' else os.environ.get('OPENAI_MODEL'))
    # Validate all configuration before expensive C execution or paid calls.
    if not (1 <= args.max_steps <= 12 and 4 <= args.max_tool_calls <= 24 and 0 < args.api_timeout <= 300):
        parser.error('Invalid step, tool-call or API timeout limits.')
    key_variable = 'GROQ_API_KEY' if args.provider == 'groq' else 'OPENAI_API_KEY'
    if not args.prepare_only and args.provider != 'ollama' and (not args.allow_external or not setting(key_variable) or not args.model):
        parser.error('Cloud mode requires --allow-external, the selected provider API key and a configured model. '
                     'Use --prepare-only for local verification without AI.')
    if args.model and not re.fullmatch(r'[a-zA-Z0-9._:/-]{1,120}', args.model):
        parser.error('Invalid model identifier.')
    if args.output_dir and (args.output_dir.exists() or not args.output_dir.parent.is_dir()):
        parser.error('Output directory must be new and its parent must exist.')
    try:
        with analytics_report(args.input, args.dataset_type, args.complete_attempts,
                              args.engine_timeout) as (path, provenance):
            store = EvidenceStore(path, provenance, args.synthetic_source)
            tools = Tools(store)
            if args.prepare_only:
                tools.call('get_overall_statistics', {}, origin='local_preparation')
                tools.call('get_data_limitations', {}, origin='local_preparation')
                tools.call('get_grouped_evidence', {'dimension': 'tower', 'limit': 3}, origin='local_preparation')
                result = {'status': 'not_run', 'reason': 'local_preparation_only', 'findings': [], 'steps': 0}
            else:
                report = run_investigation(store, authorized=args.allow_external, model=args.model,
                                           max_steps=args.max_steps, max_calls=args.max_tool_calls,
                                           api_timeout=args.api_timeout, provider_name=args.provider)
                result = {'status': report['investigation_metadata']['investigation_status'],
                          'findings': report['findings']}
            if args.prepare_only:
                report = make_report(store, tools, result, None)
            directory = save_reports(report, args.output_dir)
        print('Investigation status:', result['status'])
        print('Accepted C records:', report['investigation_metadata']['accepted_records'])
        print('Verified findings:', len(report['findings']))
        print('JSON:', directory / 'ai_investigation.json')
        print('Markdown:', directory / 'ai_investigation.md')
        return 0 if result['status'] in ('completed', 'not_run') else 1
    except (EngineError, OSError, ValueError, KeyError, TypeError):
        # Fixed diagnostic avoids source content, provider responses and credentials.
        print('Investigation failed: input, engine, evidence or output unavailable. '
              'Check the CSV contract, make build and configuration. No unsupported findings published.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
