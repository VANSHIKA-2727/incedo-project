"""Local Streamlit frontend; all numerical analytics come from the existing C engine."""
import hashlib
import json
import os

import streamlit as st

from ai.review import review_report
from backend.application import (Analysis, COLUMNS, check_upload, invalidate, safe_name,
                                 selection_key, template, upload_limit_mb)
from backend.engine import ROOT, EngineError

st.set_page_config(page_title='Telecom Intelligence', page_icon=':material/cell_tower:', layout='wide')
st.markdown('<style>' + (ROOT / 'assets/dashboard.css').read_text() + '</style>', unsafe_allow_html=True)

if os.getenv('SUITE_ACTIVE')=='1':
    st.markdown('<style>.stApp,h1,h2,h3{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important}.hero-eyebrow,.sidebar-brand{color:#0F766E!important}.hero-mark,button[kind="primary"]{background:#0F766E!important;color:white!important;border-color:#0F766E!important}[data-testid="stAppViewContainer"],[data-testid="stHeader"],[data-testid="stSidebar"],input,textarea,[data-baseweb="select"]>div{background-color:#F8FAFC!important;color:#0F172A!important}h1,h2,h3{color:#0F172A!important}[data-testid="stMetric"],[data-testid="stExpander"]{background:#FFFFFF!important;border-color:#E2E8F0!important}[data-testid="stMetricValue"]{color:#0F766E!important}</style>',unsafe_allow_html=True)

st.markdown('''<div class="hero">
  <div class="hero-eyebrow"><span class="hero-mark">ti</span> Telecom intelligence workspace</div>
  <h1>Clarity in every connection.</h1>
  <p>Explore your call data, understand recorded patterns, and investigate with evidence you can inspect.</p>
  <div class="hero-tags"><span>C-powered analytics</span><span>Traceable evidence</span><span>Private records stay private</span></div>
</div>''', unsafe_allow_html=True)


def style_chart(figure):
    if os.getenv('SUITE_ACTIVE')=='1':
        figure.update_traces(marker_color='#0F766E')
    figure.update_layout(paper_bgcolor='#FFFFFF', plot_bgcolor='#FFFFFF',
        font={'family': 'Arial, sans-serif', 'color': '#625D72', 'size': 12},
        title_font={'size': 17, 'color': '#302E45'},
        xaxis={'gridcolor': '#F0EEF5', 'zerolinecolor': '#E4E0ED'},
        yaxis={'gridcolor': '#F0EEF5', 'zerolinecolor': '#E4E0ED'})
    return figure


def observation_rows(report, finding):
    rows = []
    for observation in finding['observation']:
        snapshot = report['evidence_snapshots'][observation['evidence_id']]
        labels = snapshot.get('identity', {})
        current = snapshot
        measurement_n = None
        for key in observation['metric_path']:
            if isinstance(current, dict):
                if 'observations' in current:
                    measurement_n = current['observations']
                current = current.get(key)
        group = ' · '.join(role + ' ' + value[-8:] for role, value in labels.items()) or 'All accepted records'
        rows.append({'Analytical view': snapshot.get('dimension', 'overall'),
                     'Group': group, 'Metric': '.'.join(observation['metric_path']),
                     'Value': str(observation['value']) if observation['available'] else 'Unavailable',
                     'Unit': observation['unit'],
                     'Group sample size': snapshot.get('counts', {}).get('total_records'),
                     'Measurement observations': measurement_n,
                     'Evidence ID': observation['evidence_id']})
    return rows


def reset_interpretation():
    """Coverage/origin authorization is specific to the selected file/mode."""
    for key in ('complete_attempts', 'synthetic_upload', 'external_authorized'):
        st.session_state[key] = False


def metric_text(metric):
    return f"{metric['value']:,.2f}" if metric['available'] else 'N/A'


def charts(analysis):
    import plotly.graph_objects as go
    overview = analysis.overview
    st.subheader('Calculated call analytics')
    st.caption('Accepted input records only. Group controls change this view; they do not recalculate the dataset.')
    values = overview['counts']
    attempted = overview['dataset_type'] == 'synthetic_attempts'
    cards = [
        ('Accepted records', f"{overview['accepted_records']:,}"),
        ('Recorded dropped-call incidents', f"{values['observed_dropped']:,}"),
        ('Recorded successful calls', f"{values['observed_success']:,}" if attempted else 'N/A'),
        ('Recorded failed calls', f"{values['observed_failed']:,}" if attempted else 'N/A'),
        ('Operator groups', str(overview['dimension_group_counts'].get('operator', 'N/A'))),
        ('Tower groups', str(overview['dimension_group_counts'].get('tower', 'N/A'))),
        ('City groups', str(overview['dimension_group_counts'].get('city', 'N/A'))),
        ('Mean reported signal (dBm)', metric_text(overview['signal']['mean'])),
        ('Mean recorded duration (s)', metric_text(overview['duration']['all_status_recorded']['mean'])),
        ('Actual drop rate (%)', metric_text(overview['attempt_rates']['drop'])),
        ('Actual success rate (%)', metric_text(overview['attempt_rates']['success'])),
    ]
    for column, (label, value) in zip(st.columns(4), [cards[i] for i in (0, 1, 7, 8)]):
        column.metric(label, value)
    with st.expander('Coverage & metric availability'):
        secondary = [cards[i] for i in (4, 5, 6, 2, 3, 9, 10)]
        for offset in range(0, len(secondary), 4):
            for column, (label, value) in zip(st.columns(4), secondary[offset:offset + 4]):
                column.metric(label, value)
    st.caption('Tower groups use (tower, operator, city). N/A means unavailable, never a measured zero.')
    if not overview['rates_eligible']:
        st.info('Complete attempted-call denominator unavailable. Incident shares are not drop rates or reliability rankings.')
    if not overview['accepted_records']:
        st.warning('No valid records are available. Upload a compatible CSV containing records before investigation.')
        return
    left, right = st.columns([3, 1])
    dimension = left.selectbox('Analytical dimension', overview['dimensions'],
                               index=overview['dimensions'].index('operator'), key='chart_dimension')
    top = right.slider('Top groups by incident count', 1, 20, 10, key='chart_top')
    try:
        groups = analysis.grouped(dimension, top)
    except (ValueError, KeyError, OSError, TypeError):
        st.error('Grouped evidence could not be read. Run analysis again.')
        return
    if not groups:
        st.info('No groups are available in this analytical view.')
        return
    labels = [' · '.join(value if role in ('date', 'hour') else role + ' ' + value[-8:]
                         for role, value in group['identity'].items()) for group in groups]
    figure = go.Figure(go.Bar(x=[group['counts']['observed_dropped'] for group in groups],
                             y=labels, orientation='h', marker_color='#7565CF'))
    figure.update_layout(title='Recorded incidents by ' + dimension.replace('_', ' / '),
                         xaxis_title='Accepted DROPPED records', yaxis_title=None,
                         yaxis={'autorange': 'reversed'}, height=max(340, 35 * len(groups)),
                         margin={'l': 20, 'r': 20, 't': 60, 'b': 30}, template='plotly_white')
    st.plotly_chart(style_chart(figure), width='stretch')
    st.caption('Group names are masked to protect free-text identifiers. C-ranked top groups, not a population failure rate. Time buckets are sparse; missing periods have unknown coverage.')
    rows = [{**group['identity'], 'Recorded incidents': group['counts']['observed_dropped'],
             'Accepted group records': group['counts']['total_records'],
             'Incident share (%)': metric_text(group['incident_share']),
             'Mean reported signal (dBm)': metric_text(group['signal_reported_dbm']['mean']),
             'Mean duration before drop (s)': metric_text(group['duration_before_drop']['mean']),
             'Eligible drop rate (%)': metric_text(group['attempt_rates']['drop'])} for group in groups]
    st.dataframe(rows, hide_index=True, width='stretch')
    selected = st.selectbox('Inspect one displayed group', range(len(groups)),
                            format_func=lambda i: labels[i], key='inspect_group')
    with st.expander('Calculated evidence for selected group'):
        st.json(groups[selected])
    left, right = st.columns(2)
    for column, title, measure, unit in (
        (left, 'Reported signal statistics', overview['signal'], 'dBm'),
        (right, 'Recorded duration before drop', overview['duration']['before_drop'], 'seconds')):
        available = [(name, measure[name]['value']) for name in ('minimum', 'mean', 'maximum')
                     if measure[name]['available']]
        if available:
            chart = go.Figure(go.Bar(x=[p[0] for p in available], y=[p[1] for p in available],
                                     marker_color='#2E8C82'))
            chart.update_layout(title=title, yaxis_title=unit, height=280, template='plotly_white')
            column.plotly_chart(style_chart(chart), width='stretch')
        else:
            column.info(title + ': unavailable.')


def ai_panel(analysis, display_name):
    from ai.investigate import run_investigation, setting
    from ai.agent import PROVIDER_MESSAGES
    st.subheader('Investigate with evidence')
    st.caption('Checked observations first. Physical explanations always need independent verification.')
    st.text('Current dataset: ' + display_name)
    provider_name = 'groq'
    model = setting('GROQ_MODEL', 'openai/gpt-oss-20b')
    configured = bool(setting('GROQ_API_KEY'))
    st.caption('Groq hosted AI · analysis stays grounded in the C results.')
    if not configured:
        st.info('Configure GROQ_API_KEY in private settings to enable investigation. Analytics work without a key.')
    with st.expander('Privacy and free-tier usage'):
        st.write('Only selected numerical evidence and masked group identifiers are sent to Groq. '
                 'Raw records and phone fields are excluded. Free-tier request/token limits still apply. '
                 'The app waits only when Groq returns a rate-limit response.')
    authorized = st.checkbox('I am authorized to process this dataset and send selected analytical evidence to Groq.',
                             key='external_authorized')
    available = analysis is not None and analysis.overview['accepted_records'] > 0
    if not available:
        st.info('Run a successful analysis with accepted records before starting an investigation.')
    start_column, _ = st.columns([2, 3])
    if start_column.button('Start AI Investigation', type='primary', key='start_ai', icon=':material/troubleshoot:', width='stretch',
                 disabled=not (available and configured and authorized)):
        st.session_state.pop('ai_report', None)
        st.session_state.pop('ai_error', None)
        st.session_state.pop('pdf_report', None)
        st.session_state.pop('pdf_report_key', None)
        with st.spinner('Running the existing investigation agent and verifying evidence…'):
            progress = st.empty()
            try:
                st.session_state.ai_report = run_investigation(analysis.store, authorized=authorized,
                    provider_name=provider_name, model=model, api_timeout=45,
                    on_progress=progress.caption)
            except Exception:
                # Never render provider exceptions or raw report/source content.
                st.session_state.ai_error = 'Investigation could not complete. Check provider configuration and model access; analytics are preserved.'
            finally:
                progress.empty()
    if st.session_state.get('ai_error'):
        st.error(st.session_state.ai_error)
    report = st.session_state.get('ai_report')
    if not report:
        st.caption('Investigation status: not started. No placeholder findings are generated.')
        return
    report = review_report(report)
    st.session_state.ai_report = report
    status = report['investigation_metadata']['investigation_status']
    left, right = st.columns(2)
    left.metric('Checked findings', str(len(report['findings'])))
    right.metric('Physical root cause', 'Not established')
    st.text('Investigation status: ' + status)
    if status in ('failed', 'partial'):
        reason = report['investigation_metadata']['termination_reason']
        if reason == 'unsupported_findings_rejected':
            st.warning('Some model findings did not pass schema, evidence or numerical verification. '
                       'Only verified findings are shown; analytics remain available. This is not an API-key error.')
            issues = report['investigation_metadata'].get('validation_issues', [])
            if issues:
                st.caption('Validation checks: ' + ', '.join(issues))
        else:
            st.warning('Investigation failed or stopped early (' + str(reason) +
                       '). Only verified findings are shown; analytics remain available.')
    error_code = report['investigation_metadata'].get('provider_error')
    if error_code in PROVIDER_MESSAGES:
        st.error(PROVIDER_MESSAGES[error_code])
    st.write(report['executive_summary'])
    if not report['findings']:
        st.info('No verified findings were produced. No physical root cause is confirmed.')
    for finding in report['findings']:
        with st.container(border=True):
            st.caption(finding['finding_id'].replace('_', ' ').upper() + ' · ' + finding['investigation_status'].replace('_', ' '))
            st.subheader(finding['title'])
            st.dataframe(observation_rows(report, finding), hide_index=True, width='stretch',
                         column_config={'Evidence ID': None})
            if finding.get('possible_cause') != 'No meaningful physical cause established.':
                st.warning('Unverified hypothesis: ' + finding['possible_cause'])
            else:
                st.caption('No physical cause is established by these observations.')
            for note in finding.get('interpretation_notes', []):
                st.caption(note)
            left, right = st.columns(2)
            with left:
                st.write('**What to check next**')
                for action in finding['recommended_actions']:
                    st.write('• ' + action)
            with right:
                st.write('**Evidence still needed**')
                for missing in finding['missing_information']:
                    st.write('• ' + missing)
            with st.expander('Supporting evidence & alternative hypotheses'):
                for title, key in (
                    ('Affected analytical groups', 'affected_analytical_groups'),
                    ('Supporting evidence', 'supporting_observations'),
                    ('Contradictory evidence', 'contradictory_observations'),
                    ('Alternative explanations', 'alternative_explanations')):
                    st.write('**' + title + '**')
                    st.json(finding[key])
                st.json(finding['observation'])
            st.caption(finding['causal_verification'])
    with st.expander('Actual tool execution trace and evidence snapshots'):
        st.dataframe(report['investigation_trace'], hide_index=True, width='stretch')
        st.json(report['evidence_snapshots'])
    with st.expander('Investigation limitations'):
        for limitation in report['limitations']:
            st.write('• ' + limitation)


def reports_panel(analysis, display_name):
    st.subheader('Your readable analysis report')
    st.caption('One PDF with the dataset summary, validation results, calculated patterns, '
               'investigation findings, evidence limitations and recommended next steps.')
    if analysis is None:
        st.info('Upload a CSV and run analysis to prepare your report.')
        return
    report = st.session_state.get('ai_report')
    if report is None:
        st.info('You can generate the analytics PDF now. Run AI investigation first if you also want its findings included.')
    if st.button('Prepare PDF report', type='primary', key='prepare_pdf', icon=':material/picture_as_pdf:'):
        try:
            with st.spinner('Preparing your report…'):
                from backend.pdf_report import build_pdf
                st.session_state.pdf_report = build_pdf(analysis, report, display_name)
                st.session_state.pdf_report_key = st.session_state.dataset_key
        except Exception:
            st.error('The PDF could not be prepared. Confirm the current analysis is available and try again.')
    if st.session_state.get('pdf_report_key') == st.session_state.dataset_key and st.session_state.get('pdf_report'):
        st.download_button('Download PDF report', st.session_state.pdf_report,
                           file_name='telecom_analysis_report.pdf', mime='application/pdf',
                           key='download_pdf', on_click='ignore', icon=':material/download:')



try:
    limit_mb = upload_limit_mb()
except ValueError:
    st.error('TELECOM_UPLOAD_LIMIT_MB must be an integer from 1 to 200.')
    st.stop()

with st.sidebar:
    st.markdown('<div class="sidebar-brand">ti / intelligence</div>', unsafe_allow_html=True)
    st.header('Upload your data')
    st.caption('Choose a compatible call-log CSV to begin.')
    uploaded = st.file_uploader('Call-log CSV', type=['csv'], max_upload_size=limit_mb,
                               key='uploaded_csv', on_change=reset_interpretation)
    mode = st.selectbox('Dataset type', ['dropped-only', 'synthetic-attempts'], key='dataset_mode',
                        format_func=lambda value: 'Dropped incidents only' if value == 'dropped-only' else 'Call attempts with status',
                        on_change=reset_interpretation)
    complete = (st.checkbox('This file includes complete call-attempt coverage.', key='complete_attempts')
                if mode == 'synthetic-attempts' else False)
    st.caption(f'CSV only · up to {limit_mb} MB · Groq investigation')
    st.caption('A status column alone never establishes complete coverage.')

synthetic = False
problem = None
file_size = 0
name = 'No CSV uploaded'
content_hash = None
try:
    if uploaded is not None:
        name = safe_name(uploaded.name)
        check_upload(uploaded.name, uploaded.size)
        file_size = uploaded.size
        upload_id = (uploaded.file_id, uploaded.size)
        if st.session_state.get('upload_fingerprint_id') != upload_id:
            st.session_state.upload_fingerprint = hashlib.sha256(uploaded.getvalue()).hexdigest()
            st.session_state.upload_fingerprint_id = upload_id
        content_hash = st.session_state.upload_fingerprint
except (OSError, ValueError) as exc:
    problem = str(exc) if isinstance(exc, ValueError) else 'The uploaded CSV could not be read.'

key = selection_key(content_hash, mode, complete, synthetic)
invalidate(st.session_state, key)

page = st.segmented_control('Workspace', ['Dataset Management', 'Call Analytics', 'AI Investigation', 'Reports'],
                            default='Dataset Management', key='workspace', label_visibility='collapsed', width='stretch')
if page == 'Dataset Management':
    st.subheader('Start with your call data')
    st.caption('Select a source in the sidebar, then validate and analyze it in one step.')
    with st.container(border=True):
        a, b, c = st.columns([3, 1, 2])
        a.caption('SELECTED DATASET')
        a.text(name)
        b.caption('FILE SIZE')
        b.text(f'{file_size / (1024 * 1024):.2f} MB')
        c.caption('INTERPRETATION')
        c.text(mode)
    st.caption('Uploaded CSV. Source origin is unverified; recorded patterns are not confirmed network causes.')
    with st.expander('Compatible CSV schemas and templates'):
        st.write('Required original columns: ' + ', '.join(COLUMNS))
        st.write('Dropped-only: no call_status column; every accepted record is DROPPED. '
                 'Simulated attempts: add required call_status with SUCCESS, DROPPED or FAILED. '
                 'All original columns remain required; non-dropped reason values may be empty.')
        st.caption('Exact header names; quoted CSV supported; Gregorian YYYY-MM-DD HH:MM:SS timestamps; '
                   'nonnegative finite duration seconds; finite signal dBm. Unknown nonblank categories warn by default.')
        st.download_button('Dropped-only CSV template', template('dropped-only'), 'dropped_only_template.csv', 'text/csv', on_click='ignore')
        st.download_button('Simulated-attempt CSV template', template('synthetic-attempts'), 'attempts_template.csv', 'text/csv', on_click='ignore')
    if problem:
        st.error(problem)
    run_column, _ = st.columns([2, 3])
    if st.session_state.get('analysis') is not None:
        st.caption('Current input is already analyzed. Change the file or interpretation to calculate a new result.')
    if run_column.button('Validate & Run Analysis', type='primary', key='run_analysis', icon=':material/play_arrow:', width='stretch', disabled=bool(problem) or content_hash is None or st.session_state.get('analysis') is not None):
        old = st.session_state.pop('analysis', None)
        if old:
            old.close()
        for state_key in ('ai_report', 'analysis_error', 'ai_error', 'external_authorized', 'pdf_report', 'pdf_report_key'):
            st.session_state.pop(state_key, None)
        with st.spinner('Validating CSV and running the C analytics engine…'):
            try:
                stage=st.empty()
                st.session_state.analysis = Analysis.uploaded(uploaded.name, uploaded.getvalue(), mode, complete,progress=lambda label:stage.info(label))
                stage.empty()
            except EngineError as exc:
                st.session_state.analysis_error = str(exc)
            except Exception:
                st.session_state.analysis_error = 'Analysis failed: invalid analytical output, encoding or temporary report error. Check the CSV schema and retry.'
    if st.session_state.get('analysis_error'):
        st.error(st.session_state.analysis_error)
    analysis = st.session_state.get('analysis')
    if analysis:
        stats = analysis.overview['import_statistics']
        if stats['invalid_records'] or stats['warning_records']:
            st.warning('Analysis includes accepted records only. Rejected rows and warnings are disclosed below; diagnostic counters may overlap.')
        else:
            st.success('Validation and C analysis completed.')
        st.dataframe([stats], hide_index=True, width='stretch')
        st.caption('Dataset fingerprint: ' + analysis.overview['dataset_id'])
        with st.expander('Dataset limitations'):
            for note in analysis.limitations:
                st.write('• ' + note)
    else:
        st.info('Validation status: not analyzed. Select a dataset and run analysis.')
    if st.button('Clear current results', key='clear_results'):
        invalidate(st.session_state, None)
        st.rerun()

analysis = st.session_state.get('analysis')
if page == 'Call Analytics':
    if analysis:
        charts(analysis)
    else:
        st.info('Analyze the current dataset to display calculated KPIs, charts and tables.')
if page == 'AI Investigation':
    ai_panel(analysis, name)
if page == 'Reports':
    reports_panel(analysis, name)
