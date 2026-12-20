"""Network Intelligence — local, guided dashboard over the existing Python pipeline."""
import html
import os
import json
from pathlib import Path
import streamlit as st
from backend import collector,analytics as a,preprocessing as p
from ai.report_generator import provider_environment
from ai.validation import validate_response
from ui.workflow import Workspace,Options,provisional_rows,filtered_events,event_csv,host_chart_rows
from ui.charts import time_chart,correlation_chart

st.set_page_config(page_title='Network Intelligence',page_icon=':material/network_check:',layout='wide')
if os.getenv('SUITE_ACTIVE')=='1':st.markdown('<style>.stApp,h1,h2,h3{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important}</style>',unsafe_allow_html=True)
PAGES=['Overview','Data Collection','Analytics','Anomalies','AI Reports','Report Preview']
if 'workspace' not in st.session_state:st.session_state.workspace=Workspace()
w=st.session_state.workspace
if 'page' not in st.session_state:st.session_state.page='Overview'
if 'pending_page' in st.session_state:st.session_state.page=st.session_state.pop('pending_page')
if 'view_epoch' not in st.session_state:st.session_state.view_epoch=0
w.sync_live()

def go(page):st.session_state.page=page

def nav_button(label,page,key,primary=False):
    st.button(label,key=key,type='primary' if primary else 'secondary',on_click=go,args=(page,),width='stretch')

def error_message(error):
    # Never render raw exception messages, uploaded records, credentials or paths.
    if isinstance(error,UnicodeError):st.error('The CSV must be UTF-8 text. Export it as UTF-8 and upload it again.');return
    if isinstance(error,p.ValidationError):
        text=str(error)
        if 'Missing required columns' in text or 'schema' in text.lower():text='The CSV does not match the supported format. Download the template and keep the required columns.'
        elif 'interface' in text.lower():text='Choose an active network interface. Use Detect Wi-Fi or select an interface from the list.'
        elif 'authorize' in text.lower():text='Authorize sharing the sanitized evidence before generating an AI report.'
        elif 'no valid' in text.lower():text='No usable measurement series was found. Check timestamps, units and values against the template.'
        elif 'size' in text.lower() or 'limit' in text.lower():text='This input exceeds a processing or report limit. Use a smaller dataset or larger analysis windows.'
        else:text='The action could not finish with these inputs. Review the format, settings and prerequisites, then try again.'
    else:text='The action could not finish. Completed data is preserved. Check the selected interface, input format or provider configuration and try again.'
    st.error(text)

def dataframe(rows):
    import pandas as pd
    return pd.DataFrame(rows)


def metric(label,value,unit='',help=None):
    display='Not available' if value is None else f'{value:,.3f}'.rstrip('0').rstrip('.') if isinstance(value,float) else f'{value:,}' if isinstance(value,int) else str(value)
    st.metric(label,display+(' '+unit if value is not None and unit else ''),help=help)

def scope_rows(scope,host=False):
    rows=[r for r in w.rows if all(r[k]==scope[k] for k in a.SCOPE[:3] if k in scope) and (host or r['interface_name']==scope['interface_name'])]
    if host:return host_chart_rows(rows)
    return rows

def draw(rows,metrics,title,unit,**kwargs):
    figure=time_chart(rows,metrics,title,unit,**kwargs)
    if figure is None:st.info(title+': measurements are unavailable for this scope.')
    else:st.plotly_chart(figure,width='stretch',config={'displaylogo':False},key=title+'_'+str(w.generation))
    if len(rows)>2000:st.caption('Chart shows the latest 2,000 observations. Statistics use the complete validated dataset.')

def prerequisites(need_anomalies=True):
    if w.analytics and (w.anomalies or not need_anomalies):return True
    st.info('Complete data collection or upload, then click Run Analysis in Data Collection.')
    nav_button('Go to Data Collection','Data Collection','missing_data',True);return False

def quality_summary():
    if not w.validation:return
    q=w.validation['quality'];st.subheader('Validation results')
    cols=st.columns(3)
    with cols[0]:metric('Input observations',q['total_input_rows'])
    with cols[1]:metric('Retained observations',q['output_rows'])
    with cols[2]:metric('Rejected observations',q['rejected_rows'])
    sources=q['data_sources'];st.caption('Source labels: '+', '.join(sources)+' · '+('Usable with limitations' if q['status']!='completed' else 'Valid dataset'))
    if 'synthetic' in sources:st.warning('Synthetic demonstration measurements — these are not genuine network incidents.')
    st.write('Available measurements: '+', '.join(m.replace('_',' ') for m in q['available_metrics'] if m in (*a.RATES,*a.UTIL,'cpu_percent','memory_percent','storage_percent','probe_rtt_ms','probe_loss_percent')))
    with st.expander('Coverage and validation details'):
        st.write('Missing measurements remain unavailable; rejected rows and invalid intervals are excluded from affected calculations.')
        st.table(dataframe([{'Check':'Sampling gaps','Count':q['sampling_gaps']},{'Check':'Invalid timestamps','Count':q['invalid_timestamps']},{'Check':'Conflicting duplicate rows','Count':q['conflicting_duplicate_rows']}]))
        st.write('Unsupported metrics: '+(', '.join(q['unsupported_metrics']) or 'None identified'))
        if q['missing_measurements_by_field']:st.dataframe(dataframe([{'Metric':k,'Missing':v} for k,v in q['missing_measurements_by_field'].items()]),hide_index=True,width='stretch')
        if q['invalid_measurements_by_field']:st.dataframe(dataframe([{'Metric':k,'Invalid':v} for k,v in q['invalid_measurements_by_field'].items()]),hide_index=True,width='stretch')
        st.caption('Validation is a data-quality check, not a network-health assessment.')

def run_analysis():
    with st.status('Running analysis',expanded=True) as status:
        try:w.analyze(lambda text:st.write(text));status.update(label='Analysis finished',state='complete',expanded=False)
        except Exception as error:status.update(label='Analysis could not finish',state='error');error_message(error);return
    st.success('Analysis is ready. Review Analytics, then investigate Anomalies.')

def downloads():
    if not w.raw_path:return
    with st.expander('Download current dataset and reports'):
        if not st.checkbox('Prepare downloads for this dataset',key='prepare_downloads_'+str(w.generation)):return
        labels={'raw_csv':'Raw / uploaded CSV','processed_csv':'Processed measurements CSV','data_quality_json':'Data quality JSON','analytics_json':'Analytics JSON','anomaly_json':'Anomaly JSON','ai_md':'Readable AI report Markdown','ai_json':'AI report JSON'}
        for kind,entry in list(w.artifacts.items()):
            try:data=report_bytes() if kind=='ai_md' else w.download(kind)
            except (p.ValidationError,OSError):st.caption(labels.get(kind,kind)+': unavailable or changed since generation.');continue
            suffix='md' if kind=='ai_md' else 'csv' if kind in ('raw_csv','processed_csv') else 'json'
            st.download_button(labels.get(kind,kind),data,file_name='network_'+kind+'.'+suffix,mime='text/csv' if suffix=='csv' else 'text/markdown' if suffix=='md' else 'application/json',key='download_'+kind,on_click='ignore')
        if w.anomalies:st.download_button('Anomaly events CSV',event_csv(w.anomalies),file_name='network_anomaly_events.csv',mime='text/csv',on_click='ignore')

def overview():
    st.title('Network Intelligence');st.caption('AI-powered network performance analysis')
    st.write('Collect local interface measurements or upload a compatible CSV. Review measured performance, investigate unusual observations and generate an evidence-grounded report.')
    with st.expander('How to use this application'):
        st.write('1. Data Collection: select Live Monitoring, choose an interface, press GO, then STOP; or upload a compatible CSV and press Validate & select CSV.')
        st.write('2. Press Run Analysis once. Validation, performance statistics and anomaly detection run locally. Check coverage warnings before interpreting results.')
        st.write('3. Analytics shows measured performance. Anomalies explains threshold and statistical alerts. Neither requires an AI key.')
        st.write('4. AI Reports is optional: review the external-data consent, then Generate AI Report. Gemini interprets sanitized evidence; it does not collect traffic or calculate the measurements.')
        st.write('5. Prepare downloads for this dataset, then download the readable Markdown report or supporting CSV/JSON evidence. New Analysis clears the current workspace after confirmation.')
        st.caption('Tools: psutil collects local counters; pandas validates data; NumPy computes statistics; configured rules and rolling Z-scores flag anomalies; Plotly draws charts; Gemini writes the optional interpretation. This app does not use Semgrep, Trivy or Gitleaks.')
    if not w.raw_path and not w.active():
        with st.container(border=True):
            st.subheader('Start with your measurements');st.write('Choose live monitoring for this computer, or upload previously collected network counters and metrics.')
            nav_button('Start New Analysis','Data Collection','start_analysis',True)
        return
    st.subheader('Your analysis at a glance')
    st.write('Current source: '+(w.source or 'Not selected'));st.write('Workflow: '+w.stage)
    if w.active():st.info('Monitoring is running. Go to Data Collection to view samples or stop safely.');nav_button('View live monitoring','Data Collection','view_live',True);return
    if not w.analytics:nav_button('Validate and run analysis','Data Collection','next_analyze',True);return
    entry=w.analytics['network_analytics'][0];metrics=entry['metrics'];cols=st.columns(3)
    with cols[0]:metric('Average receive',metrics['rx_throughput_mbps']['time_weighted_mean'] if metrics['rx_throughput_mbps']['time_weighted_mean'] is not None else metrics['rx_throughput_mbps']['statistics']['mean'],'Mbps')
    with cols[1]:metric('Average transmit',metrics['tx_throughput_mbps']['time_weighted_mean'] if metrics['tx_throughput_mbps']['time_weighted_mean'] is not None else metrics['tx_throughput_mbps']['statistics']['mean'],'Mbps')
    with cols[2]:metric('Average latency',entry['probes'][0]['latency']['statistics']['mean'] if entry['probes'] else None,'ms')
    cols=st.columns(3)
    with cols[0]:metric('Anomaly events',len(w.anomalies['events']) if w.anomalies else None)
    with cols[1]:metric('Highest severity',max((e['severity'] for e in (w.anomalies['events'] if w.anomalies else [])),key=lambda s:{'low':0,'medium':1,'high':2,'critical':3}[s],default='None detected'))
    with cols[2]:metric('AI report',w.ai_report['generation_status'].replace('_',' ').title() if w.ai_report else 'Not generated')
    st.caption('Traffic cards show the first interface scope. Select other scopes in Analytics; interfaces are never summed.')
    cols=st.columns(3)
    with cols[0]:nav_button('Explore Analytics','Analytics','overview_analytics',True)
    with cols[1]:nav_button('Investigate Anomalies','Anomalies','overview_anomalies')
    with cols[2]:nav_button('Create AI Report','AI Reports','overview_reports')
    downloads()

@st.fragment(run_every='2s')
def live_panel():
    info=w.sync_live()
    if not info:return
    st.subheader('Live collection')
    cols=st.columns(3)
    with cols[0]:metric('Collected samples',info['sample_count'])
    with cols[1]:metric('Elapsed',info['elapsed_seconds'],'s')
    with cols[2]:metric('Collection state',info['status'].title())
    rows=provisional_rows(w.live.get_samples(100),w.live.config.interval)
    if rows:
        latest=rows[-1];st.caption('Last sample: '+latest['timestamp_utc']+' · Provisional values; finalized analytics are calculated after collection.')
        cols=st.columns(3)
        with cols[0]:metric('Receive',latest['rx_throughput_mbps'],'Mbps',help='Waiting for an initial counter baseline when unavailable.')
        with cols[1]:metric('Transmit',latest['tx_throughput_mbps'],'Mbps')
        with cols[2]:metric('CPU',latest['cpu_percent'],'%')
        draw(rows,['rx_throughput_mbps','tx_throughput_mbps'],'Live traffic','Mbps',provisional=True)
    else:st.info('Waiting for the first completed sample.')
    if st.button('STOP monitoring',disabled=not w.active(),type='primary',key='stop_live'):
        try:w.stop();st.rerun()
        except Exception as error:error_message(error)
    if not w.active():
        if not info['finalized'] or not w.raw_path:st.error('Collection could not be finalized with usable network samples. Choose an active interface and start a new session.');return
        st.success('Collection has stopped. Completed samples are saved.')
        st.caption('Next: click Run Analysis below. Validation has finished; analytics will run only when requested.')


def collection():
    st.title('Data Collection');st.write('Collect measurements here, then run one analysis to prepare statistics and anomaly evidence.')
    if w.active():live_panel();return
    hosted=os.getenv('SUITE_HOSTED')=='1'
    if hosted:st.info('Hosted environment: upload measurements from your own machine. This server cannot monitor your laptop; live collection and probes are disabled.')
    sources=['Historical CSV'] if hosted else ['Live Monitoring','Historical CSV']
    source=st.radio('Data source',sources,index=0 if hosted else (1 if w.source=='Historical CSV' else 0),horizontal=True,key='source_choice')
    if source=='Live Monitoring':
        st.caption('Measures this computer and one selected network interface. It does not directly monitor telecom operator infrastructure.')
        interfaces=[i for i in collector.discover_interfaces() if i['available'] and i['is_up'] and i['counter_available']]
        if not interfaces:st.warning('No active interface with counters was found. Enable a network interface or use Historical CSV.')
        else:
            if st.button('Detect Wi-Fi interface'):
                try:st.session_state.preferred_interface=collector.select_wifi_interface()['name'];st.success('Wi-Fi interface selected: '+st.session_state.preferred_interface)
                except Exception:st.info('Automatic Wi-Fi discovery is unavailable. Select an active interface below.')
            names=[i['name'] for i in interfaces];preferred=st.session_state.get('preferred_interface')
            with st.form('live_configuration_'+str(st.session_state.view_epoch)):
                interface=st.selectbox('Network interface',names,index=names.index(preferred) if preferred in names else None,placeholder='Choose an authorized interface',help='Select your authorized interface. Loopback measures local traffic; virtual interfaces may be VPN/tunnel traffic.')
                cols=st.columns(2)
                with cols[0]:interval=st.number_input('Sampling interval (seconds)',min_value=1,max_value=60,value=5)
                with cols[1]:duration=st.number_input('Maximum duration (seconds)',min_value=5,max_value=1800,value=120,step=5)
                with st.expander('Optional latency probe'):
                    probe=st.text_input('Authorized probe target',help='Leave blank to keep all external probes disabled.')
                    probe_auth=st.checkbox('I authorize ICMP probes to this target.',value=False)
                st.caption('Use around two minutes at five-second intervals for a useful rolling baseline. Starting a session clears the current on-screen results; saved reports remain local.')
                start=st.form_submit_button('GO — start monitoring',type='primary',disabled=w.busy)
            if start:
                try:w.start(interface,interval,duration,probe.strip() or None,probe_auth);st.rerun()
                except Exception as error:error_message(error)
        if w.live:live_panel()
    else:
        st.caption('Upload previously collected counters or metrics. The file stays local; AI generation requires a separate authorized action.')
        with st.expander('Supported CSV format and template',expanded=not bool(w.raw_path)):
            st.write('Historical format: schema_version=historical-1.0; dataset_kind=counters or metrics; host_id, session_id, interface_name, data_source and timezone-aware timestamp_utc are required. Use data_source=historical or synthetic.')
            st.write('Counters: include at least one of bytes_recv, bytes_sent, packets_recv, packets_sent, errin, errout, dropin or dropout. Metrics: provide supported Mbps, packet/event rates, percentages or typed probe measurements. Do not mix cumulative counters and existing rates.')
            st.caption('Whole counters use nonnegative integers; throughput is decimal Mbps, resources are percentages and latency is milliseconds. Missing values stay blank. The complete 39-column Phase 1 raw format is also supported. Maximum upload: 20 MB / 50,000 rows.')
            template='schema_version,dataset_kind,host_id,session_id,interface_name,data_source,timestamp_utc,bytes_recv,bytes_sent,cpu_percent\nhistorical-1.0,counters,demo-host,demo-session,interface-a,synthetic,2026-01-01T00:00:00Z,1000000,500000,20\nhistorical-1.0,counters,demo-host,demo-session,interface-a,synthetic,2026-01-01T00:00:05Z,6000000,3000000,25\nhistorical-1.0,counters,demo-host,demo-session,interface-a,synthetic,2026-01-01T00:00:10Z,11000000,5500000,22\n'
            st.download_button('Download synthetic format template',template,file_name='synthetic_network_template.csv',mime='text/csv',on_click='ignore')
        uploaded=st.file_uploader('Historical network CSV',type=['csv'],max_upload_size=20,key='upload_'+str(st.session_state.view_epoch))
        if st.button('Validate & select CSV',disabled=uploaded is None or w.busy,type='primary'):
            try:
                with st.spinner('Validating CSV content'):w.upload(uploaded.getvalue(),uploaded.name)
                st.success('CSV validated and selected. Review the results, then run analysis.')
            except Exception as error:error_message(error)
    if w.raw_path:
        if w.last_error:st.error(w.last_error)
        quality_summary()
        if w.source=='Historical CSV' and w.validation and any(m in w.validation['quality']['available_metrics'] for m in ('probe_rtt_ms','probe_loss_percent')) and not w.options.probe_target_alias:st.info('Probe samples are present, but target identity is not in this CSV format. If they share one compatible target per session/interface, enter an opaque target alias in Analysis settings. Otherwise probe detection remains unassessed.')
        settings()
        if st.button('Run Analysis',type='primary',disabled=w.busy or bool(w.validation and w.validation['quality']['status']=='failed')):run_analysis()
        if w.analytics:nav_button('Continue to Analytics','Analytics','continue_analytics',True)
        downloads()


def settings():
    with st.expander('Analysis settings'):
        st.caption('Demonstration thresholds are configurable backend rules, not service agreements. Applying settings clears analytical and AI results for this dataset.')
        with st.form('analysis_settings'):
            window=st.selectbox('Summary window (seconds)',[10,30,60,300],index=[10,30,60,300].index(w.options.window_seconds))
            baseline=st.number_input('Minimum previous observations',min_value=2,max_value=100,value=w.options.baseline_observations)
            z=st.number_input('Statistical Z-score threshold',min_value=.1,max_value=20.,value=w.options.z_threshold,step=.1)
            gap=st.number_input('Maximum continuous measurement gap (seconds)',min_value=1.,max_value=3600.,value=w.options.max_gap_seconds)
            alias=st.text_input('Historical probe target alias (optional)',value=w.options.probe_target_alias or '',help='An opaque label asserting one compatible probe target per session/interface; never an address to contact.')
            apply=st.form_submit_button('Apply settings')
        if apply:
            try:w.configure(Options(window,baseline,z,gap,alias.strip() or None));st.success('Settings applied. Run analysis to refresh the results.')
            except Exception as error:error_message(error)


def analytics_page():
    st.title('Analytics');st.write('Explore validated measurements. Unavailable values are not zero or proof of healthy performance.')
    if not prerequisites(False):return
    entries=w.analytics['network_analytics'];index=st.selectbox('Interface scope',range(len(entries)),format_func=lambda i:entries[i]['scope']['interface_name']+' · '+entries[i]['scope']['session_id'][:12],key='analytics_scope_'+str(w.generation))
    entry=entries[index];rows=scope_rows(entry['scope']);tabs=st.tabs(['Traffic','Network quality','Host resources','Relationships & coverage'])
    with tabs[0]:
        cols=st.columns(3)
        with cols[0]:metric('Observed received',entry['observed_totals']['rx_decimal_MB'],'MB')
        with cols[1]:metric('Observed transmitted',entry['observed_totals']['tx_decimal_MB'],'MB')
        with cols[2]:metric('Peak receive',entry['metrics']['rx_throughput_mbps']['statistics']['maximum'],'Mbps')
        draw(rows,['rx_throughput_mbps','tx_throughput_mbps'],'Receive and transmit throughput','Mbps')
        st.caption('Rates use valid intervals only. Historical metric-only data has no invented exact traffic totals.')
        with st.expander('Packet activity and throughput statistics'):
            draw(rows,['rx_packets_per_second','tx_packets_per_second'],'Packet activity','packets/s')
            st.dataframe(dataframe([{'Metric':m.replace('_',' '),'Sample mean':s['statistics']['mean'],'Weighted mean':s['time_weighted_mean'],'P95':s['statistics']['p95'],'Peak':s['statistics']['maximum'],'Unit':s['unit'],'Valid samples':s['statistics']['count']} for m,s in entry['metrics'].items()]),hide_index=True,width='stretch')
    with tabs[1]:
        probes=entry['probes']
        if not probes:
            disabled=bool(rows) and all(r.get('probe_status')=='disabled' for r in rows)
            st.info('Latency and probe loss were not measured: optional probes were disabled for this capture.' if disabled else 'No compatible latency or probe-loss series is available for this scope. Review probe status and target identity.')
            st.write('Wi-Fi traffic counters measure bytes and packets on your Mac. They do not measure a remote destination’s response time or end-to-end packet loss.')
            with st.expander('How to measure latency and probe loss'):
                st.write('For a new capture, open Data Collection → Live Monitoring → Optional latency probe. Enter a target you are authorized to probe, tick the ICMP authorization box, then start monitoring and run analysis after it stops. Existing captures cannot gain measurements retroactively.')
                st.caption('Use your router to assess the local Wi-Fi path, or an authorized remote target for a wider path. ICMP can be blocked or deprioritized, so missing replies do not establish application packet loss. No probe is enabled automatically.')
            nav_button('Open Data Collection','Data Collection','quality_to_collection')
        else:
            pi=st.selectbox('Probe measurement series',range(len(probes)),format_func=lambda i:probes[i]['measurement_type']+' · '+probes[i]['target_scope'],key='probe_series_'+str(w.generation))
            probe=probes[pi];cols=st.columns(3)
            with cols[0]:metric('Mean latency',probe['latency']['statistics']['mean'],'ms')
            with cols[1]:metric('P95 latency',probe['latency']['statistics']['p95'],'ms')
            with cols[2]:metric('Count-weighted probe loss',probe['counts']['overall_loss_percent'],'%')
            compatible=[r for r in rows if r['probe_type']==probe['measurement_type'] and (not probe['target_scope'].startswith('unknown_target_row_') or str(r['input_row_number'])==probe['target_scope'].removeprefix('unknown_target_row_'))]
            draw(compatible,['probe_rtt_ms'],'Probe latency','ms');draw(compatible,['probe_loss_percent'],'Probe loss samples','%')
            st.caption('Latency sample count: '+str(probe['latency']['statistics']['count'])+'. Small-sample percentiles are exploratory.')
            st.caption('Loss aggregates actual attempts; sample percentages are not blindly averaged. ICMP silence does not prove application packet loss.')
        with st.expander('Interface errors, drops and capacity'):
            draw(rows,['rx_errors_per_second','tx_errors_per_second'],'Interface errors','events/s')
            draw(rows,['rx_drops_per_second','tx_drops_per_second'],'Interface drops','events/s')
            if entry['capacities']:
                ci=st.selectbox('Capacity basis',range(len(entry['capacities'])),format_func=lambda i:str(entry['capacities'][i]['capacity_mbps'])+' Mbps · '+entry['capacities'][i]['interpretation'])
                basis=entry['capacities'][ci];compatible=[r for r in rows if (r.get('capacity_mbps'),r.get('capacity_source'),r.get('capacity_scope'))==(basis['capacity_mbps'],basis['source'],basis['interpretation'])]
                draw(compatible,list(a.UTIL),'Capacity-based bandwidth utilization','%')
            else:st.info('Bandwidth utilization is unavailable because no compatible capacity was supplied.')
    with tabs[2]:
        host=next(h for h in w.analytics['host_analytics'] if all(h['scope'][k]==entry['scope'][k] for k in a.SCOPE[:3]));hostrows=scope_rows(host['scope'],host=True)
        cols=st.columns(3)
        for column,m,label in zip(cols,['cpu_percent','memory_percent','storage_percent'],['Average CPU','Average memory','Average storage']):
            with column:metric(label,host['metrics'][m]['statistics']['mean'],'%')
        draw(hostrows,['cpu_percent','memory_percent'],'CPU and memory utilization','%');draw(hostrows,['storage_percent'],'Storage utilization','%')
        st.caption('Host measurements are deduplicated across interfaces. High resource usage alone does not establish a network-related cause.')
    with tabs[3]:
        st.dataframe(dataframe([{'Metric':m.replace('_',' '),'Trend':s['trend']['classification'].replace('_',' '),'Slope / second':s['trend']['slope_per_second'],'Availability':s['availability'],'Coverage %':s['coverage']['valid_observation_percent']} for m,s in entry['metrics'].items()]),hide_index=True,width='stretch')
        st.dataframe(dataframe([{'Pair':' vs '.join(c['metrics']),'Pearson coefficient':c['coefficient'],'Paired observations':c['paired_count'],'Status':c['availability']} for c in entry['correlations']]),hide_index=True,width='stretch')
        available=[c for c in entry['correlations'] if c['coefficient'] is not None]
        if available:
            selected_relation=st.selectbox('Explore a metric relationship',available,format_func=lambda c:' vs '.join(c['metrics']))
            figure=correlation_chart(rows,selected_relation)
            if figure is not None:st.plotly_chart(figure,width='stretch',key='relationship_'+str(w.generation))
            st.caption('Backend Pearson coefficient: '+str(selected_relation['coefficient'])+' · valid paired observations: '+str(selected_relation['paired_count'])+'. Scatter is bounded to the latest 2,000 valid pairs.')
        else:st.info('No compatible relationship had sufficient paired observations and variation for a correlation coefficient.')
        st.caption('Correlation is exploratory and does not establish causation. Peaks are not automatically anomalies.')
        with st.expander('Peak periods and analytical evidence'):
            peaks=[{'Metric':m,'Window start':v['window_start_utc'],'Average':v['average'],'Unit':v['unit']} for m,v in entry['peak_periods'].items() if v]
            if peaks:st.dataframe(dataframe(peaks),hide_index=True,width='stretch')
            st.dataframe(dataframe([{'Evidence ID':e['evidence_id'],'Metric / section':e.get('metric',e['statistic_type'])} for e in w.analytics['evidence']]),hide_index=True,width='stretch')
        quality_summary()
    downloads()


def anomalies_page():
    st.title('Anomalies');st.write('Inspect configured or statistically unusual observations. Severity does not prove operational impact or a root cause.')
    if not prerequisites():return
    report=w.anomalies;cols=st.columns(3)
    with cols[0]:metric('Total events',len(report['events']))
    with cols[1]:metric('Sustained events',report['summary']['sustained_anomalies'])
    with cols[2]:metric('Point events',report['summary']['point_anomalies'])
    with st.expander('Detection coverage and limitations',expanded=not bool(report['events'])):
        st.dataframe(dataframe([{'Metric':c['metric'],'Status':c['coverage']['availability'],'Valid observations':c['coverage']['valid_observations'],'Threshold checks':c['coverage']['threshold_evaluated'],'Statistical checks':c['coverage']['statistical_evaluated']} for c in report['detection_coverage']]),hide_index=True,width='stretch')
        st.caption('Short sessions may not contain the ten previous compatible observations needed for rolling detection. Missing/unsupported data is not a healthy result.')
    if not report['events']:st.info('No anomalies detected within the evaluated measurements and configured rules.');downloads();return
    cols=st.columns(2)
    with cols[0]:severity=st.multiselect('Severity',sorted({e['severity'] for e in report['events']}));category=st.multiselect('Category',sorted({e['category'] for e in report['events']}))
    with cols[1]:status=st.multiselect('Event status',sorted({e['status'] for e in report['events']}));method=st.multiselect('Detection method',sorted({m for e in report['events'] for m in e['detection_methods']}))
    events=filtered_events(report,severity,category,status,method);st.caption(f'Showing {len(events)} of {len(report["events"])} events. Filters do not change detection results.')
    if not events:st.info('No events match these filters. Clear a filter to see more.');return
    st.dataframe(dataframe([{'Event':e['event_id'],'Metric':e['metric'],'Severity':e['severity'],'Status':e['status'],'Start (UTC)':e['start_timestamp_utc'],'Maximum':e['maximum_observed_value'],'Unit':e['unit']} for e in events]),hide_index=True,width='stretch')
    selected=st.selectbox('Inspect event',events,format_func=lambda e:e['metric'].replace('_',' ')+' · '+e['severity']+' · '+e['start_timestamp_utc'])
    st.subheader(selected['metric'].replace('_',' ').title());st.write('Severity: '+selected['severity'].title()+' · '+selected['severity_reason'])
    st.write('Status: '+selected['status'].replace('_',' ')+' · '+selected['classification'].replace('_',' '))
    st.caption(f"Observed abnormal span: {selected['observed_abnormal_duration_seconds']:.3f} seconds across {selected['abnormal_observations']} abnormal observations. This is not proven service downtime.")
    supporting=[e for e in report['evidence'] if e['event_id']==selected['event_id']]
    st.dataframe(dataframe([{'Evidence ID':e['evidence_id'],'Observed value':e['observed_value'],'Unit':e['unit'],'Timestamp':e['timestamp_utc'],'Threshold':next((d['threshold'] for d in e['detections'] if d['method']=='threshold'),None),'Baseline mean':e.get('baseline',{}).get('baseline_mean'),'Baseline SD':e.get('baseline',{}).get('baseline_standard_deviation'),'Z-score':e.get('baseline',{}).get('z_score')} for e in supporting]),hide_index=True,width='stretch')
    scope=selected['scope'];rows=scope_rows(scope,host=scope.get('scope_type')=='host')
    if scope.get('measurement_type'):rows=[r for r in rows if r['probe_type']==scope['measurement_type']]
    if scope.get('capacity_mbps'):rows=[r for r in rows if r.get('capacity_mbps')==scope['capacity_mbps'] and r.get('capacity_source')==scope['capacity_source'] and r.get('capacity_scope')==scope['capacity_scope']]
    thresholds=sorted({d['threshold'] for e in supporting for d in e['detections'] if d['method']=='threshold'})
    draw(rows,[selected['metric']],'Event measurement and observed span',selected['unit'],event=selected,thresholds=thresholds)
    if selected['metric']=='probe_loss_percent':st.caption('The chart shows source probe-loss samples; event severity uses count-weighted windows, not individual sample percentages.')
    with st.expander('Recovery, references and related observations'):
        st.write('Recovery confirmed: '+(selected['recovery_timestamp_utc'] or 'Not confirmed'))
        for e in supporting:st.caption(e['evidence_id']+' · analytical references: '+', '.join(e['analytics_evidence_ids']))
        related=[r for r in report['related_observations'] if selected['event_id'] in r['event_ids']]
        if related:st.dataframe(dataframe([{'Related events':', '.join(r['event_ids']),'Overlap start':r['overlap_start_utc'],'Overlap end':r['overlap_end_utc']} for r in related]),hide_index=True,width='stretch')
        else:st.caption('No compatible related event was identified.')
    nav_button('Continue to AI Reports','AI Reports','anomaly_to_ai',True);downloads()


def saved_report_review():
    report=w.ai_report
    if not report or not report.get('ai_interpretation'):return []
    return validate_response(report['ai_interpretation'],report['prepared_evidence']).get('errors',[])


def report_bytes():
    data=w.download('ai_md')
    issues=saved_report_review()
    if issues:
        notice='# Review required\n\nThis saved AI interpretation failed the current evidence review. Do not rely on its conclusions until regenerated. Source measurements are retained.\n\n'+'\n'.join('- '+issue for issue in issues)+'\n\n---\n\n'
        return notice.encode('utf-8')+data
    return data


def report_actions():
    if not w.ai_report:return
    try:data=report_bytes()
    except (p.ValidationError,OSError):
        st.warning('The saved report is missing or changed. Generate a new report before previewing or downloading it.');return
    issues=saved_report_review()
    if issues:st.warning('This saved AI interpretation needs review under the current evidence checks. Source measurements remain available. Regenerate before relying on its conclusions.')
    cols=st.columns(2)
    with cols[0]:st.download_button('Download AI report (.md)' if w.ai_report['generation_status']=='generated' else 'Download source summary (.md)',data,file_name='network_report.md',mime='text/markdown',key='direct_report_download',on_click='ignore',width='stretch')
    with cols[1]:nav_button('Preview saved report','Report Preview','open_report_preview',True)


def report_preview():
    st.title('Report Preview')
    st.caption('Saved report for the current analysis. Previewing or downloading never calls Gemini.')
    if not w.ai_report:st.info('Generate a report in AI Reports first.');nav_button('Open AI Reports','AI Reports','preview_to_generate',True);return
    try:data=report_bytes()
    except (p.ValidationError,OSError):st.error('This report is missing, changed or belongs to another analysis. Generate a new report.');return
    report=w.ai_report
    if report['generation_status']!='generated':st.warning('AI generation did not complete. This is the deterministic source summary, not an accepted AI report.')
    st.download_button('Download this report (.md)',data,file_name='network_report.md',mime='text/markdown',key='preview_download',on_click='ignore')
    issues=saved_report_review()
    if issues:
        st.warning('Review required: this older interpretation does not pass the current evidence checks. Recovery was not observed; a point anomaly does not prove a transient problem.')
        for issue in issues:st.write(issue)
    st.markdown(data.decode('utf-8'),unsafe_allow_html=False)


def ai_page():
    st.title('AI Reports');st.write('Turn validated evidence into a concise report and investigation actions. Facts stay distinguishable from AI interpretation.')
    if not prerequisites():return
    try:key,config=provider_environment();config.validate()
    except Exception:
        st.error('Gemini configuration is unavailable or invalid. Check the project’s ignored .env file. Analytical results are preserved.');downloads();return
    st.caption('Provider: Google Gemini · Model: '+config.model+' · '+('Key configured' if key else 'Key not configured'))
    if not key:st.warning('Configure GEMINI_API_KEY in the project’s ignored .env file, then refresh this page. Analytics remain available.')
    st.write('This action sends only bounded, sanitized analytical facts and selected events to Google Gemini. Raw CSVs, credentials, original host labels and probe addresses stay local. Provider quotas apply.')
    auth=st.checkbox('I authorize sharing this dataset’s sanitized evidence with Google Gemini.',value=False,key='ai_auth_'+str(w.generation))
    if st.button('Generate AI Report',type='primary',disabled=not key or not auth or w.busy):
        try:
            with st.status('Generating report',expanded=True) as status:
                report=w.generate(authorized=auth,progress=lambda text:st.write(text));status.update(label='Report ready' if report['generation_status']=='generated' else 'AI generation unavailable',state='complete' if report['generation_status']=='generated' else 'error',expanded=False)
        except Exception as error:error_message(error)
    if not w.ai_report:st.info('No AI report generated for this analysis. Review the sharing notice and authorize generation when ready.');return
    report_actions()
    report=w.ai_report;st.caption('Generation: '+report['generation_status']+' · Validation: '+report['validation']['status']+' · '+report['provider_provenance'])
    response=report['ai_interpretation']
    if not response:
        failure=report.get('failure_code');st.warning({'rate_limited':'Gemini reached its quota. Wait for the provider reset before explicitly retrying.','invalid_credentials':'Gemini rejected the key. Check the local configuration.','model_unavailable':'The configured model is unavailable. Review GEMINI_MODEL.','provider_timeout':'Gemini timed out. Your analytical results are preserved.','unsupported_ai_response':'The AI response failed evidence validation. Unsupported claims were not published.','invalid_or_truncated_ai_response':'Gemini returned an incomplete or invalid report. It was not published; collected measurements and anomaly evidence are preserved.'}.get(failure,'AI generation did not complete. The deterministic source summary remains available for download.'))
        errors=report.get('validation',{}).get('errors',[])
        coverage_errors=[error for error in errors if error.startswith(('Missing event explanations:','Duplicate event explanations:','Unexpected event explanations:','Event explanation coverage mismatch:','Event explanation key and event_id'))]
        if coverage_errors:
            expected=len(report['prepared_evidence']['payload']['events'])
            st.error(f'Gemini did not explain all {expected} selected anomalies exactly once. The incomplete AI report was withheld; your measurements and detected events are preserved.')
        if errors:
            with st.expander('Why this AI report was rejected'):
                for error in errors:st.write(error)
                st.caption('Only a response that passes every evidence check is published. Regenerate explicitly after reviewing this message; navigation and downloads do not retry Gemini.')
        if report.get('retry_after_seconds') is not None:st.caption('Provider retry guidance: '+str(report['retry_after_seconds'])+' seconds.')
    else:
        st.success(f"Explained {len(response['anomaly_explanations'])} of {len(report['prepared_evidence']['payload']['events'])} selected anomalies, exactly once each.")
        st.subheader('Executive summary');st.write(response['executive_summary']);st.caption('AI interpretation — structured numerical claims and event fields were checked, but prose is not a confirmed causal conclusion.')
        tabs=st.tabs(['Findings','Investigation actions','Explanations & limitations'])
        with tabs[0]:
            for finding in response['findings']:
                with st.container(border=True):st.subheader(finding['title']);st.write(finding['interpretation']);st.caption('Evidence: '+', '.join(finding['evidence_ids']))
            for event in response['anomaly_explanations']:st.write(event['severity'].title()+' · '+event['interpretation']);st.caption('Event: '+event['event_id']+' · '+event['status'])
        with tabs[1]:
            for action in response['recommended_actions']:
                with st.container(border=True):
                    st.subheader(action['priority'].title()+' priority');st.write(action['action']);st.write(action['reason']);st.caption('Expected investigation outcome: '+action['expected_investigation_outcome']);st.caption('Related findings: '+', '.join(action['finding_ids'])+' · Events: '+', '.join(action['event_ids']));st.caption('Evidence: '+', '.join(action['evidence_ids']))
            st.caption('These are suggestions for investigation. The application does not execute remediation.')
        with tabs[2]:
            for hypothesis in response['possible_explanations']:
                st.write('Unverified hypothesis: '+hypothesis['hypothesis']);st.caption('Status: '+hypothesis['status']);st.write('Alternatives: '+'; '.join(hypothesis['alternative_explanations']));st.write('Missing information: '+'; '.join(hypothesis['missing_information']));st.write('Verification: '+'; '.join(hypothesis['verification_steps']))
            for limitation in report['prepared_evidence']['payload']['limitations']:st.write('• '+limitation)
        with st.expander('Verified source values and report traceability'):
            st.dataframe(dataframe([{**fact,'value':'Unavailable' if fact['value'] is None else str(fact['value'])} for fact in report['prepared_evidence']['payload']['facts']]),hide_index=True,width='stretch');st.caption('Dataset: '+report['dataset_id']+' · Report: '+report['report_id'])
    downloads()

with st.sidebar:
    st.header('Network Intelligence');st.caption('Local analysis workspace')
    st.radio('Navigate',PAGES,key='page',label_visibility='collapsed')
    st.divider();st.write('Current stage');st.write(w.stage)
    st.caption('Source: '+(w.source or 'Not selected'))
    if w.dataset_id:st.caption('Dataset: '+w.dataset_id.removeprefix('dataset_')[:12])
    if w.active() and st.button('STOP monitoring',key='sidebar_stop',type='primary'):
        try:w.stop();st.rerun()
        except Exception as error:error_message(error)
    st.divider()
    reset=st.checkbox('Clear the current workspace; saved reports remain local.',key='reset_confirm_'+str(w.generation)+'_'+str(st.session_state.view_epoch))
    if st.button('New Analysis',disabled=w.active() or w.busy or not reset):
        try:w.reset();st.session_state.view_epoch+=1;st.session_state.pending_page='Data Collection';st.rerun()
        except Exception as error:error_message(error)
    st.caption('Local data stays local. AI sharing requires an explicit authorized action.')

if w.validation and 'synthetic' in w.validation['quality']['data_sources'] and st.session_state.page!='Data Collection':st.info('Synthetic dataset — controlled test measurements, not a live network incident.')

{'Overview':overview,'Data Collection':collection,'Analytics':analytics_page,'Anomalies':anomalies_page,'AI Reports':ai_page,'Report Preview':report_preview}[st.session_state.page]()
