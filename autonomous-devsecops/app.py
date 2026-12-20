"""Local Streamlit control room for the existing DevSecOps backend."""
from collections import Counter
from dataclasses import asdict
import json
import os
from pathlib import Path
import streamlit as st
import dashboard as ui
from backend.completion import completion_rows
from scanners.image_scan import scan_demo_image
from operations.docker_runtime import build_demo

st.set_page_config(page_title='DevSecOps · Control Room',page_icon='◈',layout='wide',initial_sidebar_state='expanded')
st.markdown('''<style>
@font-face{font-family:Outfit;src:url("app/static/Outfit.ttf") format("truetype");font-weight:100 900;font-style:normal;font-display:swap}
@font-face{font-family:Franie;src:local("Franie");font-weight:100 900;font-style:normal;font-display:swap}
:root{font-family:Outfit,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
[data-testid="stAppViewContainer"],[data-testid="stSidebar"],input,textarea,button{font-family:Outfit,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
h1,h2,h3,[data-testid="stMetricValue"]{font-family:Franie,Outfit,"Arial Black",sans-serif!important}
h2,h3{font-weight:800!important}
[data-testid="stAppViewContainer"]{font-size:18px}
[data-testid="stMarkdownContainer"] p,[data-testid="stText"],label p,button p{font-size:1.08rem!important;line-height:1.6}
[data-testid="stCaptionContainer"] p{font-size:.95rem!important;color:#526171}
.block-container{max-width:1280px;padding-top:1.4rem;padding-bottom:3rem}
h1{font-size:clamp(2.2rem,4.2vw,3.1rem)!important;font-weight:900!important;letter-spacing:-.04em;color:#23364a}
h2{font-size:1.65rem!important;letter-spacing:-.025em}h3{font-size:1.25rem!important}
[data-testid="stMetric"]{background:#F4EBE6;border:1px solid #d5d1c9;border-radius:16px;padding:18px;box-shadow:0 4px 16px #0051a208}
[data-testid="stMetricValue"]{font-size:2rem;font-weight:800;color:#0051A2}
div.stButton>button{border-radius:10px;font-weight:600;min-height:42px}
[data-testid="stSidebar"]{border-right:1px solid #d5d1c9}
[data-testid="stExpander"]{border-radius:12px;background:#F4EBE6}
[data-testid="stAppViewContainer"],[data-testid="stHeader"],[data-testid="stSidebar"],
[data-testid="stFileUploaderDropzone"],[data-testid="stAlertContainer"]{background-color:#F4EBE6}
input,textarea,[data-baseweb="select"]>div{background-color:#F4EBE6!important}
</style>''',unsafe_allow_html=True) # Static theme; project data is never interpolated.

if os.getenv('SUITE_ACTIVE')=='1':
    st.markdown('<style>.stApp,h1,h2,h3{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important}.hero-eyebrow,.sidebar-brand{color:#0F766E!important}.hero-mark,button[kind="primary"]{background:#0F766E!important;color:white!important;border-color:#0F766E!important}[data-testid="stAppViewContainer"],[data-testid="stHeader"],[data-testid="stSidebar"],input,textarea,[data-baseweb="select"]>div{background-color:#F8FAFC!important;color:#0F172A!important}h1,h2,h3{color:#0F172A!important}[data-testid="stMetric"],[data-testid="stExpander"]{background:#FFFFFF!important;border-color:#E2E8F0!important}[data-testid="stMetricValue"]{color:#0F766E!important}</style>',unsafe_allow_html=True)

if '_next_section' in st.session_state:st.session_state['section']=st.session_state.pop('_next_section')
if st.session_state.get('section')=='Remediation':st.session_state['section']='Reports'
st.session_state['_dashboard']=ui.prepare_session(st.session_state.get('_dashboard'))
s=st.session_state['_dashboard']
PAGES=['Project Management','Overview','Security Analysis','Operations Monitoring','AI Investigation','Reports']
with st.sidebar:
    st.markdown('### ◈ DevSecOps')
    st.caption('PROJECT SECURITY WORKSPACE')
    section=st.radio('Workspace',PAGES,label_visibility='collapsed',key='section')
    st.divider()
    st.caption('CURRENT PROJECT')
    st.text(ui.clean(s.project.name) if s.project else 'No project selected')
    st.caption({'demo':'Trusted demonstration','fixtures':'Intentionally insecure · scan only','local':'Authorized local project','upload':'Uploaded project · static analysis only'}.get(s.kind,'Select a project to begin.'))
    if s.project:
        st.caption('Investigation: '+s.data.get('investigation',{}).get('status','Not Run'))
        if st.button('Clear project & uploaded files',width='stretch'):s.clear();st.rerun()
    st.caption('Local by default. Actions run only when requested.')
st.caption('DEVSECOPS / WORKSPACE')
st.title(section)
if s.project:st.caption('Project: '+ui.clean(s.project.name))
else:st.caption('Inspect, investigate and verify — with evidence at every step.')


def navigate(label,target,key):
    if st.button(label,key=key,width='stretch'):
        st.session_state['_next_section']=target
        st.rerun()


def next_steps():
    if not s.project:return
    scanned=bool(s.data.get('security'))
    st.caption('Select project  /  Scan  /  Review  /  Export')
    if not scanned:
        st.info('Ready to scan. Choose Security Analysis to begin.')
        if section!='Security Analysis':navigate('Next: scan this project','Security Analysis','next_scan')
    elif section not in ('AI Investigation','Reports'):
        a,b=st.columns(2)
        with a:navigate('Next: review with AI (optional)','AI Investigation','next_ai')
        with b:navigate('View and download reports','Reports','next_reports')


def table(rows,columns=None):
    if not rows:st.caption('No records available.');return
    if columns:rows=[{k:r.get(k) for k in columns} for r in rows]
    rows=ui.clean(rows)
    prepared=[{k:json.dumps(v) if isinstance(v,(dict,list)) else v for k,v in row.items()} for row in rows]
    st.dataframe(prepared,hide_index=True,width='stretch')


def execute(name,function,commit=None):
    try:
        with st.spinner(name+' — waiting for actual backend results…'):
            result=s.perform(name,function,commit=commit)
        return result
    except ui.ActionInProgress as error:
        st.info(str(error));return None
    except Exception as error:
        st.error(str(error) if isinstance(error,ui.DashboardError) else 'The backend action was blocked or failed. Check the selected scope, available tools, provider access and approval. Existing results have been preserved.')
        return None


def require_project():
    if not s.project:st.info('Select a project in Project Management to begin.');st.stop()


def distribution(findings):
    if not findings:return
    import plotly.graph_objects as go
    counts=Counter(f.get('severity','unknown') for f in findings)
    order=[k for k in ('critical','high','medium','low','unknown') if k in counts]
    fig=go.Figure(go.Bar(x=order,y=[counts[k] for k in order],marker_color=[{'critical':'#FB7185','high':'#F59E0B','medium':'#60A5FA','low':'#2DD4BF','unknown':'#94A3B8'}[k] for k in order]))
    fig.update_layout(height=280,margin=dict(l=10,r=10,t=20,b=10),paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',font_color='#475569',yaxis=dict(title='Observed findings',dtick=1),xaxis_title=None)
    st.plotly_chart(fig,width='stretch')
    st.caption('Finding counts by severity, before table filters. Unknown means severity was not assigned; it is not a risk score.')


def investigation_view(report):
    status=report.get('status','Not Available');st.subheader('Investigation · '+status.replace('_',' ').title())
    st.text(report.get('executive_summary','No summary returned.'))
    st.caption('Provider provenance: '+report.get('provider_execution','Not Available'))
    st.text('Collected: '+str(report.get('created_at','timestamp unavailable')))
    if status!='completed':
        reason=report.get('stop_reason','No completion reason supplied.')
        labels={'provider_rate_limit':'The AI provider returned HTTP 429: an account/model request or token allowance was reached. Collected evidence is retained; AI coverage remains incomplete.',
                'coverage_incomplete':'The model left required checks or observations unfinished. Results are partial.',
                'execution_limit_reached':'The configured time, tool-call or model-turn limit was reached.',
                'unsupported_findings_rejected':'Unsupported model conclusions were rejected. Only verified findings are shown.'}
        st.warning(labels.get(reason,'This investigation is incomplete: '+reason))
        if reason=='provider_rate_limit':
            st.caption('Each investigation can make several model calls. Repeated investigations share your provider account or project allowance. Waiting helps short-window limits; daily limits require their reset. A new key does not create a separate project or organization quota.')
            st.markdown('[Check Gemini limits](https://aistudio.google.com/usage)' if report.get('provider_name')=='gemini' or report.get('provider_execution')=='live_gemini_attempted' else '[Check Groq limits](https://console.groq.com/settings/limits)')
            if report.get('provider_rate_limits'):table([report['provider_rate_limits']])
    findings=report.get('findings',[])
    if not findings:st.info('No conclusions passed verification. This is not a secure or healthy result.')
    for index,f in enumerate(findings):
        with st.expander(f"{index+1}. {f.get('title','Finding')} · {f.get('priority','review')}"):
            st.text('Assessment: '+f.get('assessment_status','Not verified'))
            st.text(f.get('recommended_action','No recommendation supplied.'))
            st.text('Possible cause: '+str(f.get('possible_root_cause') or 'Not established'))
            for name in ('supporting_evidence_ids','contradictory_evidence_ids','alternative_explanations','missing_evidence'):
                st.caption(name.replace('_',' ').title());st.write(ui.clean(f.get(name,[])))
    st.subheader('Completed and pending')
    table(completion_rows({'investigation':report})[5:])
    st.subheader('Actual tool execution trace')
    table(report.get('tool_execution_trace',[]),['sequence','tool','arguments','selection_source','execution_status','duration_seconds','evidence_ids','cached'])
    with st.expander('Coverage, verification and limitations'):
        st.json(ui.clean({'coverage':report.get('coverage'),'verification':report.get('verification'),'limitations':report.get('limitations')}))


if s.data.get('notice'):st.info(s.data.pop('notice'))
if s.recover_action():
    st.info((s._action_name or 'An action')+' is still running. No second copy will be started.')
    if st.button('Refresh action status'):st.rerun()
    st.stop()

next_steps()

if section=='Project Management':
    st.write('Upload a project ZIP or select an authorized local directory to begin.')
    if st.session_state.get('project_input')=='Built-in':st.session_state['project_input']='ZIP upload'
    hosted=os.getenv('SUITE_HOSTED')=='1'
    if hosted:st.info('Hosted mode: authorized ZIP uploads only. Server paths and Docker runtime are unavailable.')
    mode=st.radio('Project input',['ZIP upload'] if hosted else ['ZIP upload','Local directory'],horizontal=True,key='project_input')
    if mode=='Local directory':
        st.caption('Local projects must be inside DEVSECOPS_PROJECTS_ROOT (default: the incedo-project directory). Broad host paths are blocked.')
        st.caption('For controlled runtime monitoring, select the trusted demo directory: '+str(ui.DEMO))
        value=st.text_input('Authorized project directory',placeholder='/path/to/your/project')
        authorized=st.checkbox('I am authorized to inspect and scan this local project.',key='local_authorized')
        if st.button('Select local project',type='primary',disabled=not authorized):
            result=execute('Validating local project',lambda:ui.authorized_local(value))
            if result:s.select(result,'local');st.rerun()
    else:
        try:limits=ui.ZipLimits.configured()
        except ValueError:st.error('ZIP upload limits are misconfigured. Check the DEVSECOPS_ZIP_* settings.');st.stop()
        st.caption(f'ZIP only · {limits.compressed//1024//1024} MB compressed · {limits.expanded//1024//1024} MB extracted project files · {limits.entries:,} project entries after generated folders are skipped. Uploaded code is never executed.')
        st.caption('Large projects still use bounded scanner coverage; skipped files and incomplete checks are reported.')
        uploaded=st.file_uploader('Project ZIP',type=['zip'],key='project_zip')
        consent=st.checkbox('I am authorized to upload and statically scan this project.',key='upload_authorized')
        if st.button('Extract & select ZIP',type='primary',disabled=uploaded is None or not consent):
            bar=st.progress(0,text='Checking archive…')
            def progress(phase,done,total):bar.progress(done/max(total,1),text=f'{phase}: {done:,} / {total:,}')
            def select_upload(result):
                owner,path,summary=result;s.select(path,'upload',owner);s.data['upload_summary']=summary
            result=execute('Validating and extracting ZIP',lambda:ui.extract_zip(uploaded,limits,progress),commit=select_upload)
            if result:st.rerun()
    if s.project:
        st.divider()
        if s.data.get('upload_summary'):
            summary=s.data['upload_summary'];st.success(f"Project selected. {summary.get('project_entries',summary['entries']):,} project entries retained; {summary['excluded_entries']:,} generated entries skipped.")
        if st.button('Inspect Project',type='primary'):execute('Inspecting project',lambda:ui.inspect(s))
        inspection=s.data.get('inspection')
        if inspection:
            columns=st.columns(3)
            columns[0].metric('Inspection',inspection['status'].title());columns[1].metric('Files inspected',inspection['counts']['files_inspected']);columns[2].metric('Languages',len(inspection['languages']))
            for label,field in [('Languages','languages'),('Framework indicators','framework_indicators'),('Dependency manifests','dependency_manifests'),('Deployment configuration','deployment_configs'),('CI/CD configuration','ci_cd_configs'),('Test indicators','test_files'),('Applicable checks','recommended_checks')]:
                with st.expander(label):
                    value=inspection.get(field,[])
                    if value and isinstance(value[0],dict):table(value)
                    else:
                        for item in value:st.text(ui.clean(str(item)).replace('_',' '))
                        if not value:st.caption('None detected')
            if inspection.get('warnings'):
                st.warning('Inspection completed with coverage limits: '+', '.join(inspection['warnings']))
                if 'file_size_limit' in inspection['warnings']:st.info('Some large files were skipped by the metadata inspector. This is not a crash; detected source files and technologies are still available. The full report records the coverage limits.')
            st.caption('Indicators are static observations. Detected workflow files do not establish successful CI execution.')

elif section=='Overview':
    require_project();security=s.data.get('security');ops=s.data.get('operations');ai=s.data.get('investigation')
    st.subheader('Progress checklist')
    table(completion_rows(s.data))
    rows=st.columns(3 if s.kind=='demo' else 2)
    rows[0].metric('Observed findings',len(security['findings']) if security else 'Not Run')
    rows[1].metric('AI investigation',ai['status'].replace('_',' ').title() if ai else 'Optional · not started')
    if s.kind=='demo':rows[2].metric('Runtime incidents',len(ops['incidents']) if ops else 'Not collected')
    if s.kind not in ('demo','fixtures'):st.caption('Uploaded/local project: source analysis and AI review are available. Runtime monitoring requires a separately registered trusted application.')
    if security:
        completed=sum(r['status'].startswith('completed_') for r in security['scanner_results'])
        failed=sum(r['status'] not in ('completed_with_findings','completed_without_findings','not_applicable') for r in security['scanner_results'])
        st.caption(f"Security coverage: {completed} scanners completed · {failed} failed/unavailable · collection {security['overall_status']}.")
        distribution(security['findings'])
    else:st.info('No security scan has run for this selected project.')
    if ops:
        last=ops['monitoring']['samples'][-1] if ops['monitoring']['samples'] else {}
        st.write('Latest application health:',ui.clean((last.get('health') or {}).get('data')))
        st.write('Container state:',ui.clean((ops.get('container_inspection') or {}).get('data')))
    st.subheader('CI/CD evidence')
    workflows=(s.data.get('inspection') or {}).get('ci_cd_configs',[])
    if workflows:table(workflows)
    else:st.caption('No workflow configuration detected. This is separate from the security scan.')
    st.caption('Hosted workflow execution: Not Available. This dashboard does not trigger external CI.')
    choices=ui.pipeline_options(s)
    if choices:
        selected=st.selectbox('Historical local CI report',choices,format_func=lambda p:p.name)
        if st.button('Load local CI evidence'):execute('Reading local CI evidence',lambda:ui.load_pipeline(s,selected))
    if s.data.get('pipeline'):st.json(ui.clean(s.data['pipeline']))

elif section=='Security Analysis':
    require_project();st.write('Run the existing local scanners against a bounded private snapshot. Secret values are redacted before display.')
    with st.expander('Scanner guide'):
        table([
        {'Tool':'Semgrep','Used for':'Code security','Runs':'Local executable · no API key','Scope':'Nine focused Python, JavaScript/TypeScript and C/C++ rules'},
        {'Tool':'Trivy','Used for':'Dependencies + Dockerfile configuration','Runs':'Local executable · public vulnerability database downloads','Scope':'Supported manifests/lockfiles and Dockerfiles; owned images in the runtime demo'},
        {'Tool':'Gitleaks','Used for':'Potential exposed secrets','Runs':'Local executable · no API key','Scope':'Configured local rules; redacted directory scan, not Git history'}])
    st.caption('Local scanners. AI review is optional and uses your configured provider.')
    with st.expander('Check scanner installation'):
        if st.button('Check installed scanner versions'):
            health=execute('Checking trusted scanner versions',ui.scanner_health)
            if health:s.data['scanner_health']=health
        if s.data.get('scanner_health'):table(s.data['scanner_health'])


    categories=st.multiselect('Scan categories',['sast','dependency','configuration','secret'],default=['sast','dependency','configuration','secret'],format_func=lambda value:{'sast':'Code security','dependency':'Dependencies','configuration':'Configuration','secret':'Secrets'}[value],key='scan_categories')
    include_large=st.checkbox('Include larger files (up to 16 MB each)',help='For datasets and other large files. Uses up to 64 MB for the private snapshot and may take longer. Archives and unsafe files remain excluded.')
    if st.button('Run Security Scan',type='primary',disabled=not categories):
        status=st.empty()
        execute('Running selected security scanners',lambda:ui.scan(s,categories,include_large=include_large,progress=lambda category:status.info('Checking '+category+'… Results will be shared with Overview and Reports.')))
        status.empty()
    report=s.data.get('security')
    if report:
        st.success('Scan results are ready and shared with Overview and Reports. Review coverage below before drawing conclusions.')
        languages=report.get('project_metadata',{}).get('languages',[])
        if set(languages)&{'C','C/C++','C++'}:st.info('C/C++ checks include unsafe strings, local use-after-free/delete, repeated free/delete and constant array bounds. Complex aliases, cross-function lifetimes and dynamic bounds are not comprehensively covered. Use compiler analysis and sanitizers for trusted code.')
        links=st.columns(2)
        with links[0]:navigate('See scan summary','Overview','scan_to_overview')
        with links[1]:navigate('Continue to AI review (optional)','AI Investigation','scan_to_ai')
        st.subheader('Collection · '+report['overall_status'].title());table(report['scanner_results'],['tool','category','tool_version','status','duration_seconds','finding_count','reason'])
        with st.expander('Actual scanner commands and database status'):
            for item in report['scanner_results']:
                st.write(item['tool']+' · '+item['category']+' · '+item['status'])
                if item.get('command'):st.code(' '.join(item['command']),language='text')
                if item.get('database'):table([item['database']])
                for limitation in item.get('limitations',[]):st.caption(limitation)
        skipped=report.get('snapshot',{}).get('skipped',[])
        if report['overall_status']=='partial':
            st.warning('Coverage is incomplete. Skipped paths and reasons are listed below; this does not automatically mean a scanner failed.')
            if skipped:table(skipped,['path','reason'])
            if any(x.get('reason')=='file_size_limit' for x in skipped):st.info('Select Include larger files above, then rerun the scan to include files up to 16 MB. Larger files remain reported as skipped.')
        for scanner in report['scanner_results']:
            if scanner.get('reason')=='database_or_network_error':st.warning('Dependency database could not be updated or opened. Check network access and Trivy database setup, then rerun Dependencies. This category is incomplete; other findings remain available.')
        distribution(report['findings'])
        a,b,c=st.columns(3)
        severity=a.selectbox('Severity',['all','critical','high','medium','low','unknown'])
        category=b.selectbox('Category',['all']+sorted({f['category'] for f in report['findings']}))
        tool=c.selectbox('Scanner',['all']+sorted({f['tool'] for f in report['findings']}))
        query=st.text_input('Search findings',placeholder='File, package, rule or guidance').strip().casefold()
        findings=[f for f in report['findings'] if (not query or query in ' '.join(str(f.get(k) or '') for k in ('file_path','rule_id','package_name','vulnerability_id','remediation_guidance','title')).casefold()) and (severity=='all' or f['severity']==severity) and (category=='all' or f['category']==category) and (tool=='all' or f['tool']==tool)]
        if report['findings'] and not findings:st.info('Your filters hide all findings. Select Severity: all to see the detected issues.')
        if len(findings)>100:
            page_number=st.number_input('Results page',min_value=1,max_value=(len(findings)+99)//100,value=1,step=1)
            st.caption(f'{len(findings):,} matching findings · 100 per page')
            findings=findings[(page_number-1)*100:page_number*100]
        table(findings,['severity','category','tool','file_path','start_line','rule_id','vulnerability_id','package_name','affected_version','fixed_version','remediation_guidance'])
        if not report['findings']:st.info('No findings were returned by completed selected checks. Failed or skipped checks are not clean scans.')
        with st.expander('Coverage and limitations'):st.json(ui.clean({'snapshot':report['snapshot'],'limitations':report['limitations']}))
    else:st.info('Security scans have not run.')
    if s.kind=='demo' and s.data.get('runtime_target'):
        if st.button('Scan authorized container image'):
            def image_scan():
                info=ui.inspect_container(s.data['runtime_target']);result=scan_demo_image(info['image_id']);s.data['image_scan']=result;s.add_report('image-scan',result);return result
            execute('Scanning owned image',image_scan)
        if s.data.get('image_scan'):st.json(ui.clean(s.data['image_scan']),expanded=False)

elif section=='Operations Monitoring':
    require_project()
    if s.kind!='demo':
        st.info('This page checks application health, logs, CPU and memory. Runtime controls are available only for the trusted local demo directory.')
        if s.kind=='upload':st.caption('A ZIP contains files, not a running application. Uploaded code is never deployed.')
        st.write('Runtime monitoring is limited to an existing registered trusted application. Uploading source does not deploy it. Continue with Security Analysis, AI Investigation and Reports for this project.')
        navigate('Continue to security analysis','Security Analysis','ops_to_scan')
        st.stop()
    if st.button('Refresh Docker & authorized targets'):execute('Checking Docker and owned targets',lambda:ui.refresh_runtime(s))
    inventory=s.data.get('runtime_inventory')
    if inventory:
        if not inventory['engine']['available']:st.warning('Docker engine unavailable. Start Docker Desktop and refresh; no runtime values are fabricated.')
        else:st.success('Local Docker engine available')
        targets=inventory['targets']
        if targets:
            ids=[t['container_id'] for t in targets];current=s.data.get('runtime_target')
            selected=st.selectbox('Existing authorized runtime',ids,index=ids.index(current) if current in ids else 0,format_func=lambda cid:next(t['name']+' · '+t['status'] for t in targets if t['container_id']==cid))
            s.data['runtime_target']=selected
        with st.expander('Trusted demo lifecycle — explicit authorization required'):
            authorized=st.checkbox('Authorize this trusted demo image build or container creation.',key=s.generation+'lifecycle')
            if st.button('Build trusted demo image',disabled=not authorized):
                def build():result=build_demo(authorized=True);ui.refresh_runtime(s);return result
                execute('Building only the trusted demo image',build)
            images=inventory['images']
            if images:
                iid=st.selectbox('Owned demo image',[i['image_id'] for i in images],format_func=lambda v:v[:23]+'…')
                scenario=st.selectbox('Controlled scenario',['healthy','missing-config'])
                if st.button('Start controlled demo container',disabled=not authorized):
                    def start():
                        result=ui.start_runtime(s,iid,scenario,authorized);ui.refresh_runtime(s);return result
                    result=execute('Starting authorized controlled demo',start)
                    if result:st.rerun()
            remove=st.checkbox('Authorize removal of the selected container created in this session.',key=s.generation+'remove_container')
            if st.button('Remove session container',disabled=not remove or s.data.get('runtime_target') not in s.created_containers):
                def remove_selected():
                    result=ui.remove_runtime(s,remove);ui.refresh_runtime(s);return result
                result=execute('Removing only this session container',remove_selected)
                if result:st.rerun()
    else:st.info('Refresh Docker to discover existing owned targets. No runtime action runs automatically.')
    if s.data.get('runtime_target'):
        a,b=st.columns(2);duration=a.slider('Collection duration (seconds)',1,60,10);interval=b.slider('Sampling interval (seconds)',1,15,3)
        if st.button('Collect Runtime Evidence',type='primary'):execute('Collecting bounded runtime evidence',lambda:ui.collect_runtime(s,duration,interval))
    report=s.data.get('operations')
    if report:
        samples=report['monitoring']['samples'];last=samples[-1] if samples else {};health=(last.get('health') or {}).get('data') or {};container=(report.get('container_inspection') or {}).get('data') or {}
        metrics=st.columns(4);metrics[0].metric('HTTP status',health.get('http_status') or 'Unavailable');metrics[1].metric('Readiness',str(health.get('ready','Unavailable')));metrics[2].metric('Container',container.get('status','Unavailable'));metrics[3].metric('Restarts',container.get('restart_count','Unavailable'))
        st.caption('Evidence collection: '+report['overall_status']+' · unhealthy readiness is distinct from failed evidence collection.')
        import plotly.graph_objects as go
        fig=go.Figure()
        for name,label in [('cpu_percent','CPU %'),('memory_percent','Memory %')]:
            pairs=[(sample['metrics']['timestamp'],sample['metrics']['data'][name]) for sample in samples if sample['metrics'].get('data') and sample['metrics']['data'].get(name) is not None]
            if pairs:fig.add_trace(go.Scatter(x=[p[0] for p in pairs],y=[p[1] for p in pairs],mode='lines+markers',name=label))
        if fig.data:
            fig.update_layout(height=300,margin=dict(l=10,r=10,t=20,b=10),paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',font_color='#475569');st.plotly_chart(fig,width='stretch')
        with st.expander('Resource limits, response timing and cumulative I/O'):
            st.json(ui.clean({'container':container,'latest_health':health,'latest_metrics':(last.get('metrics') or {}).get('data')}))
        with st.expander('Collection coverage and limitations'):
            table([{'timestamp':sample['metrics'].get('timestamp'),'container':sample['container'].get('collection_status','Not Available'),
                    'metrics':sample['metrics'].get('collection_status','Not Available'),'health':sample['health'].get('collection_status','Not Available')} for sample in samples])
            st.write(ui.clean(report.get('limitations',[])+report['monitoring'].get('limitations',[])))
        st.subheader('Operational incidents');table(report['incidents'])
        st.subheader('Sanitized recent logs');table(report['logs'].get('data') or [],['timestamp','level','message'])
        st.caption('Recent logs only. Metrics are actual container measurements; I/O values are counters, not rates.')

elif section=='AI Investigation':
    require_project()
    from ai.investigate import load_config
    from ai.evidence import AgentLimits
    from ai.provider import provider_settings,ProviderError
    try:
        load_config();import os
        settings=provider_settings();label=settings['label'];model=ui.clean(settings['model'])
        available=bool(os.getenv(settings['key']))
    except (ValueError,OSError,ProviderError):available=False;model='Not configured';label='AI provider';settings={}
    st.caption('API endpoint: '+settings.get('endpoint','Not configured')+' · used only after your authorization.')
    st.caption(label+' configuration: '+('Available' if available else 'Missing '+settings.get('key','configuration'))+' · model: '+model)
    if settings.get('name')=='gemini':
        st.caption('Use a Google AI Studio API key from a project on the Free tier to avoid paid calls. Free-tier evidence may be used to improve Google products; quotas still apply.')
        st.markdown('[Create Gemini API key](https://aistudio.google.com/apikey) · [Check API usage and tier](https://aistudio.google.com/usage)')
    st.write('One existing LangGraph agent selects tools dynamically. Completed calls appear only after the backend returns.')
    objective=st.selectbox('Investigation objective',['security','full','operations'] if s.kind=='demo' and s.data.get('runtime_target') else ['security'])
    st.info('AI reviews evidence and can select follow-up checks. It does not automatically change your code. Provider quotas and network time can limit completion.')
    seconds=st.slider('Investigation time limit (seconds)',30,300,300 if os.getenv('SUITE_HOSTED')=='1' else 180,step=30)
    st.caption('Scope: selected project only'+(' · existing owned runtime bound' if s.kind=='demo' and s.data.get('runtime_target') else ' · runtime unavailable'))
    if st.checkbox('Show technical execution details',value=False):
        st.json(asdict(AgentLimits(duration_seconds=seconds)))
        from ai.tools import Scope,Tools
        catalog=Tools(Scope(s.project,s.pid,objective,s.data.get('runtime_target') if s.kind=='demo' else None))
        table([{'tool':item['function']['name'],'description':item['function']['description']} for item in catalog.schemas()])
        st.caption('Binary presence is not a successful scan. Each execution reports its actual status.')
        st.json(catalog.capabilities)
    consent=st.checkbox('Authorize sending bounded sanitized project evidence to '+label+'. No raw source or secret values.',key=s.generation+'ai_consent_'+settings.get('name','none'))
    cooldown=ui.cooldown_remaining(s)
    if cooldown:st.warning(f'Provider cooldown: {cooldown} seconds remaining. Existing evidence is available below. Refresh after the cooldown.')
    new_run=st.checkbox('Start a new investigation (uses '+label+' quota)',value=False) if s.data.get('investigation') else True
    if st.button('Start AI Investigation',type='primary',disabled=not available or not consent or bool(cooldown) or not new_run):execute('Running live autonomous investigation',lambda:ui.cli(s,'investigate',objective=objective,seconds=seconds,authorized=consent))
    if not (os.getenv('SUITE_HOSTED')=='1' and os.getenv('SUITE_PUBLIC_ACCESS')=='1'):
        with st.expander('Load an existing investigation for this project'):
            paths=ui.histories(s)
            if paths:
                selected=st.selectbox('Project investigation',paths,format_func=lambda p:p.parent.name)
                if st.button('Load selected investigation'):execute('Loading selected project report',lambda:ui.attach_investigation(s,selected))
            else:st.caption('No previous reports for this project.')
    if s.data.get('investigation'):
        investigation_view(s.data['investigation'])
        navigate('Next: download investigation report','Reports','ai_to_reports')
    else:st.caption('No AI result yet. Confirm authorization above, then press Start AI Investigation. Opening this page does not send an API request.')

elif section=='Reports':
    require_project()
    reports=ui.report_artifacts(s)
    if not reports:
        st.info('Run a scan or investigation to create your report.')
        navigate('Go to security scan','Security Analysis','reports_to_scan')
    else:
        st.subheader('Completed and pending')
        table(completion_rows(s.data))
        st.subheader('Collected insights')
        scan=s.data.get('security')
        if scan:
            a,b=st.columns(2)
            a.metric('Observed findings',len(scan.get('findings',[])))
            b.metric('Scan coverage',scan.get('overall_status','unavailable').title())
            table(scan.get('scanner_results',[]),['tool','category','status','finding_count','reason'])
            if len(scan.get('findings',[]))>100:st.caption('Showing the first 100 findings here. Search all findings in Security Analysis; the short PDF includes priority findings and counts the remainder.')
            for finding in scan.get('findings',[])[:100]:
                with st.expander(str(finding.get('title') or finding.get('rule_id') or 'Finding')):
                    table([{k:finding.get(k) for k in ('severity','file_path','start_line','rule_id','vulnerability_id','package_name','affected_version','fixed_version')}])
                    st.write(ui.clean(finding.get('remediation_guidance') or finding.get('description') or 'Review the scanner observation.'))
        investigation=s.data.get('investigation')
        if investigation:investigation_view(investigation)
        st.caption('Included evidence: '+', '.join(name.rsplit('-',1)[0].replace('-',' ') for name in reports))
        st.subheader('Project report')
        st.write('A 3-5 page PDF with scan outcomes, priority findings, practical remedies, completed and pending work, and concise technical notes. Additional findings remain searchable in Security Analysis.')
        body=execute('Preparing PDF',lambda:ui.pdf_export(s))
        if body:
            st.download_button('Download PDF report',body,file_name='project-security-report.pdf',mime='application/pdf',type='primary',on_click='ignore')
            st.caption(f'{len(reports)} collected artifacts · {len(body)//1024:,} KB PDF · redacted evidence')
        st.caption('Only collected results are included. Incomplete checks stay marked incomplete.')
