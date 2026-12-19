"""Bounded, readable 3-5 page report of existing redacted evidence. No new checks."""
from collections import Counter
from io import BytesIO
import json
from xml.sax.saxutils import escape
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph
from backend.completion import completion_rows
from scanners.remedies import remedy

FORMAT_VERSION='concise-runtime-remedies-v3'

BLUE=colors.HexColor('#0051A2')
INK=colors.HexColor('#23364a')
CREAM=colors.HexColor('#F4EBE6')


def build_pdf(project_name,artifacts):
    """Summarize every collected stage; prioritize six findings; never exceed five pages."""
    data={};diagnostics=[]
    mapping={'inspection':'inspection','security':'security','ai-investigation':'investigation','operations':'operations','local-ci-evidence':'pipeline','image-scan':'image_scan'}
    for name,item in artifacts.items():
        if item['mime']!='application/json':continue
        try:value=json.loads(item['body'])
        except (ValueError,UnicodeError,TypeError):continue
        label=name.rsplit('-',1)[0]
        if label in mapping and isinstance(value,dict):data[mapping[label]]=value
        elif isinstance(value,list):diagnostics.extend(x for x in value if isinstance(x,dict))
    scan=data.get('security') or {};ai=data.get('investigation') or {}
    runtime_findings=[f for f in ai.get('findings',[]) if f.get('category') in ('symptom','missing_configuration','resource_pressure','deployment_overlap')]
    findings=list(scan.get('findings') or [])
    # AI-only investigations still carry real scanner observations in their registry.
    if not findings:
        for record in ai.get('evidence',[]):
            if record.get('kind')=='security_finding':
                item=dict(record.get('data') or {});item['tool']=record.get('source','scanner')
                local=ai.get('local_component_details',{}).get(record.get('evidence_id'),{})
                item.update({k:v for k,v in local.items() if v is not None})
                item.setdefault('title','Scanner-reported '+str(item.get('category','security'))+' finding')
                findings.append(item)
    rank={'critical':0,'high':1,'unknown':2,'medium':3,'low':4}
    findings.sort(key=lambda f:(rank.get(f.get('severity'),2),f.get('file_path') or ''))
    selected=findings[:6]
    pages=3+(1 if selected else 0)+(1 if len(selected)>3 else 0)
    output=BytesIO();c=canvas.Canvas(output,pagesize=(595.28,841.89))
    c.setTitle('Project security report');c.setAuthor('DevSecOps')
    style=ParagraphStyle('body',fontName='Helvetica',fontSize=10.5,leading=14.5,textColor=INK,spaceAfter=5,splitLongWords=True)
    y=0;number=0;omitted=0
    def clean(text,cap=600):
        text=str(text).encode('cp1252',errors='replace').decode('cp1252')
        return text if len(text)<=cap else text[:cap-3]+'...'
    def human(text):return str(text).replace('_',' ')
    def para(text,*,bold=False,cap=600,size=None):
        nonlocal y,omitted
        st=ParagraphStyle('line',parent=style,fontName='Helvetica-Bold' if bold else 'Helvetica',fontSize=size or style.fontSize,leading=(size or style.fontSize)+4)
        p=Paragraph(escape(clean(text,cap)).replace('\n','<br/>'),st);w,h=p.wrap(491,700)
        if y-h<83:omitted+=1;return False
        p.drawOn(c,52,y-h);y-=h+7;return True
    def page(title):
        nonlocal y,number,omitted
        if number:
            finish();c.showPage()
        number+=1;omitted=0
        c.setFillColor(CREAM);c.rect(0,0,595.28,841.89,fill=1,stroke=0)
        c.setFillColor(BLUE);c.setFont('Helvetica-Bold',10);c.drawString(52,795,'DEVSECOPS / PROJECT REVIEW')
        y=765;para(title,bold=True,size=23,cap=90);y-=9
    def finish():
        if omitted:
            c.setFillColor(INK);c.setFont('Helvetica',9);c.drawString(52,65,'Additional detail is summarized; full evidence remains in the dashboard.')
        c.setStrokeColor(colors.HexColor('#d5d1c9'));c.line(52,51,543,51)
        c.setFillColor(INK);c.setFont('Helvetica',8);c.drawString(52,35,'Private | Scanner observations require review')
        c.drawRightString(543,35,f'{number} / {pages}')
    page('Runtime review' if ai.get('scope',{}).get('objective')=='operations' else 'Security review')
    para(project_name,bold=True,cap=160,size=15)
    para('Executive summary',bold=True,size=14)
    para(f"{len(findings)} scanner observations. Local scan: {human(scan.get('overall_status','not separately collected'))}. AI review: {human(ai.get('status','not run'))}; {len(ai.get('findings',[]))} verified conclusions.")
    if findings:para('Severity: '+', '.join(f'{k}: {v}' for k,v in Counter(f.get('severity','unknown') for f in findings).items()))
    para('Completed and pending',bold=True,size=14)
    rows=completion_rows(data)
    for row in rows[:16]:para(row['stage']+' - '+row['status'],cap=140)
    if len(rows)>16:para(f'{len(rows)-16} additional stage entries summarized in the dashboard.')
    if ai.get('executive_summary'):para(ai['executive_summary'],cap=200)
    para('A zero-finding result is not proof of security. Partial, skipped and failed checks remain incomplete. AI verification checks evidence consistency, not exploitability.',cap=250)
    for offset in range(0,len(selected),3):
        page('Priority findings')
        para(f'Showing {offset+1}-{min(offset+3,len(selected))} of {len(findings)} observations, ranked by severity. Full searchable findings remain in the dashboard.',cap=220)
        for index,item in enumerate(selected[offset:offset+3],offset+1):
            para(f"{index}. {item.get('severity','unknown').upper()} | {item.get('title') or item.get('rule_id') or 'Scanner observation'}",bold=True,cap=160)
            location=item.get('file_path') or item.get('package_name') or item.get('component_token') or 'See dashboard evidence'
            para('Location: '+str(location)+' | Lines: '+str(item.get('start_line','?'))+'-'+str(item.get('end_line','?')),cap=180)
            para('Tool: '+str(item.get('tool','scanner'))+' | Rule/advisory: '+str(item.get('rule_id') or item.get('vulnerability_id') or 'See dashboard')+' | Original severity: '+str(item.get('original_severity','unassigned')),cap=200)
            if item.get('sanitized_evidence'):para(item['sanitized_evidence'],cap=130)
            para('Remedy: '+remedy(item),cap=340)
            if item.get('references'):para('Reference: '+str(item['references'][0]),cap=150)
            y-=5
        if offset+3>=len(selected) and len(findings)>len(selected):para(f'{len(findings)-len(selected)} additional observations are omitted from this short PDF; inspect them in the dashboard before release.',bold=True,cap=200)
    page('Remedies and verification')
    para('Recommended actions',bold=True,size=14)
    actions=[]
    for item in findings:
        text=remedy(item)
        if text not in actions:actions.append(text)
    for item in runtime_findings:
        text=item.get('recommended_action')
        if text and text not in actions:actions.append(text)
    for i,text in enumerate(actions[:7],1):para(str(i)+'. '+text,cap=340)
    if len(actions)>7:para(f'{len(actions)-7} additional remedy types are available with their findings in the dashboard.')
    if not actions:para('Complete pending checks, confirm the affected scope and review any coverage limitations before interpreting the result.')
    if runtime_findings:
        para('Runtime findings',bold=True,size=14)
        for item in runtime_findings[:3]:
            para(item.get('title','Observed runtime condition'),bold=True,cap=160)
            claims=item.get('observed_problem') or []
            observations=[human('.'.join(map(str,c.get('path',[])[1:])))+' = '+str(c.get('value')) for c in claims[:4]]
            if observations:para('Observed: '+'; '.join(observations),cap=240)
            para('Assessment: '+human(item.get('assessment_status','observed'))+'. Physical causality remains unconfirmed.',cap=180)
        if len(runtime_findings)>3:para(f'{len(runtime_findings)-3} additional runtime findings remain available in the dashboard.',cap=140)
    para('Before accepting a fix',bold=True,size=14)
    para('Confirm applicability and ownership. Make the smallest reviewed change, run relevant tests, repeat the same scanner and compare results. These are recommendations; no remediation is applied automatically.',cap=270)
    if any((f.get('rule_id') or '').startswith(('c-cpp-','cpp-')) for f in findings):
        para('For trusted C/C++ code: enable compiler warnings and run owner-controlled tests with AddressSanitizer and UndefinedBehaviorSanitizer. Exercise cleanup paths, empty buffers and boundary indices. Uploaded code is never compiled or executed by this dashboard.',cap=330)
    page('Technical notes and coverage')
    scanner_results=scan.get('scanner_results',[])
    if not scanner_results:
        scanner_results=[{'tool':r.get('source'),'category':r.get('data',{}).get('category'),
                          'status':r.get('data',{}).get('scanner_status'),'tool_version':r.get('data',{}).get('tool_version'),
                          'finding_count':r.get('data',{}).get('finding_count')} for r in ai.get('evidence',[]) if r.get('kind')=='scan_summary']
    for row in scanner_results[:6]:
        para(str(row.get('tool','scanner'))+' / '+str(row.get('category','check'))+' - '+human(row.get('status','unavailable'))+' | version '+str(row.get('tool_version','unavailable'))+' | findings '+str(row.get('finding_count','not assessed')),bold=True,cap=210)
        if row.get('command'):para('Command: '+' '.join(map(str,row['command'])),cap=200)
        if row.get('reason'):para('Reason: '+str(row['reason']),cap=120)
        if row.get('database'):para('Database: '+str(row['database'].get('freshness','unavailable')),cap=100)
    for row in diagnostics[:4]:para('Tool availability: '+str(row.get('tool',''))+' '+str(row.get('version',''))+' '+str(row.get('installation','')),cap=130)
    if ai:
        para('AI execution',bold=True,size=13)
        para('Provider: '+str(ai.get('provider_name') or ai.get('provider_execution','unavailable'))+' | Model: '+str(ai.get('provider_model','unavailable'))+' | Stop: '+str(ai.get('stop_reason','unavailable')),cap=240)
        para('Actual tools: '+', '.join(dict.fromkeys(x.get('tool','unknown') for x in ai.get('tool_execution_trace',[]))),cap=220)
        if ai.get('provider_usage'):para('Requests: '+str(ai['provider_usage'].get('requests','?'))+' | Retries: '+str(ai['provider_usage'].get('retries','?'))+' | Time: '+str(ai.get('elapsed_seconds','?'))+' seconds',cap=160)
        if ai.get('provider_rate_limits'):para('Quota: '+'; '.join(k.capitalize()+': '+str(v) for k,v in ai['provider_rate_limits'].items()),cap=280)
        para('Unassessed findings: '+str(ai.get('coverage',{}).get('unassessed_findings','unavailable'))+' | Verification errors: '+str(len(ai.get('verification',{}).get('errors',[]))),cap=160)
        runtime={r['kind']:r.get('data') or {} for r in ai.get('evidence',[])
                 if r.get('kind') in ('http_health','container_status','runtime_metrics','log_events')}
        if runtime:
            para('Runtime observations',bold=True,size=13)
            labels={'http_health':('http_status','ready','observed_status'),
                    'container_status':('running','health_status','oom_killed'),
                    'runtime_metrics':('cpu_percent','memory_usage_bytes','memory_percent')}
            for kind,fields in labels.items():
                if kind in runtime:para(human(kind)+': '+'; '.join(human(k)+' = '+str(runtime[kind][k]) for k in fields if k in runtime[kind]),cap=240)
            if runtime.get('log_events'):
                counts=Counter(e.get('event','withheld') for e in runtime['log_events'].get('events',[]))
                para('Log events: '+'; '.join(human(k)+' ('+str(v)+')' for k,v in list(counts.items())[:5]),cap=260)
    for key in ('operations','pipeline','image_scan'):
        if data.get(key):
            value=data[key];para(human(key).title()+': '+human(value.get('overall_status',value.get('status','collected')))+'; '+str(len(value.get('incidents',[])))+' observed incidents.',cap=170)
    snapshot=scan.get('snapshot') or {}
    for item in snapshot.get('skipped',[])[:3]:para('Skipped: '+str(item.get('path','file'))+' - '+str(item.get('reason','coverage limit')),cap=140)
    limitations=list(scan.get('limitations',[]))
    for row in scan.get('scanner_results',[]):limitations.extend(row.get('limitations',[])[:1])
    para('Limitations',bold=True,size=13)
    for text in list(dict.fromkeys(map(str,limitations)))[:3]:para(text,cap=230)
    if any(row.get('category')=='sast' for row in scanner_results):
        para('C/C++ rules cover selected local lifetime and constant-bound patterns. Aliases, cross-function flows, complex branches, dynamic bounds and many other defects may be missed. This is not a memory-safety audit.',cap=280)
    para('Short report: priority details are bounded. All collected stages are summarized; full redacted observations and execution details remain in the application. Secret validity and exploitability were not tested.',cap=260)
    finish();c.save()
    return output.getvalue()
