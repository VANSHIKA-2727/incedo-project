"""Human-readable PDF export of already collected, redacted dashboard evidence.

No scanner, provider or filesystem report lookup occurs during export.
"""
from io import BytesIO
from backend.completion import completion_rows
import json
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak


def build_pdf(project_name, artifacts):
    """Return PDF bytes. Caller supplies only current-project redacted artifacts."""
    output=BytesIO();styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name='BodyReport',fontName='Helvetica',fontSize=10.5,leading=16,spaceAfter=6,wordWrap='CJK'))
    styles.add(ParagraphStyle(name='LabelReport',parent=styles['BodyReport'],textColor=colors.HexColor('#64748b'),fontSize=8))
    styles['Title'].textColor=colors.HexColor('#23364a');styles['Heading2'].textColor=colors.HexColor('#0051A2')
    story=[]
    def para(text,style='BodyReport'):
        # Escape all project content, including markup-like source text.
        text=str(text)
        # Standard PDF fonts have a Latin repertoire; unsupported glyphs are explicit.
        text=text.encode('cp1252',errors='replace').decode('cp1252')
        for start in range(0,max(1,len(text)),1800):
            story.append(Paragraph(escape(text[start:start+1800]).replace('\n','<br/>'),styles[style]))
    def human(value):return str(value).replace('_',' ')
    def walk(value,depth=0):
        if depth>10:para('Additional nested detail omitted at the export depth limit.');return
        if isinstance(value,dict):
            for key,item in value.items():
                if item is None or item==[] or item=={}:continue
                if isinstance(item,(dict,list)):
                    para(human(key).title(),'Heading3');walk(item,depth+1)
                else:para(human(key).capitalize()+': '+str(item))
        elif isinstance(value,list):
            for index,item in enumerate(value):
                if index>=5000:para(f'{len(value)-index} additional entries omitted at the export limit.');break
                if isinstance(item,(dict,list)):
                    para('Item '+str(index+1),'LabelReport');walk(item,depth+1);story.append(Spacer(1,3*mm))
                else:para('- '+str(item))
        else:
            # Split very large lines so a single flowable cannot exceed a page.
            for start in range(0,len(str(value)),1800):para(str(value)[start:start+1800])
    para('PROJECT SECURITY REPORT','LabelReport');para(project_name,'Title')
    para('Collected evidence, findings and verification outcomes','Heading2')
    para('This document describes checks actually collected for this project. A completed check with no findings is not proof of security. Skipped, failed and partial checks remain incomplete. Potential secrets are redacted; credential validity is not tested.')
    data={}
    mapping={'inspection':'inspection','security':'security','ai-investigation':'investigation','operations':'operations','local-ci-evidence':'pipeline','image-scan':'image_scan'}
    for name,item in artifacts.items():
        label=name.rsplit('-',1)[0]
        if item['mime']=='application/json' and label in mapping:
            try:data[mapping[label]]=json.loads(item['body'])
            except (ValueError,UnicodeError):pass
    scan=data.get('security') or {};ai=data.get('investigation') or {}
    para('Executive summary','Heading2')
    if scan:
        para(f"Local scanners reported {len(scan.get('findings',[]))} potential issues. Scan coverage: {human(scan.get('overall_status','unavailable'))}.")
    else:para('A complete local security scan has not been collected for this report.')
    if ai:
        para(f"AI review: {human(ai.get('status','unavailable'))}. {len(ai.get('findings',[]))} conclusions passed evidence verification.")
        if ai.get('stop_reason')=='provider_rate_limit':para('The AI review stopped because Groq reached a quota limit. Completed scanner evidence is retained; unfinished checks and assessments are listed below.')
    else:para('AI review has not been run. It is optional and is separate from local scanner execution.')
    if (ai.get('verification') or {}).get('errors'):para('Some model claims were rejected because they did not match the evidence. They are not published as verified conclusions.')
    if data.get('operations'):para('Runtime monitoring: '+human(data['operations'].get('overall_status','unavailable'))+'. Observed incidents: '+str(len(data['operations'].get('incidents',[])))+'.')
    para('What is completed and what remains','Heading2')
    rows=[['Stage','Status','Meaning']]+[[r['stage'],r['status'],r['detail']] for r in completion_rows(data)]
    grid=[[Paragraph(escape(str(cell)),styles['BodyReport']) for cell in row] for row in rows]
    checklist=Table(grid,colWidths=[55*mm,25*mm,83*mm],repeatRows=1,hAlign='LEFT')
    checklist.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#f4ebe6')),('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,-1),.3,colors.HexColor('#e2e8f0')),('BOTTOMPADDING',(0,0),(-1,-1),7)]));story.append(checklist)
    para('Recommended next actions','Heading2')
    rank={'critical':0,'high':1,'unknown':2,'medium':3,'low':4}
    findings=sorted(scan.get('findings',[]),key=lambda f:rank.get(f.get('severity'),2))
    for finding in findings[:5]:
        para(str(finding.get('title') or finding.get('rule_id') or 'Review finding'),'Heading3')
        location=finding.get('file_path') or finding.get('package_name') or 'See technical appendix'
        para('Location: '+str(location))
        para(finding.get('remediation_guidance') or 'Review the reported issue and confirm its applicability before making a change.')
    if len(findings)>5:para(f'{len(findings)-5} additional observations are recorded in the technical appendix.')
    if not findings:para('Review incomplete checks before interpreting a zero-finding result as reassurance.')
    if ai.get('status')!='completed':para('Finish pending checks or AI assessments when tool/provider capacity is available. Do not treat a partial review as a completed assessment.')
    story.append(PageBreak())
    para('Technical appendix','Title')
    para('Full collected evidence follows: tool provenance, detailed findings, coverage, AI execution and diagnostics. No new checks are performed during PDF export.')
    para('Report contents','Heading2')
    for name,item in artifacts.items():para(name.rsplit('-',1)[0].replace('-',' ').title(),'LabelReport')
    json_labels={name.rsplit('-',1)[0] for name,item in artifacts.items() if item['mime']=='application/json'}
    for name,item in artifacts.items():
        label=name.rsplit('-',1)[0]
        if item['mime']!='application/json' and label in json_labels:continue
        para(label.replace('-',' ').title(),'Heading2')
        try:value=json.loads(item['body']) if item['mime']=='application/json' else item['body'].decode('utf-8',errors='replace')
        except (ValueError,UnicodeError):value='This artifact could not be decoded.'
        if isinstance(value,dict) and 'scanner_results' in value:
            para('Scan outcome: '+human(value.get('overall_status','unavailable')))
            para('Observed findings: '+str(len(value.get('findings',[]))))
            para('Scanner results','Heading3')
            rows=[['Tool / check','Outcome','Findings','Seconds']]
            for r in value['scanner_results']:
                rows.append([r.get('tool','')+' / '+r.get('category',''),human(r.get('status','')),str(r.get('finding_count') if r.get('finding_count') is not None else 'Not assessed'),str(r.get('duration_seconds',''))])
            grid=[[Paragraph(escape(str(cell)),styles['BodyReport']) for cell in row] for row in rows]
            table=Table(grid,colWidths=[43*mm,65*mm,30*mm,25*mm],repeatRows=1,hAlign='LEFT')
            table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#f4ebe6')),('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,-1),.3,colors.HexColor('#e2e8f0')),('BOTTOMPADDING',(0,0),(-1,-1),7)]));story.append(table)
            for scanner in value['scanner_results']:
                para(str(scanner.get('tool','Scanner'))+' - '+str(scanner.get('category','check')),'Heading3')
                details={k:v for k,v in scanner.items() if k not in ('tool','category','status','finding_count','duration_seconds','command') and v is not None}
                if scanner.get('command'):para('Command: '+' '.join(str(x) for x in scanner['command']))
                walk(details)
            for index,finding in enumerate(value.get('findings',[]),1):
                para(str(index)+'. '+str(finding.get('title') or 'Finding'),'Heading3')
                for key in ('severity','tool','category','file_path','start_line','rule_id','vulnerability_id','package_name','affected_version','fixed_version','description','remediation_guidance','verification_status'):
                    if finding.get(key) is not None:para(human(key).capitalize()+': '+str(finding[key]))
                remaining={k:v for k,v in finding.items() if k not in ('title','severity','tool','category','file_path','start_line','rule_id','vulnerability_id','package_name','affected_version','fixed_version','description','remediation_guidance','verification_status')}
                if remaining:walk(remaining)
            extra={k:v for k,v in value.items() if k not in ('overall_status','scanner_results','findings','project_metadata','snapshot','limitations')}
            if extra:para('Collection details','Heading3');walk(extra)
            for key in ('project_metadata','snapshot','limitations'):
                if value.get(key):para(key.title(),'Heading3');walk(value[key])
        else:
            if isinstance(value,dict) and value.get('tool_execution_trace') and any(not x.get('execution_verified') for x in value.get('capabilities',{}).values()):
                para('Capability flags in older reports may describe the initial probe only. Use the actual tool execution trace and category coverage below to determine what ran.')
            walk(value)
    def footer(canvas,doc):
        canvas.setStrokeColor(colors.HexColor('#e2e8f0'));canvas.line(20*mm,16*mm,190*mm,16*mm)
        canvas.setFont('Helvetica',8);canvas.setFillColor(colors.HexColor('#64748b'))
        canvas.drawString(20*mm,11*mm,'DevSecOps | Private project evidence');canvas.drawRightString(190*mm,11*mm,str(doc.page))
    SimpleDocTemplate(output,pagesize=A4,rightMargin=20*mm,leftMargin=20*mm,topMargin=18*mm,bottomMargin=23*mm,title='Project security report',author='DevSecOps').build(story,onFirstPage=footer,onLaterPages=footer)
    return output.getvalue()
