"""Terminal interface and private, bounded per-investigation JSON/Markdown reports."""
import argparse
import html
import json
import os
from pathlib import Path
import re
import stat
from ai.agent import run_investigation
from ai.evidence import AgentLimits
from ai.tools import Scope
from operations.docker_runtime import ROOT


def load_config():
    path=ROOT/'.env'
    if not path.exists():return
    if path.is_symlink() or not path.is_file() or path.stat().st_size>16000:raise ValueError('Unsafe local configuration file')
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#') or '=' not in line:continue
        name,value=line.split('=',1);name=name.strip()
        if name in ('LLM_PROVIDER','LLM_MODEL','LLM_API_KEY','GEMINI_API_KEY'):
            value=value.strip()
            if len(value)>=2 and value[0]==value[-1] and value[0] in ('"',"'"):value=value[1:-1]
            os.environ.setdefault(name,value)


def markdown(report):
    lines=['# DevSecOps investigation','',report['executive_summary'],'',
           f"Project: `{report['project_id']}`",f"Status: **{report['status']}** — {report['stop_reason']}",'',
           '## Scope and coverage','', '```json',json.dumps(report['scope'],indent=2),'```','',
           '```json',json.dumps(report['coverage'],indent=2),'```','','## Verified findings','']
    for item in report['findings']:
        lines += [f"### {item['title']}",'',f"Assessment: {item['assessment_status']}; severity: {item['severity']}; priority: {item['priority']}.",
                  '',item['recommended_action'],'',item['priority_basis'],'',f"Evidence: {', '.join(item['supporting_evidence_ids'])}",'',
                  'Observed values: `'+json.dumps(item['observed_problem'])+'`','',
                  'Local component details: '+html.escape(json.dumps({ref:report.get('local_component_details',{}).get(ref,{}) for ref in item['supporting_evidence_ids']})),'',
                  'Possible cause: '+str(item['possible_root_cause']),'',
                  'Alternatives: '+' '.join(item['alternative_explanations']),'',
                  'Missing evidence: '+' '.join(item['missing_evidence']),'',
                  'Verification: '+item['verification_steps'],'','Human approval is required before remediation.','']
    if not report['findings']:lines+=['No model findings passed verification. This does not mean the project is secure or healthy.','']
    lines+=['## Actual tool execution trace','','| Sequence | Tool | Selection | Status | Cached | Seconds |','|---|---|---|---|---|---|']
    for row in report['tool_execution_trace']:lines.append(f"| {row['sequence']} | {row['tool']} | {row['selection_source']} | {row['execution_status']} | {row['cached']} | {row['duration_seconds']} |")
    lines+=['','## Verification and limitations','',json.dumps(report['verification']),'']+['- '+v for v in report['limitations']]
    lines+=['','The adjacent JSON contains retained scanner findings, operational incidents, evidence identifiers and trace details.','']
    return '\n'.join(lines)


def save_reports(report):
    directory=ROOT/'reports'/report['project_id']/report['investigation_id']
    directory.mkdir(parents=True,mode=0o700,exist_ok=False)
    cap=report['limits']['max_report_bytes']
    # Both output artifacts share the configured total size budget. Omission is explicit.
    while len(json.dumps(report,indent=2).encode())+1+len(markdown(report).encode())>cap:
        referenced={ref for f in report['findings'] for ref in f['supporting_evidence_ids']}
        removable=next((i for i in range(len(report['evidence'])-1,-1,-1) if report['evidence'][i]['evidence_id'] not in referenced),None)
        if removable is not None:
            removed=report['evidence'].pop(removable);report.get('local_component_details',{}).pop(removed['evidence_id'],None);report.setdefault('report_evidence_omitted',0);report['report_evidence_omitted']+=1
        elif report['findings']:
            report['findings'].pop();report.setdefault('report_findings_omitted',0);report['report_findings_omitted']+=1
        else:raise ValueError('Report size cap too small for required execution metadata')
        report['status']='partial';report['stop_reason']='report_size_limit'
        report['executive_summary']=f"{len(report['findings'])} retained verified structured findings; report truncated."
    for name,text in (('investigation.json',json.dumps(report,indent=2)+'\n'),('investigation.md',markdown(report))):
        fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as stream:stream.write(text)
    return directory


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',required=True);parser.add_argument('--objective',choices=('full','security','operations'),default='full')
    parser.add_argument('--container',help='Existing registered full 64-character container ID; never creates containers')
    parser.add_argument('--pipeline-report');parser.add_argument('--allow-external',action='store_true',help='Authorize bounded sanitized evidence transfer to the configured AI provider')
    parser.add_argument('--prepare-only',action='store_true',help='Inspect scope without any provider call')
    parser.add_argument('--max-iterations',type=int,default=12);parser.add_argument('--max-tool-calls',type=int,default=20)
    parser.add_argument('--max-seconds',type=int,default=300)
    args=parser.parse_args()
    try:
        load_config();scope=Scope.create(args.project,args.objective,args.container,args.pipeline_report)
        limits=AgentLimits(iterations=args.max_iterations,tool_calls=args.max_tool_calls,duration_seconds=args.max_seconds)
        report=run_investigation(scope,authorized=args.allow_external,prepare_only=args.prepare_only,limits=limits)
        directory=save_reports(report)
        print(f"Investigation {report['status']}: {report['stop_reason']}\nReports: {directory}")
        return 0 if report['status']=='completed' else 2
    except (ValueError,OSError,UnicodeError):
        print('Investigation could not start: invalid scope, configuration, limits or output location.');return 2

if __name__=='__main__':raise SystemExit(main())
