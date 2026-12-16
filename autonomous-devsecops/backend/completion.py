"""One truthful checklist shared by the dashboard and human-readable export."""
REASONS={'provider_rate_limit':'AI provider quota reached; review unfinished.','model_finished':'Review finished.','coverage_incomplete':'Required work remains unfinished.','provider_connection_or_timeout':'Provider connection timed out.','scanner_error':'Scanner execution failed.','database_or_network_error':'Scanner database or network unavailable.','execution_timeout':'Scanner timed out.'}

def reason_text(value):return REASONS.get(value,str(value or 'Review coverage limits.').replace('_',' '))

LABELS={'sast':'Code security','dependency':'Dependencies','configuration':'Configuration','secret':'Secrets'}


def completion_rows(data):
    rows=[]
    inspection=data.get('inspection') or (data.get('security') or {}).get('project_metadata')
    rows.append({'stage':'Project inspection','status':('Completed' if inspection.get('status')=='complete' else 'Partial') if inspection else 'Not started','detail':', '.join(inspection.get('warnings',[])) if inspection else 'Select and inspect a project.'})
    scan=data.get('security')
    results={r['category']:r for r in (scan or {}).get('scanner_results',[])}
    for key,label in LABELS.items():
        result=results.get(key)
        if not result:status='Not started';detail='Run this scanner category.'
        else:
            raw=result.get('status','failed')
            status='Completed' if raw.startswith('completed_') and not result.get('coverage_incomplete') else 'Not applicable' if raw=='not_applicable' else 'Partial' if raw.startswith('completed_') else 'Failed'
            detail=str(result.get('finding_count',0))+' observed findings' if status=='Completed' else reason_text(result.get('reason')) if result.get('reason') else ('No supported input detected.' if status=='Not applicable' else 'Review coverage limits.')
            if scan.get('snapshot',{}).get('partial') and status=='Completed':status='Partial';detail+='; some files were skipped.'
        rows.append({'stage':'Local scan: '+label,'status':status,'detail':detail})
    ai=data.get('investigation')
    if not ai:rows.append({'stage':'AI review','status':'Not started','detail':'Optional; separate authorization required.'})
    else:
        status={'completed':'Completed','partial':'Partial','failed':'Failed','not_started':'Not started'}.get(ai.get('status'),'Partial')
        rows.append({'stage':'AI review','status':status,'detail':f"{len(ai.get('findings',[]))} verified conclusions; "+reason_text(ai.get('stop_reason','unavailable'))})
        coverage=ai.get('coverage') or {}
        required=set(coverage.get('required_checks',[]))
        done=set(coverage.get('completed_checks',[]));failed=set(coverage.get('failed_checks',[]))
        missing=set(coverage.get('missing_checks',[]))
        for name in sorted(required|done|failed|missing):
            label='Project inspection' if name=='inspect_project' else LABELS.get(name.split(':')[-1],name.replace('_',' '))
            status='Failed' if name in failed else 'Pending' if name in missing or name not in done else 'Completed'
            if status=='Completed' and coverage.get('incomplete_evidence'):status='Partial'
            detail='Executed within this AI investigation.' if status=='Completed' else 'Not complete within this AI investigation; separate local scans do not complete AI review.'
            rows.append({'stage':'AI check: '+label,'status':status,'detail':detail})
        if coverage.get('unassessed_findings'):rows.append({'stage':'AI finding assessments','status':'Pending','detail':str(coverage['unassessed_findings'])+' observations remain unassessed.'})
        if coverage.get('incomplete_evidence'):rows.append({'stage':'AI evidence coverage','status':'Partial','detail':'Collected tool evidence has coverage limits.'})
    for key,label in (('operations','Runtime monitoring'),('image_scan','Container image scan')):
        value=data.get(key)
        if value:
            raw=value.get('overall_status',value.get('status','unavailable'))
            status='Completed' if (raw=='completed' or raw.startswith('completed_')) and not value.get('coverage_incomplete') else 'Partial' if raw=='partial' or raw.startswith('completed_') else 'Failed'
            rows.append({'stage':label,'status':status,'detail':'Collected runtime evidence; review incident and coverage details.'})
    if data.get('pipeline'):rows.append({'stage':'CI evidence','status':'Imported','detail':'Historical local evidence loaded; hosted CI was not rerun.'})
    return rows
