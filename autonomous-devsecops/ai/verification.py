"""Accept a small claim language, not unverifiable free-form model prose."""
import hashlib
import json

KINDS=('security','symptom','missing_configuration','resource_pressure','deployment_overlap')

def scalar_claims(record,limit=32):
    """Expose the exact bounded claim language, without list indexes or raw text."""
    claims=[]
    def visit(value,path):
        if len(claims)>=limit or len(path)>5:return
        if isinstance(value,dict):
            for key,item in value.items():
                if isinstance(key,str):visit(item,path+[key])
        elif value is None or type(value) in (str,int,float,bool):
            claims.append({'evidence_id':record['evidence_id'],'path':path,'value':value})
    visit(record.get('data'),['data'])
    return claims

def verify(proposal,tools):
    accepted=[];errors=[]
    if not isinstance(proposal,dict) or set(proposal)!={'findings','tool_calls'} or not isinstance(proposal['findings'],list) or len(proposal['findings'])>30:
        return [],['invalid_report_schema']
    calls=proposal['tool_calls']
    if not isinstance(calls,list) or len(calls)>30:return [],['invalid_tool_claims']
    for call in calls:
        if not isinstance(call,dict) or set(call)!={'sequence','tool','cached'} or not any(
            call=={k:row[k] for k in ('sequence','tool','cached')} for row in tools.trace):errors.append('fabricated_tool_execution')
    if errors:return [],sorted(set(errors))
    for item in proposal['findings']:
        try:
            if not isinstance(item,dict) or set(item)!={'kind','evidence_ids','claims'} or item['kind'] not in KINDS:raise ValueError('invalid_finding_schema')
            refs=item['evidence_ids']
            if not isinstance(refs,list) or not 1<=len(refs)<=10 or any(not isinstance(r,str) or r not in tools.registry.records for r in refs):raise ValueError('unknown_evidence_reference')
            records=[tools.registry.get(r) for r in refs]
            if any(r['project_id']!=tools.scope.project_id or r['status'] not in ('completed','completed_with_findings','completed_without_findings') for r in records):raise ValueError('invalid_evidence_scope_or_status')
            claims=item['claims']
            if not isinstance(claims,list) or not 1<=len(claims)<=30:raise ValueError('missing_observed_claims')
            for claim in claims:
                if not isinstance(claim,dict) or set(claim)!={'evidence_id','path','value'} or claim['evidence_id'] not in refs:raise ValueError('invalid_claim_schema')
                path=claim['path']
                if not isinstance(path,list) or not 1<=len(path)<=5 or path[0]!='data' or not all(isinstance(p,str) for p in path):raise ValueError('invalid_claim_path')
                value=tools.registry.get(claim['evidence_id'])
                for part in path:value=value[part]
                if isinstance(value,(dict,list)) or type(value)!=type(claim['value']) or value!=claim['value']:raise ValueError('unsupported_observed_claim')
            kind=item['kind'];security=[r for r in records if r['kind']=='security_finding']
            health=[r for r in records if r['kind']=='http_health' and isinstance(r['data'],dict)]
            status='observed_finding';cause=None;alternatives=['Independent exploitation and physical causality have not been verified.']
            missing=['Independent verification and exposure context.'];severity='unknown';original=None
            if kind=='security':
                if len(records)!=1 or len(security)!=1:raise ValueError('security_requires_one_scanner_finding')
                data=security[0]['data'];severity=data['severity'];original=data['original_severity']
                title='Scanner-reported '+str(data['category'])+' finding'
                action='Review the affected component and scanner rule; validate the finding before changing code.'
                if data['category']=='secret':action='Review potential exposure; rotate real credentials through the owner if exposure is verified. Synthetic fixtures are not real credentials.'
                elif data['fixed_version_available']:action='Evaluate the scanner-reported fixed version '+str(data['fixed_version'])+' for compatibility, then rescan.'
            elif kind=='symptom':
                abnormal=any((r['kind']=='http_health' and (r['data'] or {}).get('ready') is False) or (r['kind']=='container_status' and ((r['data'] or {}).get('running') is False or (r['data'] or {}).get('oom_killed') is True)) or r['kind']=='operational_incident' for r in records)
                if not abnormal:raise ValueError('no_observed_operational_symptom')
                title='Observed operational symptom';severity='high';action='Review health, exit state, logs and resource history before changing deployment.'
            elif kind=='missing_configuration':
                logs=[r for r in records if r['kind']=='log_events']
                matched=any((r['data'].get('checks') or {}).get('configuration') is False and (r['data'].get('checks') or {}).get('database') is True for r in health)
                if not matched or not any(any(e['event']=='missing_service_configuration' for e in r['data']['events']) for r in logs):raise ValueError('configuration_hypothesis_requires_health_and_logs')
                if any(r['target']!='bound_runtime' for r in records):raise ValueError('runtime_target_mismatch')
                title='Missing configuration is a supported readiness hypothesis';status='supported_hypothesis';cause='Required service configuration may be missing.'
                severity='high';action='Have the deployment owner restore required service configuration and repeat readiness and log checks.'
                alternatives=['Database failure is not supported by the selected passing database check.','Other concurrent faults remain possible.'];missing=['Independent configuration verification and successful post-change readiness.']
            elif kind=='resource_pressure':
                if not any(r['kind']=='operational_incident' and ('sustained' in r['data']['code'].lower() or 'pressure' in r['data']['code'].lower()) for r in records):raise ValueError('sustained_resource_evidence_required')
                title='Sustained resource symptom reported by incident detector';severity='high';status='supported_hypothesis';cause='Resource pressure requires further capacity investigation.';action='Review resource limits and sustained workload history; do not infer a leak from one sample.'
            else:
                if not tools.scope.runtime_verified or len(security)!=2:raise ValueError('deployment_mapping_unverified')
                left,right=[r['data'] for r in security]
                if {r['target'] for r in security}!={'selected_project','bound_runtime'} or any(left[k]!=right[k] or left[k] is None for k in ('component_token','affected_version','vulnerability_id')):raise ValueError('component_version_correlation_mismatch')
                title='Source and deployed image share a scanner-reported vulnerability';action='Review the matched dependency in source and image; rebuild and rescan after an approved update.'
                missing=['No evidence connects this vulnerability to application availability.']
            priority='high' if severity in ('critical','high') or any(r['kind']=='security_finding' and r['data']['category']=='secret' for r in records) else 'review'
            accepted.append({'finding_id':'finding_'+hashlib.sha256(json.dumps(item,sort_keys=True).encode()).hexdigest()[:16],
                'title':title,'category':kind,'affected_component':security[0]['data']['component_token'] if security else 'bound_runtime',
                'observed_problem':claims,'severity':severity,'original_scanner_severity':original,'priority':priority,
                'priority_basis':'Observed availability impact or scanner severity/credential exposure.' if priority=='high' else 'Scanner finding requires review; exposure is unverified.',
                'supporting_evidence_ids':refs,'contradictory_evidence_ids':[], 'possible_root_cause':cause,
                'alternative_explanations':alternatives,'missing_evidence':missing,'assessment_status':status,
                'recommended_action':action,'expected_improvement':'Resolve the verified condition if the proposed change is approved and effective.',
                'verification_steps':'Repeat the referenced checks after an owner-approved change and compare evidence.', 'remediation_approval_required':True})
        except (ValueError,KeyError,TypeError) as error:errors.append(str(error) if isinstance(error,ValueError) else 'invalid_claim')
    accepted.sort(key=lambda r:r['priority']!='high')
    return accepted,sorted(set(errors))
