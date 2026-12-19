"""Strict schema/reference checks; prose is labeled interpretation, never fully verified."""
import json
import math
import re
from backend.preprocessing import ValidationError
from ai.evidence import ASSESSMENTS


def obj(properties):
    return {'type':'object','properties':properties,'required':list(properties),'additionalProperties':False}


def array(item):return {'type':'array','items':item}
TEXT={'type':'string'}
IDS=array(TEXT)
CLAIM=obj({'evidence_id':TEXT,'value':{'type':['number','null']},'unit':TEXT})
FINDING=obj({'finding_id':{'type':'string','pattern':'^finding_[a-z][a-z_]{0,39}$'},'title':TEXT,'evidence_ids':IDS,'numerical_claims':array(CLAIM),'interpretation':TEXT,'limitations':IDS})
EVENT=obj({'event_id':TEXT,'severity':TEXT,'start_timestamp_utc':TEXT,'last_abnormal_timestamp_utc':TEXT,'recovery_timestamp_utc':{'type':['string','null']},'status':TEXT,'evidence_ids':IDS,'interpretation':TEXT,'limitations':IDS})
HYPOTHESIS=obj({'hypothesis':TEXT,'evidence_ids':IDS,'contradictory_evidence_ids':IDS,'alternative_explanations':IDS,'missing_information':IDS,'verification_steps':IDS,'status':{'type':'string','enum':['possible_explanation','insufficient_evidence','not_verified']}})
ACTION=obj({'action':TEXT,'priority':{'type':'string','enum':['low','medium','high','critical']},'reason':TEXT,'evidence_ids':IDS,'finding_ids':IDS,'event_ids':IDS,'expected_investigation_outcome':TEXT})
RESPONSE_SCHEMA=obj({'dataset_id':TEXT,'evidence_digest':TEXT,'data_sources':array({'type':'string','enum':['live','synthetic','historical']}),'total_anomaly_events':{'type':['integer','null']},'executive_summary':TEXT,'network_performance_interpretation':TEXT,'findings':array(FINDING),'anomaly_explanations':array(EVENT),'related_observations':TEXT,'possible_explanations':array(HYPOTHESIS),'recommended_actions':array(ACTION),'data_quality_limitations':IDS,'overall_assessment':obj({'category':{'type':'string','enum':list(ASSESSMENTS)},'interpretation':TEXT})})


def provider_schema(payload):
    """Require an entry for every selected event in Gemini's structured output."""
    import copy
    schema=copy.deepcopy(RESPONSE_SCHEMA)
    schema['properties']['anomaly_explanations']=obj({event['event_id']:copy.deepcopy(EVENT) for event in payload['events']})
    for ident,event_schema in schema['properties']['anomaly_explanations']['properties'].items():
        event_schema['properties']['event_id']={'type':'string','enum':[ident]}
    return schema


def normalize_response(response,prepared):
    """Convert the provider's keyed events to the stable report array; never fill gaps."""
    if not isinstance(response,dict) or not isinstance(response.get('anomaly_explanations'),dict):return response
    entries=response['anomaly_explanations'];expected=[e['event_id'] for e in prepared['payload']['events']]
    missing=sorted(set(expected)-set(entries));unexpected=sorted(set(entries)-set(expected))
    if missing or unexpected:raise ValidationError('Event explanation coverage mismatch: missing '+str(len(missing))+'; unexpected '+str(len(unexpected)))
    if any(not isinstance(entries[k],dict) or entries[k].get('event_id')!=k for k in expected):raise ValidationError('Event explanation key and event_id do not match')
    return {**response,'anomaly_explanations':[entries[k] for k in expected]}


def parse_response(text):
    if not isinstance(text,str) or not text.strip() or len(text.encode())>48000:raise ValidationError('Empty or oversized AI response')
    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out:raise ValueError('duplicate JSON key')
            out[key]=value
        return out
    try:
        return json.loads(text,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
    except (ValueError,TypeError,RecursionError):raise ValidationError('AI response is not strict JSON') from None


def schema_errors(value,schema,path='response'):
    expected=schema['type'];allowed=[expected] if isinstance(expected,str) else expected
    valid=any((kind=='object' and type(value) is dict) or (kind=='array' and type(value) is list) or (kind=='string' and type(value) is str) or (kind=='integer' and type(value) is int) or (kind=='number' and type(value) in (int,float) and math.isfinite(value)) or (kind=='null' and value is None) for kind in allowed)
    if not valid:return [path+': invalid type']
    if 'enum' in schema and value not in schema['enum']:return [path+': invalid category']
    errors=[]
    if isinstance(value,dict):
        if set(value)!=set(schema['properties']):errors.append(path+': missing/unknown fields')
        for key,child in schema['properties'].items():
            if key in value:errors.extend(schema_errors(value[key],child,path+'.'+key))
    elif isinstance(value,list):
        if len(value)>30:errors.append(path+': list too long')
        else:
            for index,item in enumerate(value):errors.extend(schema_errors(item,schema['items'],path+'.'+str(index)))
    elif isinstance(value,str) and len(value)>1800:errors.append(path+': text too long')
    return errors

# These guard common unsafe assertions; they do not establish semantic truth of every sentence.
ASSERTIONS=re.compile(r'\b(confirmed (?:root )?cause|root cause is|caused by|proves? (?:that|a)|network is healthy|no anomalies|zero anomalies|no packet loss|no downtime|affected (?:users|customers)|service (?:was|is) down|outage (?:lasted|duration)|guaranteed|all events (?:were )?reviewed|ISP failure|(?:router|switch|gateway|firewall|upstream link|DNS server|BGP session)\s+(?:is|was|has|connects|routes|failed|dropped|blocks|uses))\b',re.I)
UNAVAILABLE_NORMAL=re.compile(r'\b(latency|loss|capacity|drops|unsupported|unavailable)\b.{0,55}\b(normal|healthy|zero|excellent|good)\b|\b(normal|healthy|zero)\b.{0,55}\b(latency|loss|capacity|drops)\b',re.I)
SENSITIVE=re.compile(r'https?://|(?:/[A-Za-z][\w.-]*){2,}|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-f\d]{2}:){5}[a-f\d]{2}\b|\b(?:gsk_|sk-|(?:GROQ_API_KEY|GEMINI_API_KEY)|api[_ -]?key|authorization:)|`|<script',re.I)
DISRUPTIVE=re.compile(r'\b(sudo|reboot|restart|kill|flood|stress test|disable (?:firewall|security)|delete files|change network settings)\b',re.I)


def affirmative_match(pattern,text):
    """Reject affirmative claims while allowing directly scoped negation/uncertainty.

    This narrow lexical check is not a semantic truth guarantee. A negation in a
    different clause does not exempt a later affirmative assertion.
    """
    for match in pattern.finditer(text):
        prefix=re.split(r'[.;!?\n]',text[:match.start()])[-1][-100:]
        suffix=text[match.end():]
        negated=re.search(r"\b(?:not|never|cannot|can't|does not|do not|no evidence (?:of|for)|insufficient evidence (?:of|for|to))\s+(?:(?:a|an|the|be|being|been|actual|establish|established|confirm|confirmed|represent|represents|reflect|identify|determine|prove|assess|infer|describe|imply|indicate|as|about|of|regarding|any|that|to)\s+){0,6}$",prefix,re.I)
        qualified=re.search(r'\b(?:may|might|could)\s+(?:be\s+)?$',prefix,re.I)
        explicitly_denied=re.match(r'\s+(?:is|was|were|are|has been)?\s*(?:not established|not confirmed|unknown|cannot be established|cannot be inferred)\b',suffix,re.I)
        if not (negated or qualified or explicitly_denied):return True
    return False


def validate_response(response,prepared):
    payload=prepared['payload'];errors=schema_errors(response,RESPONSE_SCHEMA)
    if errors:return {'status':'rejected','errors':errors[:20],'narrative_status':'not_published'}
    facts={f['evidence_id']:f for f in payload['facts']};events={e['event_id']:e for e in payload['events']}
    if response['dataset_id']!=payload['dataset_id']:errors.append('Dataset association mismatch')
    if response['evidence_digest']!=payload['evidence_digest']:errors.append('Evidence digest mismatch')
    if response['total_anomaly_events']!=payload['anomaly_summary']['total_events']:errors.append('Anomaly total count mismatch')
    if response['data_sources']!=payload['monitoring_context']['data_sources']:errors.append('Data source label mismatch')
    if response['overall_assessment']['category']!=payload['assessment']:errors.append('Assessment differs from deterministic policy')
    def refs(values,empty=False):
        if (not values and not empty) or len(values)!=len(set(values)) or not set(values)<=set(facts):errors.append('Missing, duplicate or unsupported evidence reference')
    def prose(text):
        if 'synthetic' in payload['monitoring_context']['data_sources'] and affirmative_match(re.compile(r'\b(actual|live|real-world) network (?:performance|measurements)\b',re.I),text):errors.append('Synthetic evidence presented as actual network performance')
        if re.search(r'\d',text):errors.append('Numerical facts must use structured evidence references, not prose')
        if affirmative_match(ASSERTIONS,text) or affirmative_match(UNAVAILABLE_NORMAL,text):errors.append('Unsupported factual or causal assertion in prose')
        if SENSITIVE.search(text) or DISRUPTIVE.search(text):errors.append('Unsafe or sensitive generated text')
    recovery_claim=re.compile(r'\b(transient|temporary|recovered|resolved|returned to normal)\b|\bbrief\b.{0,40}\b(spikes|deviations|anomalies)\b',re.I)
    unrecovered=[event for event in events.values() if event.get('recovery_timestamp_utc') is None]
    for field in ('executive_summary','network_performance_interpretation','related_observations'):
        prose(response[field])
        if unrecovered and len(unrecovered)==len(events) and affirmative_match(recovery_claim,response[field]):errors.append('Recovery or transient duration claimed without observed recovery in '+field)
    prose(response['overall_assessment']['interpretation'])
    finding_ids=set()
    if not 1<=len(response['findings'])<=5:errors.append('Provide one to five concise findings')
    for finding in response['findings']:
        fid=finding['finding_id']
        if not re.fullmatch('finding_[a-z][a-z_]{0,39}',fid) or fid in finding_ids:errors.append('Invalid/duplicate finding identifier')
        finding_ids.add(fid);refs(finding['evidence_ids']);prose(finding['title']);prose(finding['interpretation'])
        for text in finding['limitations']:prose(text)
        for claim in finding['numerical_claims']:
            fact=facts.get(claim['evidence_id'])
            if fact is None or claim['evidence_id'] not in finding['evidence_ids']:errors.append('Numerical claim lacks cited evidence');continue
            actual=fact['value'];value=claim['value']
            if claim['unit']!=fact['unit']:errors.append('Numerical claim unit mismatch')
            if actual is None:
                if value is not None:errors.append('Unavailable metric given a numerical value')
            elif type(actual) is int:
                if type(value) not in (int,float) or actual!=value:errors.append('Integer claim mismatch')
            elif type(actual) is float:
                if type(value) not in (int,float) or not math.isclose(actual,value,rel_tol=1e-6,abs_tol=1e-6):errors.append('Numerical claim mismatch')
            else:errors.append('Numerical claim cites nonnumeric evidence')
    seen_events=set();event_counts={}
    for event in response['anomaly_explanations']:
        actual=events.get(event['event_id']);seen_events.add(event['event_id']);event_counts[event['event_id']]=event_counts.get(event['event_id'],0)+1
        if actual is None:errors.append('Invented anomaly event');continue
        for field in ('severity','start_timestamp_utc','last_abnormal_timestamp_utc','recovery_timestamp_utc','status'):
            if event[field]!=actual[field]:errors.append('Event '+field+' mismatch')
        refs(event['evidence_ids'])
        if not set(event['evidence_ids'])&set(actual['evidence_ids']):errors.append('Event explanation lacks its own event evidence')
        prose(event['interpretation'])
        if actual.get('recovery_timestamp_utc') is None and affirmative_match(recovery_claim,event['interpretation']):errors.append('Event recovery or transient duration is not supported: '+event['event_id'])
        for text in event['limitations']:prose(text)
    missing=sorted(set(events)-seen_events);duplicated=sorted(k for k,n in event_counts.items() if n>1)
    if missing:errors.append('Missing event explanations: '+', '.join(missing))
    if duplicated:errors.append('Duplicate event explanations: '+', '.join(duplicated))
    if seen_events-set(events):errors.append('Unexpected event explanations: '+', '.join(sorted(seen_events-set(events))))
    for hypothesis in response['possible_explanations']:
        refs(hypothesis['evidence_ids']);refs(hypothesis['contradictory_evidence_ids'],empty=True)
        if not hypothesis['missing_information'] or not hypothesis['verification_steps'] or not hypothesis['alternative_explanations']:errors.append('Hypothesis omits uncertainty or verification')
        prose(hypothesis['hypothesis'])
        for key in ('alternative_explanations','missing_information','verification_steps'):
            for text in hypothesis[key]:prose(text)
    if not 1<=len(response['recommended_actions'])<=5:errors.append('Provide one to five investigation recommendations')
    for action in response['recommended_actions']:
        refs(action['evidence_ids'])
        if action['priority']=='critical' and not (payload['anomaly_summary']['events_by_severity'] or {}).get('critical',0):errors.append('Critical recommendation without configured critical event')
        if not set(action['finding_ids'])<=finding_ids or not set(action['event_ids'])<=set(events):errors.append('Recommendation cites unknown finding/event')
        if not action['finding_ids'] and not action['event_ids']:errors.append('Recommendation lacks related finding/event')
        for key in ('action','reason','expected_investigation_outcome'):prose(action[key])
    for text in response['data_quality_limitations']:prose(text)
    if not response['data_quality_limitations']:errors.append('Missing AI limitation disclosure')
    return {'status':'rejected' if errors else 'structured_claims_verified','errors':list(dict.fromkeys(errors))[:20],
            'numerical_tolerance':'integers exact; floats rel=1e-6, abs=1e-6','narrative_status':'AI interpretation; semantic correctness is not proven by schema/reference validation',
            'facts_rendered_from_source':True}
