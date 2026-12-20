"""Authorized Gemini report writing with bounded correction and deterministic fallback."""
from dataclasses import dataclass,replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import argparse
import html
import json
import math
import os
from pathlib import Path
import re
import time
import uuid
from dotenv import dotenv_values
import httpx2
from backend import preprocessing as p
from backend.monitoring_session import ROOT, safe_directory, exclusive_file
from ai.evidence import EvidenceConfig, load_source_reports, prepare_evidence
from ai.prompts import PROMPT_VERSION, build_messages
from ai.validation import RESPONSE_SCHEMA, parse_response, validate_response, provider_schema, normalize_response

VERSION='ai-report-1.0'
genai=types=provider_errors=None

def load_provider_sdk():
    """Keep the Gemini SDK off the dashboard's initial import path."""
    global genai,types,provider_errors
    if genai is None:
        from google import genai as sdk
        from google.genai import types as sdk_types, errors as sdk_errors
        genai,types,provider_errors=sdk,sdk_types,sdk_errors
# Schema support is documented for the Gemini Flash families; every response is also checked locally.

@dataclass(frozen=True)
class ProviderConfig:
    model:str='gemini-3.1-flash-lite'
    timeout_seconds:float=30
    max_output_tokens:int=2600
    max_attempts:int=2
    max_retry_wait_seconds:float=5
    response_mode:str='auto'
    def validate(self):
        if not isinstance(self.model,str) or not re.fullmatch(r'(?:models/)?gemini-[a-z0-9][a-z0-9.-]{0,99}',self.model):raise p.ValidationError('Invalid model identifier')
        if self.response_mode not in ('auto','json_schema','json_object'):raise p.ValidationError('Invalid response mode')
        for name,low,high in (('timeout_seconds',1,60),('max_retry_wait_seconds',0,10)):
            value=getattr(self,name)
            if type(value) not in (int,float) or not math.isfinite(value) or not low<=value<=high:raise p.ValidationError('Invalid provider time limit')
        for name,low,high in (('max_output_tokens',256,5000),('max_attempts',1,2)):
            value=getattr(self,name)
            if type(value) is not int or not low<=value<=high:raise p.ValidationError('Invalid provider request limit')


def provider_environment(env_path=None):
    """Project-only, noninterpolating .env read; never mutate process environment."""
    path=Path(env_path) if env_path is not None else ROOT/'.env'
    values={}
    if path.exists():
        if path.is_symlink() or not path.is_file() or path.stat().st_size>16384:raise p.ValidationError('Use a regular project .env file under 16 KiB')
        values=dotenv_values(path,interpolate=False)
    key=os.environ.get('GEMINI_API_KEY') or values.get('GEMINI_API_KEY') or ''
    model=os.environ.get('GEMINI_MODEL') or values.get('GEMINI_MODEL') or 'gemini-3.1-flash-lite'
    mode=os.environ.get('GEMINI_RESPONSE_MODE') or values.get('GEMINI_RESPONSE_MODE') or 'auto'
    return key,ProviderConfig(model=model,response_mode=mode)


def response_format(config):
    strict=config.response_mode=='json_schema' or (config.response_mode=='auto' and config.model.removeprefix('models/').startswith('gemini-'))
    if strict:return {'type':'json_schema','json_schema':{'name':'network_report','strict':True,'schema':RESPONSE_SCHEMA}}
    return {'type':'json_object'}


def retry_delay(error):
    response=getattr(error,'response',None);headers=getattr(response,'headers',{}) or {}
    raw=headers.get('retry-after')
    if raw is None:
        body=getattr(error,'details',{})
        details=body.get('error',{}).get('details',[]) if isinstance(body,dict) and isinstance(body.get('error',{}),dict) else []
        for item in details:
            if isinstance(item,dict) and str(item.get('@type','')).endswith('RetryInfo'):
                match=re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)s',str(item.get('retryDelay','')))
                if match:return float(match[1])
        return 1.
    try:value=float(raw)
    except (ValueError,TypeError):
        try:value=(parsedate_to_datetime(raw)-datetime.now(timezone.utc)).total_seconds()
        except (ValueError,TypeError,OverflowError):return 1.
    return max(0,value) if math.isfinite(value) else None


def provider_error(error):
    status=getattr(error,'code',None)
    if status in (401,403):return 'invalid_credentials',False,None
    if status==404:return 'model_unavailable',False,None
    if status==400:return 'invalid_request_or_model',False,None
    if status==429:return 'rate_limited',True,retry_delay(error)
    if status is not None and status>=500:return 'provider_service_error',True,retry_delay(error)
    if isinstance(error,httpx2.TimeoutException):return 'provider_timeout',True,1.
    if isinstance(error,httpx2.RequestError):return 'provider_connection_failure',True,1.
    return 'provider_error',False,None


def gemini_request(messages,config,key):
    load_provider_sdk()
    # Explicit Developer API endpoint and no ambient proxy/base-url override.
    options=types.HttpOptions(base_url='https://generativelanguage.googleapis.com',api_version='v1beta',timeout=int(config.timeout_seconds*1000),client_args={'trust_env':False},retry_options=types.HttpRetryOptions(attempts=1))
    contents=[m['content'] for m in messages if m['role']!='system']
    fmt=response_format(config)
    payload=json.loads(messages[1]['content'])['evidence'];schema=provider_schema(payload)
    generation={'system_instruction':messages[0]['content'],'temperature':0.,'max_output_tokens':config.max_output_tokens,'response_mime_type':'application/json','automatic_function_calling':types.AutomaticFunctionCallingConfig(disable=True)}
    if fmt['type']=='json_schema':generation['response_json_schema']=schema
    else:contents.append('Required JSON schema: '+json.dumps(schema,separators=(',',':')))
    if config.model.removeprefix('models/').startswith('gemini-3'):generation['thinking_config']=types.ThinkingConfig(thinking_level='minimal')
    with genai.Client(api_key=key,vertexai=False,enterprise=False,http_options=options) as client:
        result=client.models.generate_content(model=config.model,contents=contents,config=types.GenerateContentConfig(**generation))
    candidate=result.candidates[0] if result.candidates else None
    finish=getattr(candidate,'finish_reason',None)
    finish=getattr(finish,'value',finish)
    usage=result.usage_metadata
    return {'content':result.text if candidate else None,'finish_reason':'stop' if finish=='STOP' else str(finish),'usage':{'prompt_tokens':usage.prompt_token_count,'completion_tokens':usage.candidates_token_count,'total_tokens':usage.total_token_count} if usage else None}


def generate_report(analytics_path,anomaly_path=None,quality_path=None,metadata_path=None,*,authorize_external=False,evidence_config=None,provider_config=None,env_path=None,transport=None,prepare_only=False):
    """Injected transports are always labeled mocked; default Gemini calls require authorization."""
    sources=load_source_reports(analytics_path,anomaly_path,quality_path,metadata_path)
    prepared=prepare_evidence(sources,evidence_config)
    key,environment_config=provider_environment(env_path)
    config=provider_config or replace(environment_config,max_output_tokens=min(5000,2600+800*max(0,len(prepared['payload']['events'])-1)));config.validate()
    report={'schema_version':VERSION,'report_id':uuid.uuid4().hex,'dataset_id':sources['dataset_id'],'processing_id':sources['processing_id'],
            'analytics_id':sources['analytics_id'],'detection_id':sources['detection_id'],'generated_timestamp_utc':datetime.now(timezone.utc).isoformat(),
            'provider':'gemini','model':config.model,'output_token_limit':config.max_output_tokens,'prompt_version':PROMPT_VERSION,'response_mode':response_format(config)['type'],
            'provider_provenance':'mocked_provider' if transport is not None else 'live_gemini_not_attempted','prepared_evidence':prepared,
            'generation_status':'not_attempted','validation':{'status':'not_attempted','narrative_status':'not_generated'},'ai_interpretation':None,
            'assessment':prepared['payload']['assessment'],'requests':[],'retry_count':0,'total_request_duration_seconds':None,'token_usage':None,
            'failure_code':None,'retry_after_seconds':None,'fallback_label':'Deterministic source summary; not AI-generated.'}
    if prepare_only:
        report['generation_status']='deterministic_preview';return report
    if transport is None and authorize_external is not True:
        report['generation_status']='authorization_required';report['failure_code']='external_authorization_required';return report
    if transport is None and (not key or not isinstance(key,str) or any(c.isspace() for c in key)):
        report['generation_status']='provider_unavailable';report['failure_code']='missing_or_invalid_key_configuration';return report
    load_provider_sdk()
    errors=None;usage_totals={};start=time.monotonic()
    for attempt in range(config.max_attempts):
        report['retry_count']=attempt;request_start=time.monotonic()
        if transport is None:report['provider_provenance']='live_gemini_attempted'
        try:
            result=transport(build_messages(prepared['payload'],errors),config) if transport is not None else gemini_request(build_messages(prepared['payload'],errors),config,key)
            duration=time.monotonic()-request_start
            request={'attempt':attempt+1,'duration_seconds':duration,'status':'received','usage':None}
            usage=result.get('usage')
            if usage is not None:
                clean={k:v for k,v in usage.items() if k in ('prompt_tokens','completion_tokens','total_tokens') and type(v) is int and v>=0}
                request['usage']=clean or None
                for k,v in clean.items():usage_totals[k]=usage_totals.get(k,0)+v
            report['requests'].append(request)
            if result.get('finish_reason')!='stop':raise p.ValidationError('AI output was truncated or did not finish normally')
            response=normalize_response(parse_response(result.get('content')),prepared)
            validation=validate_response(response,prepared);report['validation']=validation
            if validation['status']=='rejected':
                errors=validation['errors'];request['status']='validation_rejected'
                report['generation_status']='validation_failed';report['failure_code']='unsupported_ai_response'
                continue
            report.update(ai_interpretation=response,generation_status='generated',failure_code=None,fallback_label=None)
            if transport is None:report['provider_provenance']='live_gemini_response_verified_structurally'
            break
        except p.ValidationError as error:
            errors=[str(error)];report['validation']={'status':'rejected','errors':errors,'narrative_status':'not_published'}
            report['generation_status']='validation_failed';report['failure_code']='invalid_or_truncated_ai_response'
        except (provider_errors.APIError,httpx2.RequestError) as error:
            code,retryable,delay=provider_error(error)
            report['requests'].append({'attempt':attempt+1,'duration_seconds':time.monotonic()-request_start,'status':code,'usage':None})
            report.update(generation_status='provider_unavailable',failure_code=code,retry_after_seconds=delay)
            if not retryable or attempt+1>=config.max_attempts or delay is None or delay>config.max_retry_wait_seconds:break
            time.sleep(delay)
        except (KeyError,TypeError,ValueError,IndexError):
            report['generation_status']='provider_unavailable';report['failure_code']='malformed_provider_envelope';break
    report['total_request_duration_seconds']=time.monotonic()-start
    report['token_usage']=usage_totals or None
    if report['generation_status']=='generated':report['fallback_label']=None
    return report


def safe_text(value):
    # Model prose is text, not HTML, active links or executable code.
    return html.escape(str(value)).replace('|','\\|').replace('\n',' ')


def render_markdown(report):
    payload=report['prepared_evidence']['payload'];ai=report['ai_interpretation']
    title='AI-Generated Network Performance Report' if ai and report['provider_provenance']!='mocked_provider' else 'Mocked AI Network Report — Test Output' if ai else 'Deterministic Network Summary — AI Report Unavailable'
    lines=['# '+title,'',f"Generation: **{report['generation_status']}** · Validation: **{report['validation']['status']}**",'',
           '## Executive Summary','',f"Assessment: **{report['assessment'].replace('_',' ').capitalize()}**. Detected events: **{payload['anomaly_summary']['total_events'] if payload['anomaly_summary']['total_events'] is not None else 'not supplied'}**.",
           f"Detailed events supplied to the model: {payload['anomaly_summary']['events_included']}; omitted: {payload['anomaly_summary']['events_omitted'] if payload['anomaly_summary']['events_omitted'] is not None else 'unknown'}."]
    if ai:lines+=['','**AI interpretation — not a verified causal conclusion:** '+safe_text(ai['executive_summary'])]
    else:lines+=['',report['fallback_label'] or 'AI interpretation unavailable.',f"Failure/status: {report['failure_code'] or report['generation_status']}."]
    context=payload['monitoring_context'];lines+=['','## Monitoring Scope','',f"Sources: {', '.join(context['data_sources'])}. Samples: {context['measurement_count']}. Interface scopes: {context['scope_count']}.",f"Observed period: {context['monitoring_period'][0]} to {context['monitoring_period'][1]}.",f"Session duration: {context['session_duration_seconds']} seconds; configured sampling interval: {context['sampling_interval_seconds']} seconds.",'','## Network Performance Overview','','Values below are copied from deterministic source evidence; blanks/unavailable values are not zero.','','| Scope | Metric | Statistic | Value | Unit |','|---|---|---|---:|---|']
    for fact in payload['facts']:
        value='Unavailable' if fact['value'] is None else fact['value']
        lines.append('| '+' | '.join(safe_text(x) for x in (fact['scope'],fact['metric'].replace('_',' '),fact['statistic'].replace('_',' '),value,fact['unit']))+' |')
    if ai:
        lines+=['','**AI performance interpretation:** '+safe_text(ai['network_performance_interpretation']),'','## Important Analytical Findings']
        for finding in ai['findings']:
            lines+=['',f"**{safe_text(finding['title'])}** — {safe_text(finding['interpretation'])}", 'Evidence: '+', '.join(finding['evidence_ids'])+'.']
    lines+=['','## Detected Anomalies']
    if payload['anomaly_summary']['total_events'] is None:lines+=['','Anomaly report not supplied; detection outcome is unknown.']
    elif not payload['anomaly_summary']['total_events']:lines+=['','No anomalies were detected within evaluated measurements and configured rules. This does not establish complete network health.']
    for event in payload['events']:
        thresholds='; '.join(f"{hit['direction']} {hit['level']}: {hit['value']} {event['unit']}" for hit in event['thresholds']) or 'no fixed threshold in selected supporting evidence'
        b=event['baseline']
        baseline=f"mean {b['baseline_mean']}, sample SD {b['baseline_standard_deviation']}, prior observations {b['baseline_count']}, Z-score {b['z_score']}" if b else 'not available'
        lines+=['',f"**{event['event_id']}** — {event['metric']}, {event['severity']}, {event['classification']}, {event['status']}.",f"Observed range: {event['minimum_observed_value']}–{event['maximum_observed_value']} {event['unit']}; abnormal observations: {event['abnormal_observations']}; observed abnormal span: {event['observed_abnormal_duration_seconds']} seconds.",f"Period: {event['start_timestamp_utc']} to {event['last_abnormal_timestamp_utc']}; recovery: {event['recovery_timestamp_utc'] or 'not confirmed'}.",f"Methods: {', '.join(event['detection_methods'])}; threshold evidence: {thresholds}; baseline evidence: {baseline}.", 'Evidence: '+', '.join(event['evidence_ids'])+'.']
        if ai:
            explanation=next(e for e in ai['anomaly_explanations'] if e['event_id']==event['event_id'])
            lines+=['**AI interpretation:** '+safe_text(explanation['interpretation'])]
    if ai:
        lines+=['','## Related Metric Observations','','**AI interpretation:** '+safe_text(ai['related_observations']),'','## Possible Explanations']
        for hypothesis in ai['possible_explanations']:
            lines+=['',f"**{hypothesis['status']}** — {safe_text(hypothesis['hypothesis'])}",'Alternatives: '+'; '.join(safe_text(x) for x in hypothesis['alternative_explanations'])+'.','Missing information: '+'; '.join(safe_text(x) for x in hypothesis['missing_information'])+'.','Verify: '+'; '.join(safe_text(x) for x in hypothesis['verification_steps'])+'.','Evidence: '+', '.join(hypothesis['evidence_ids'])+'.']
        lines+=['','## Recommended Investigation Actions']
        for action in ai['recommended_actions']:
            lines+=['',f"- **{action['priority']}**: {safe_text(action['action'])}. {safe_text(action['reason'])}. Expected investigation outcome: {safe_text(action['expected_investigation_outcome'])}. Evidence: {', '.join(action['evidence_ids'])}."]
    lines+=['','## Data Quality and Limitations','']+['- '+safe_text(text) for text in payload['limitations']]
    if ai:lines+=['- AI disclosure: '+safe_text(text) for text in ai['data_quality_limitations']]
    if payload.get('quality_summary'):
        q=payload['quality_summary'];lines+=['',f"Quality status: {q['status']}; source/output/rejected rows: {q['total_input_rows']} / {q['output_rows']} / {q['rejected_rows']}; sampling gaps: {q['sampling_gaps']}.",'Unsupported metrics: '+', '.join(q['unsupported_metrics'])+'.']
    if payload.get('detection_coverage'):
        c=payload['detection_coverage'];lines+=['',f"Detection coverage: {c['series_count']} series; {c['threshold_evaluations']} threshold evaluations; {c['statistical_evaluations']} statistical evaluations.",'Unavailable/insufficient metrics: '+', '.join(c['unavailable_metrics'])+'.']
    lines+=['','## Overall Assessment','',report['assessment'].replace('_',' ').capitalize()+'. Free-text AI interpretation is not proof of a root cause or network-wide health.']
    if ai:lines+=['',safe_text(ai['overall_assessment']['interpretation'])]
    lines+=['','## Evidence References','',f"Dataset: {report['dataset_id']}. Processing: {report['processing_id']}. Analytics: {report['analytics_id']}. Detection: {report['detection_id'] or 'not supplied'}.",f"Evidence selection: {payload['selection']['facts_included']} of {payload['selection']['facts_available']} scalar facts. Full JSON retains source pointers and source report fingerprints."]
    for fact in payload['facts']:
        source=report['prepared_evidence']['provenance'][fact['evidence_id']]
        lines+=['- '+fact['evidence_id']+' → '+source['source_report']+source['source_pointer']]
    usage=report['token_usage']
    usage_text=f"input {usage.get('prompt_tokens','not supplied')}, output {usage.get('completion_tokens','not supplied')}, total {usage.get('total_tokens','not supplied')}" if usage else 'not supplied'
    lines+=['','## Report Generation Information','',f"Provider: {report['provider']}; model: {report['model']}; provenance: {report['provider_provenance']}; prompt: {report['prompt_version']}.",f"Requests: {len(report['requests'])}; retry count: {report['retry_count']}; elapsed request workflow: {report['total_request_duration_seconds']} seconds; token usage: {usage_text}.",'','Structured reference and numerical checks do not prove every free-text interpretation is correct.']
    return '\n'.join(lines)+'\n'


def export_reports(report,output_dir=None):
    directory=safe_directory(output_dir or ROOT/'reports');ident=report.get('report_id','')
    if not re.fullmatch('[a-f0-9]{32}',ident):raise p.ValidationError('Invalid AI report identifier')
    staged=[];published=[]
    try:
        contents={'json':json.dumps(report,indent=2,allow_nan=False)+'\n','md':render_markdown(report)}
        for suffix,content in contents.items():
            if len(content.encode())>2*1024*1024:raise p.ValidationError('Final report exceeds 2 MiB limit')
            temp=directory/('.ai_'+uuid.uuid4().hex+'.tmp');target=directory/f'ai_report_{ident}.{suffix}';staged.append((temp,target))
            with exclusive_file(temp) as stream:stream.write(content)
        for temp,target in staged:os.link(temp,target);published.append(target)
    except (OSError,ValueError,TypeError):
        for target in published:target.unlink(missing_ok=True)
        raise p.ValidationError('Report output failed; no new incomplete report pair retained') from None
    finally:
        for temp,target in staged:temp.unlink(missing_ok=True)
    return {path.suffix[1:]:str(path) for path in published}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--analytics-report',required=True);parser.add_argument('--anomaly-report');parser.add_argument('--quality-report');parser.add_argument('--metadata');parser.add_argument('--output-dir')
    parser.add_argument('--prepare-only',action='store_true',help='Write a deterministic evidence preview without any provider request')
    parser.add_argument('--authorize-external',action='store_true',help='Explicitly authorize sending the bounded sanitized evidence to Google Gemini')
    parser.add_argument('--max-facts',type=int,default=48);parser.add_argument('--max-events',type=int,default=5);parser.add_argument('--evidence-bytes',type=int,default=16000)
    args=parser.parse_args(argv)
    try:
        report=generate_report(args.analytics_report,args.anomaly_report,args.quality_report,args.metadata,authorize_external=args.authorize_external,evidence_config=EvidenceConfig(args.max_facts,args.max_events,args.evidence_bytes),prepare_only=args.prepare_only)
        paths=export_reports(report,args.output_dir)
        print('Dataset:',report['dataset_id']);print('Provider:',report['provider'],'| model:',report['model'])
        print('Evidence facts:',len(report['prepared_evidence']['payload']['facts']),'| generation:',report['generation_status'],'| validation:',report['validation']['status'])
        print('Provenance:',report['provider_provenance'],'| failure:',report['failure_code'] or 'none')
        print('JSON:',paths['json']);print('Markdown:',paths['md'])
        if report['generation_status']!='generated':print('Deterministic source summary preserved; this is not a successful AI report.')
        return 0 if report['generation_status'] in ('generated','deterministic_preview') else 2
    except (p.ValidationError,OSError,ValueError,RecursionError) as error:
        print('Report rejected:',str(error) if isinstance(error,p.ValidationError) else 'Input/output or configuration unavailable');return 2

if __name__=='__main__':raise SystemExit(main())
