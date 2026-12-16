"""Allowlisted hosted endpoints; credentials never enter tool arguments or reports."""
import json
import os
import time
import math
from openai import OpenAI, APIConnectionError, APITimeoutError, APIStatusError

class ProviderError(Exception):
    def __init__(self,code,rate_limits=None):
        super().__init__(code)
        self.rate_limits=rate_limits or {}


def rate_limit_headers(headers):
    """Only bounded numeric quota counters; no response body, key or request headers."""
    result={}
    for name in ('retry-after','x-ratelimit-limit-requests','x-ratelimit-limit-tokens',
                 'x-ratelimit-remaining-requests','x-ratelimit-remaining-tokens'):
        try:value=float(headers.get(name,''))
        except (ValueError,TypeError):continue
        if 0<=value<=1000000000:result[name]=value
    return result

PROVIDERS={
    'groq':{'label':'Groq','endpoint':'https://api.groq.com/openai/v1','model':'openai/gpt-oss-20b','key':'LLM_API_KEY'},
    'gemini':{'label':'Google Gemini','endpoint':'https://generativelanguage.googleapis.com/v1beta/openai/','model':'gemini-3.1-flash-lite','key':'GEMINI_API_KEY'},
}


def provider_settings():
    name=os.environ.get('LLM_PROVIDER','groq').strip().lower()
    if name not in PROVIDERS:raise ProviderError('unsupported_provider')
    settings=dict(PROVIDERS[name]);settings['name']=name
    settings['model']=os.environ.get('LLM_MODEL') or settings['model']
    return settings


def create_provider():
    return GeminiProvider() if provider_settings()['name']=='gemini' else GroqProvider()


class GroqProvider:
    name='groq'

    def __init__(self,key=None,model=None):
        settings=PROVIDERS[self.name]
        key=key or os.environ.get(settings['key'])
        if not key:raise ProviderError('missing_provider_credentials')
        self.model=model or os.environ.get('LLM_MODEL') or settings['model']
        self.usage={'requests':0,'retries':0,'wait_seconds':0,'input_characters':0}
        self.client=OpenAI(api_key=key,base_url=settings['endpoint'],max_retries=0)

    def close(self):
        self.client.close()

    def select(self,messages,schemas,limits,remaining,*,require_tool=False):
        for attempt in range(limits.provider_retries+1):
            if remaining()<1:raise ProviderError('provider_retry_budget_exhausted')
            try:
                self.usage['requests']+=1
                self.usage['input_characters']+=len(json.dumps(messages,separators=(',',':')))+len(json.dumps(schemas,separators=(',',':')))
                options={'model':self.model,'messages':messages,'tools':schemas,
                    'tool_choice':'required' if require_tool else 'auto','max_completion_tokens':2048,
                    'timeout':min(limits.provider_timeout,remaining())}
                if not schemas and not require_tool:
                    options.pop('tools');options['tool_choice']='none'
                    options['response_format']={'type':'json_object'}
                if self.name=='groq':options['parallel_tool_calls']=False
                else:options['reasoning_effort']='minimal'
                response=self.client.chat.completions.create(**options)
                message=response.choices[0].message
                if message.tool_calls:
                    if len(message.tool_calls)!=1:raise ProviderError('multiple_tool_requests_rejected')
                    call=message.tool_calls[0]
                    if len(call.function.arguments)>8000:raise ProviderError('oversized_provider_response')
                    return {'tool':call.function.name,'arguments':json.loads(call.function.arguments)}
                if require_tool:raise ProviderError('provider_required_tool_missing')
                if not message.content or len(message.content)>16000:raise ProviderError('malformed_provider_response')
                return {'report':json.loads(message.content)}
            except (json.JSONDecodeError,IndexError,AttributeError):raise ProviderError('malformed_provider_response') from None
            except (APIConnectionError,APITimeoutError):
                if attempt==limits.provider_retries:raise ProviderError('provider_connection_or_timeout') from None
            except APIStatusError as error:
                if error.status_code==401 or (error.status_code==403 and self.name=='gemini'):raise ProviderError('provider_credentials_rejected') from None
                if error.status_code not in (429,500,502,503,504) or attempt==limits.provider_retries:
                    raise ProviderError('provider_rate_limit' if error.status_code==429 else 'provider_request_failed',rate_limit_headers(error.response.headers) if error.status_code==429 else None) from None
                try:delay=float(error.response.headers.get('retry-after','1'))
                except ValueError:delay=1
                if (not math.isfinite(delay) or not 0<=delay<=30 or delay+5>=remaining() or
                        (error.status_code==429 and rate_limit_headers(error.response.headers).get('x-ratelimit-remaining-requests')==0)):raise ProviderError('provider_rate_limit' if error.status_code==429 else 'provider_retry_budget_exhausted',rate_limit_headers(error.response.headers) if error.status_code==429 else None) from None
                delay=math.ceil(delay)
                self.usage['retries']+=1
                self.usage['wait_seconds']+=delay
                time.sleep(delay)


class GeminiProvider(GroqProvider):
    """Gemini compatibility API; never falls back to the Groq credential."""
    name='gemini'
