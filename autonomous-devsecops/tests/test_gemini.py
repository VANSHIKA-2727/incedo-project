"""Provider routing and quota tests without external requests or real credentials."""
import os
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
import httpx
from openai import RateLimitError
from ai.evidence import AgentLimits
from ai.provider import GeminiProvider,ProviderError,create_provider,provider_settings

class GeminiTests(unittest.TestCase):
    def test_gemini_routes_only_its_credential_and_uses_supported_options(self):
        with patch.dict(os.environ,{'LLM_PROVIDER':'gemini','LLM_MODEL':'gemini-3.1-flash-lite','GEMINI_API_KEY':'gemini-test','LLM_API_KEY':'groq-test'}),patch('ai.provider.OpenAI') as client:
            provider=create_provider()
            self.assertIsInstance(provider,GeminiProvider)
            self.assertEqual(client.call_args.kwargs['api_key'],'gemini-test')
            self.assertEqual(client.call_args.kwargs['base_url'],'https://generativelanguage.googleapis.com/v1beta/openai/')
            client.return_value.chat.completions.create.return_value=NS(choices=[NS(message=NS(tool_calls=[NS(function=NS(name='inspect_project',arguments='{}'))],content=None))])
            self.assertEqual(provider.select([],[],AgentLimits(),lambda:90,require_tool=True),{'tool':'inspect_project','arguments':{}})
            options=client.return_value.chat.completions.create.call_args.kwargs
            self.assertEqual(options['tool_choice'],'required')
            self.assertNotIn('parallel_tool_calls',options)
            self.assertEqual(options['reasoning_effort'],'minimal')
            provider.close();client.return_value.close.assert_called_once()

    def test_assessment_only_requests_json_without_tools(self):
        with patch('ai.provider.OpenAI') as client:
            provider=GeminiProvider(key='test',model='gemini-3.1-flash-lite')
            client.return_value.chat.completions.create.return_value=NS(choices=[NS(message=NS(tool_calls=None,content='{"findings":[],"tool_calls":[]}'))])
            provider.select([],[],AgentLimits(),lambda:90)
            options=client.return_value.chat.completions.create.call_args.kwargs
            self.assertNotIn('tools',options)
            self.assertEqual(options['tool_choice'],'none')
            self.assertEqual(options['response_format'],{'type':'json_object'})

    def test_missing_gemini_key_does_not_reuse_groq_key(self):
        with patch.dict(os.environ,{'LLM_PROVIDER':'gemini','GEMINI_API_KEY':'','LLM_API_KEY':'groq-test'}),patch('ai.provider.OpenAI') as client:
            with self.assertRaisesRegex(ProviderError,'missing_provider_credentials'):create_provider()
            client.assert_not_called()

    def test_gemini_report_and_required_tool_validation(self):
        with patch('ai.provider.OpenAI') as client:
            provider=GeminiProvider(key='test',model='gemini-3.1-flash-lite')
            client.return_value.chat.completions.create.return_value=NS(choices=[NS(message=NS(tool_calls=None,content='{"findings":[]}'))])
            self.assertEqual(provider.select([],[],AgentLimits(),lambda:90),{'report':{'findings':[]}})
            with self.assertRaisesRegex(ProviderError,'provider_required_tool_missing'):provider.select([],[],AgentLimits(),lambda:90,require_tool=True)

    def test_gemini_429_stops_when_retry_would_exceed_budget(self):
        response=httpx.Response(429,headers={'retry-after':'60'},request=httpx.Request('POST','https://generativelanguage.googleapis.com'))
        with patch('ai.provider.OpenAI') as client,patch('ai.provider.time.sleep') as sleep:
            provider=GeminiProvider(key='test',model='gemini-3.1-flash-lite')
            client.return_value.chat.completions.create.side_effect=RateLimitError('sensitive response body',response=response,body=None)
            with self.assertRaises(ProviderError) as caught:provider.select([],[],AgentLimits(),lambda:90)
            self.assertEqual(str(caught.exception),'provider_rate_limit')
            self.assertEqual(caught.exception.rate_limits,{'retry-after':60})
            sleep.assert_not_called()

    def test_unknown_provider_rejected_without_network(self):
        with patch.dict(os.environ,{'LLM_PROVIDER':'untrusted'}),patch('ai.provider.OpenAI') as client:
            with self.assertRaisesRegex(ProviderError,'unsupported_provider'):provider_settings()
            client.assert_not_called()
