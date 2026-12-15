"""Hosted Groq compatibility and consent; no external API calls."""
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from ai.agent import OpenAIProvider
from ai.investigate import run_investigation, setting
from backend.engine import ROOT
from test_ai import evidence, MockProvider, final, finding, calls


class GroqTests(unittest.TestCase):
    def test_sdk_endpoint_tools_and_limits(self):
        provider = OpenAIProvider('test-placeholder', 'openai/gpt-oss-20b', service='groq')
        self.addCleanup(provider.client.close)
        self.assertEqual(str(provider.client.base_url), 'https://api.groq.com/openai/v1/')
        self.assertEqual(provider.initial_group_limit, 1)
        message = SimpleNamespace(refusal=None, content='{"findings":[]}', tool_calls=[])
        with patch.object(provider.client.chat.completions, 'create', return_value=
                          SimpleNamespace(choices=[SimpleNamespace(message=message)])) as call:
            result = provider.complete([{'role': 'user', 'content': 'safe analytical evidence'}])
            self.assertEqual(result['tool_calls'], [])
            self.assertEqual(call.call_args.kwargs['max_completion_tokens'], 1500)
            self.assertEqual(call.call_args.kwargs['reasoning_effort'], 'low')
            self.assertEqual(call.call_args.kwargs['temperature'], 0)
            self.assertEqual(len(call.call_args.kwargs['tools']), 3)

    def test_correction_requests_json_without_more_tools(self):
        provider = OpenAIProvider('test-placeholder', 'openai/gpt-oss-20b', service='groq')
        self.addCleanup(provider.client.close)
        message = SimpleNamespace(refusal=None, content='{"findings": []}', tool_calls=[])
        with patch.object(provider.client.chat.completions, 'create', return_value=
                          SimpleNamespace(choices=[SimpleNamespace(message=message)])) as call:
            provider.complete([{'role': 'user', 'content':
                'Your proposed findings failed deterministic validation: invalid_evidence_path.'}])
            self.assertNotIn('tools', call.call_args.kwargs)
            self.assertEqual(call.call_args.kwargs['response_format'], {'type': 'json_object'})

    def test_successful_requests_have_no_fixed_wait_and_429_is_bounded(self):
        import httpx
        from openai import APIStatusError
        provider=OpenAIProvider('test-placeholder','openai/gpt-oss-20b',service='groq')
        self.addCleanup(provider.client.close)
        message=SimpleNamespace(refusal=None,content='{"findings":[]}',tool_calls=[])
        response=SimpleNamespace(choices=[SimpleNamespace(message=message)])
        with patch('ai.agent.time.sleep') as sleep,patch.object(provider.client.chat.completions,'create',return_value=response):
            provider.complete([]);provider.complete([]);sleep.assert_not_called()
        clock=[0.0]
        def sleep(seconds):clock[0]+=seconds
        error=APIStatusError('private',response=httpx.Response(429,headers={'retry-after':'2'},request=httpx.Request('POST','https://api.groq.com/openai/v1/chat/completions')),body={'code':'rate_limit_exceeded'})
        with patch('ai.agent.time.monotonic',side_effect=lambda:clock[0]),patch('ai.agent.time.sleep',side_effect=sleep),patch.object(provider.client.chat.completions,'create',side_effect=[error,response]) as call:
            provider.complete([]);self.assertEqual(call.call_count,2);self.assertEqual(clock[0],2)
        error.response.headers['retry-after']='99999'
        with patch('ai.agent.time.sleep') as sleep,patch.object(provider.client.chat.completions,'create',side_effect=error):
            from ai.agent import ProviderError
            with self.assertRaises(ProviderError):provider.complete([])
            sleep.assert_not_called()

    def test_cloud_consent_current_evidence_and_metadata(self):
        with evidence() as store, patch.dict(os.environ, {'GROQ_API_KEY': 'test-placeholder'}):
            with patch('ai.investigate.OpenAIProvider') as factory:
                with self.assertRaises(ValueError):
                    run_investigation(store, provider_name='groq', authorized=False)
                factory.assert_not_called()
                mock = MockProvider([calls(('get_grouped_evidence', {'dimension': 'network'})), final([finding(store)])])
                mock.initial_group_limit = 1
                factory.return_value = mock
                report = run_investigation(store, provider_name='groq', authorized=True)
                self.assertEqual(factory.call_args.kwargs['service'], 'groq')
                self.assertEqual(report['investigation_metadata']['provider'], 'groq')
                self.assertTrue(report['investigation_metadata']['external_ai_executed'])
                self.assertEqual(report['investigation_metadata']['provenance'], store.provenance)
                self.assertEqual(report['investigation_trace'][-1]['origin'], 'model')
                self.assertEqual(len(report['findings']), 1)

    def test_inconclusive_alternatives_and_bounded_repairs(self):
        import copy
        from ai.agent import investigate, verify_findings
        from ai.tools import Tools
        with evidence() as store:
            item = finding(store)
            item['alternatives'] = []
            self.assertEqual(len(verify_findings({'findings': [item]}, store.registry)), 1)
            missing = copy.deepcopy(item)
            missing['missing_information'] = []
            with self.assertRaises(ValueError):
                verify_findings({'findings': [missing]}, store.registry)
            bad = copy.deepcopy(item)
            bad['claims'][0]['value'] = 999
            mock = MockProvider([final([bad]), final([item])])
            mock.max_validation_repairs = 1
            result = investigate(Tools(store), mock)
            self.assertEqual(result['status'], 'completed')
            self.assertEqual(result['validation_repairs'], 1)
            self.assertEqual(result['findings'][0]['observation'][0]['value'], 1)
            self.assertIn('unsupported_numeric_value', result['validation_issues'])
            self.assertNotIn('999', json.dumps(mock.messages[-1]))
            # No infinite repair loop, and one invalid item must not discard an
            # independently verified finding from the same proposal.
            mock = MockProvider([final([item, bad]), final([item, bad])])
            mock.max_validation_repairs = 1
            result = investigate(Tools(store), mock)
            self.assertEqual(result['status'], 'partial')
            self.assertEqual(result['validation_repairs'], 1)
            self.assertEqual(len(result['findings']), 1)
            mock = MockProvider([final([bad])])
            mock.max_validation_repairs = 1
            result = investigate(Tools(store), mock, max_steps=1)
            self.assertEqual(result['status'], 'partial')
            self.assertEqual(result['findings'], [])
            self.assertEqual(result['validation_repairs'], 0)

    def test_ui_free_tier_gating_and_secrets_lookup(self):
        with patch.dict(os.environ, {'AI_PROVIDER': 'groq', 'GROQ_API_KEY': ''}), patch('streamlit.secrets', {}):
            app = AppTest.from_file(str(ROOT/'app.py'), default_timeout=30).run()
            self.assertFalse(app.exception)
            app.get('segmented_control')[0].set_value('AI Investigation').run()
            self.assertFalse(any(s.key == 'investigation_provider' for s in app.selectbox))
            self.assertTrue(app.button(key='start_ai').disabled)
            self.assertIn('Groq', app.checkbox(key='external_authorized').label)
            self.assertTrue(any('GROQ_API_KEY' in message.value for message in app.info))
        with patch.dict(os.environ, {'GROQ_API_KEY': ''}), patch('streamlit.secrets', {'GROQ_API_KEY': 'deployment-placeholder'}):
            self.assertEqual(setting('GROQ_API_KEY'), 'deployment-placeholder')
        with patch.dict(os.environ, {'GROQ_API_KEY': 'environment-placeholder'}), patch('streamlit.secrets', {'GROQ_API_KEY': 'other'}):
            self.assertEqual(setting('GROQ_API_KEY'), 'environment-placeholder')


if __name__ == '__main__':
    unittest.main()
