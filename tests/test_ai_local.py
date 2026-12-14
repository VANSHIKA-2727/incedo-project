"""Local-provider boundary and frontend tests; deterministic tests do not run a model."""
import json
import os
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from ai.agent import ProviderError
from ai.local_provider import OllamaProvider, local_status, ENDPOINT, _NoRedirect
from ai.investigate import run_investigation
from backend.engine import ROOT
from test_ai import evidence, MockProvider, calls, final, finding


class LocalTests(unittest.TestCase):
    def test_adapter_native_tools_no_keys_or_thinking(self):
        provider = OllamaProvider()
        first = {'message': {'content': '', 'thinking': 'private reasoning must not be retained',
                             'tool_calls': [{'function': {'name': 'get_data_limitations', 'arguments': {}}}]}}
        with patch('ai.local_provider._request', return_value=first) as request:
            result = provider.complete([{'role': 'user', 'content': 'masked evidence'}])
            self.assertNotIn('thinking', json.dumps(result))
            self.assertNotIn('private reasoning', json.dumps(result))
            self.assertEqual(result['tool_calls'][0]['arguments'], '{}')
            payload = request.call_args.args[1]
            self.assertFalse(payload['think'])
            self.assertEqual(payload['model'], 'qwen3:4b')
            self.assertNotIn('api_key', json.dumps(payload))
            self.assertEqual(payload['options']['num_ctx'], 16384)
        messages = [{'role': 'assistant', 'content': None, 'tool_calls': [
            {'id': 'safe_id', 'function': {'name': 'get_data_limitations', 'arguments': '{}'}}]},
            {'role': 'tool', 'tool_call_id': 'safe_id', 'content': '{"limitations": []}'}]
        with patch('ai.local_provider._request', return_value={'message': {'content': '{"findings": []}'}}) as request:
            provider.complete(messages)
            converted = request.call_args.args[1]['messages']
            self.assertEqual(converted[-1]['tool_name'], 'get_data_limitations')
            self.assertEqual(converted[0]['tool_calls'][0]['function']['arguments'], {})
        for model in ('qwen3:cloud', 'remote-cloud', 'https://external/model'):
            with self.assertRaises(ValueError):
                OllamaProvider(model)
        with self.assertRaises(ProviderError):
            _NoRedirect().redirect_request(None, None, 302, '', {}, 'https://external.example')
        self.assertEqual(ENDPOINT, 'http://127.0.0.1:11434')

    def test_readiness_and_failure(self):
        with patch('ai.local_provider._request', return_value={'models': [{'name': 'qwen3:4b'}]}):
            self.assertEqual(local_status(), 'ready')
            self.assertEqual(local_status('missing-model'), 'local_model')
        with patch('ai.local_provider._request', side_effect=ProviderError('safe', 'local_connection')):
            self.assertEqual(local_status(), 'local_connection')
            with self.assertRaises(ProviderError) as error:
                OllamaProvider().complete([])
            self.assertEqual(error.exception.code, 'local_connection')

    def test_local_pipeline_without_cloud_auth(self):
        with evidence() as store, patch.dict(os.environ, {'OPENAI_API_KEY': '', 'OPENAI_MODEL': ''}):
            mock = MockProvider([calls(('get_grouped_evidence', {'dimension': 'network'})), final([finding(store)])])
            with patch('ai.local_provider.OllamaProvider', return_value=mock), \
                 patch('ai.investigate.OpenAIProvider', side_effect=AssertionError('Cloud must not be used')):
                report = run_investigation(store, provider_name='ollama', authorized=False)
            metadata = report['investigation_metadata']
            self.assertEqual(metadata['provider'], 'ollama')
            self.assertEqual(metadata['execution_mode'], 'local_ollama')
            self.assertFalse(metadata['external_ai_executed'])
            self.assertEqual(metadata['investigation_status'], 'completed')
            self.assertEqual(report['investigation_trace'][-1]['origin'], 'model')

    def test_frontend_does_not_offer_local_or_openai_providers(self):
        with patch.dict(os.environ,{'AI_PROVIDER':'ollama','GROQ_API_KEY':''}),patch('streamlit.secrets',{}),patch('ai.local_provider.local_status') as status:
            app=AppTest.from_file(str(ROOT/'app.py'),default_timeout=30).run()
            app.get('segmented_control')[0].set_value('AI Investigation').run()
            self.assertFalse(app.exception)
            self.assertFalse(any(s.key=='investigation_provider' for s in app.selectbox))
            self.assertFalse(any(t.key=='local_model' for t in app.text_input))
            self.assertIn('Groq',app.checkbox(key='external_authorized').label)
            status.assert_not_called()


if __name__ == '__main__':
    unittest.main()
