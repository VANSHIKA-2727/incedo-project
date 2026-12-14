"""Ollama adapter: loopback only, no keys/proxies/cloud fallback or reasoning logs."""
import json
import socket
import urllib.error
import urllib.request
from ai.agent import ProviderError, parse_json
from ai.tools import SCHEMAS
from backend.evidence import require

ENDPOINT = 'http://127.0.0.1:11434'
DEFAULT_MODEL = 'qwen3:4b'


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError('Ollama redirect rejected.', 'local_connection')


def _request(route, payload=None, timeout=3):
    # Ignore HTTP_PROXY/HTTPS_PROXY; dataset evidence must stay on loopback.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    data = None if payload is None else json.dumps(payload, allow_nan=False).encode()
    require(data is None or len(data) <= 512000)
    request = urllib.request.Request(ENDPOINT + route, data=data,
                                     headers={'Content-Type': 'application/json'})
    try:
        with opener.open(request, timeout=timeout) as response:
            content = response.read(512001)
            require(len(content) <= 512000)
            return parse_json(content.decode()) if len(content) <= 40000 else json.loads(content)
    except urllib.error.HTTPError as error:
        code = 'local_model' if error.code == 404 else 'local_runtime'
        raise ProviderError('Local Ollama request failed.', code) from None
    except (TimeoutError, socket.timeout):
        raise ProviderError('Local model request timed out.', 'local_timeout') from None
    except (urllib.error.URLError, ConnectionError, OSError):
        raise ProviderError('Cannot connect to local Ollama.', 'local_connection') from None


def local_status(model=DEFAULT_MODEL):
    """Safe readiness check; never initiates generation or model downloading."""
    try:
        result = _request('/api/tags')
        names = [item['name'] for item in result['models']]
        return 'ready' if model in names else 'local_model'
    except (ProviderError, ValueError, KeyError, TypeError):
        return 'local_connection'


class OllamaProvider:
    def __init__(self, model=DEFAULT_MODEL, timeout=240):
        import re
        require(isinstance(model, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,119}', model))
        require('cloud' not in model.lower())
        require(0 < timeout <= 300)
        self.model, self.timeout = model, timeout

    def complete(self, messages):
        """Translate established tool messages; discard Ollama's thinking field."""
        converted = []
        call_names = {}
        for message in messages:
            item = {'role': message['role'], 'content': message.get('content') or ''}
            if message.get('tool_calls'):
                item['tool_calls'] = []
                for call in message['tool_calls']:
                    function = call['function']
                    args = parse_json(function['arguments'])
                    # Invalid earlier calls were rejected by Tools; preserve a safe
                    # object for replay instead of crashing the local adapter.
                    args = args if isinstance(args, dict) else {}
                    item['tool_calls'].append({'type': 'function', 'function': {
                        'name': function['name'], 'arguments': args}})
                    call_names[call['id']] = function['name']
            if item['role'] == 'tool':
                item['tool_name'] = call_names.get(message['tool_call_id'], 'unknown')
            converted.append(item)
        try:
            result = _request('/api/chat', {
                'model': self.model, 'messages': converted, 'tools': SCHEMAS,
                'stream': False, 'think': False, 'keep_alive': '5m',
                'options': {'num_ctx': 16384, 'num_predict': 3000, 'temperature': 0, 'seed': 7},
            }, timeout=self.timeout)
            message = result['message']
            calls = []
            for index, call in enumerate(message.get('tool_calls') or []):
                function = call['function']
                require(isinstance(function['arguments'], dict))
                calls.append({'id': 'local_' + str(len(messages)) + '_' + str(index),
                              'name': function['name'], 'arguments': json.dumps(function['arguments'])})
            return {'content': message.get('content') or '', 'tool_calls': calls}
        except ProviderError:
            raise
        except (ValueError, TypeError, KeyError):
            raise ProviderError('Local model returned an invalid response.', 'local_response') from None
