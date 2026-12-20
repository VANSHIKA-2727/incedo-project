"""Gateway routing/authentication and lazy homepage contracts; no AI or scanners."""
import base64
import unittest
from unittest.mock import patch
from pathlib import Path
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from suite.gateway import app,safe_headers,BUNDLE
from suite.launch import validate

class GatewayTests(unittest.TestCase):
    def test_home_is_lazy_and_module_targets_are_fixed(self):
        with TestClient(app,base_url="http://127.0.0.1") as client:
            response=client.get('/');self.assertEqual(response.status_code,200)
            self.assertIn('Intelligent Network &amp; DevSecOps Suite',response.text)
            self.assertEqual(client.get('/',headers={'host':'untrusted.example'}).status_code,400)
            self.assertIn('new Map()',response.text);self.assertNotIn('<iframe src=',response.text)
            self.assertEqual(client.get('/unknown/etc/passwd').status_code,404)
            self.assertEqual(client.get('/devsecops/file',headers={'content-length':str(2**31)}).status_code,413)
    def test_hosted_denies_http_without_auth_and_requires_secure_configuration(self):
        with patch.dict('os.environ',{'SUITE_HOSTED':'1','SUITE_AUTH_USER':'operator','SUITE_AUTH_PASSWORD':'unit-test-placeholder-credential','SUITE_PUBLIC_ORIGIN':'https://suite.example.test'}):
            with TestClient(app,base_url="http://127.0.0.1") as client:
                self.assertEqual(client.get('/').status_code,401)
                self.assertEqual(client.get('/network/').status_code,401)
                token=base64.b64encode(b'operator:unit-test-placeholder-credential').decode()
                self.assertEqual(client.get('/',headers={'authorization':'Basic '+token}).status_code,200)
            with patch.dict('os.environ',{'SUITE_PUBLIC_ORIGIN':'https://suite.example.test/not-an-origin'}):
                with self.assertRaises(ValueError):validate('0.0.0.0',8620)
        with patch.dict('os.environ',{'SUITE_HOSTED':'0'}):
            with self.assertRaises(ValueError):validate('0.0.0.0',8620)
    def test_public_hosted_access_needs_no_login_but_keeps_route_and_origin_guards(self):
        env={'SUITE_HOSTED':'1','SUITE_PUBLIC_ACCESS':'1','SUITE_AUTH_USER':'','SUITE_AUTH_PASSWORD':'','SUITE_PUBLIC_ORIGIN':'https://suite.example.test'}
        with patch.dict('os.environ',env),TestClient(app,base_url='http://127.0.0.1') as client:
            response=client.get('/')
            self.assertEqual(response.status_code,200);self.assertNotIn('www-authenticate',response.headers)
            self.assertEqual(client.get('/health').status_code,200)
            self.assertEqual(client.get('/unknown/path').status_code,404)
            self.assertEqual(client.get('/telecom/upload',headers={'content-length':str(66*1024*1024)}).status_code,413)
            for origin,code in [('https://foreign.example',1008),('https://suite.example.test',1013)]:
                with self.assertRaises(WebSocketDisconnect) as rejected:
                    with client.websocket_connect('ws://127.0.0.1/telecom/_stcore/stream',headers={'origin':origin}):pass
                self.assertEqual(rejected.exception.code,code)
            with patch('suite.launch.socket.socket') as sock,patch('suite.launch.Path.is_file',return_value=True):
                validate('0.0.0.0',8620)
                sock.assert_called()
            with patch.dict('os.environ',{'SUITE_PUBLIC_ORIGIN':'http://suite.example.test'}):
                with self.assertRaises(ValueError):validate('0.0.0.0',8620)
            with patch.dict('os.environ',{'SUITE_PUBLIC_ACCESS':'yes'}):
                with self.assertRaises(ValueError):validate('0.0.0.0',8620)

    def test_only_bundled_fingerprinted_assets_share_a_cache_url(self):
        path=next((BUNDLE/'static/js').glob('index.*.js')).relative_to(BUNDLE).as_posix()
        with TestClient(app,base_url='http://127.0.0.1') as client:
            urls=[]
            for module in ('telecom','network','devsecops'):
                response=client.get('/'+module+'/'+path,follow_redirects=False)
                self.assertEqual(response.status_code,308);urls.append(response.headers['location'])
            self.assertEqual(len(set(urls)),1)
            response=client.get(urls[0]);self.assertEqual(response.status_code,200)
            self.assertIn('immutable',response.headers['cache-control'])
            self.assertEqual(response.content,(BUNDLE/path).read_bytes())
            self.assertIn('etag',response.headers)
            self.assertEqual(client.get(urls[0],headers={'If-None-Match':response.headers['etag']}).status_code,304)
            self.assertEqual(client.get('/').headers['cache-control'],'no-store')
            self.assertEqual(client.get('/_suite/assets/app.py').status_code,404)
            self.assertEqual(client.get('/_suite/assets/static/js/../../app.py').status_code,404)

    def test_proxy_credentials_and_nominated_headers_never_reach_apps(self):
        actual=safe_headers([(b'Authorization',b'private'),(b'Connection',b'x-private'),(b'x-private',b'hidden'),(b'cookie',b'session'),(b'x-forwarded-for',b'untrusted')])
        self.assertEqual(actual,[(b'cookie',b'session')])
