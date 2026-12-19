"""Gateway routing/authentication and lazy homepage contracts; no AI or scanners."""
import base64
import unittest
from unittest.mock import patch
from pathlib import Path
from starlette.testclient import TestClient
from suite.gateway import app,safe_headers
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
    def test_proxy_credentials_and_nominated_headers_never_reach_apps(self):
        actual=safe_headers([(b'Authorization',b'private'),(b'Connection',b'x-private'),(b'x-private',b'hidden'),(b'cookie',b'session'),(b'x-forwarded-for',b'untrusted')])
        self.assertEqual(actual,[(b'cookie',b'session')])
