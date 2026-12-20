"""Render entrypoint policy; mocked exec and directory change, no deployment requests."""
import os
import unittest
from unittest.mock import patch
from scripts.render_start import main

class RenderStartTests(unittest.TestCase):
    def test_public_demo_is_default_and_private_override_is_preserved(self):
        for override,expected in [(None,'1'),('0','0')]:
            env={'RENDER_EXTERNAL_URL':'https://suite.example.test','PORT':'10000'}
            if override is not None:env['SUITE_PUBLIC_ACCESS']=override
            with patch.dict(os.environ,env,clear=True),patch('scripts.render_start.os.chdir'),patch('scripts.render_start.os.execv') as execute:
                main()
                self.assertEqual(os.environ['SUITE_PUBLIC_ACCESS'],expected)
                self.assertEqual(os.environ['SUITE_HOSTED'],'1')
                self.assertEqual(os.environ['SUITE_PUBLIC_ORIGIN'],'https://suite.example.test')
                execute.assert_called_once()
