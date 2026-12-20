"""Hosted memory boundary: scoped process ownership and no background activation."""
import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock,patch
from suite.hosted import HostedModules
class HostedTests(unittest.IsolatedAsyncioTestCase):
    async def test_background_and_unknown_requests_never_start_processes(self):
        manager=HostedModules(None)
        with patch('suite.hosted.asyncio.create_subprocess_exec') as spawn:
            self.assertFalse(await manager.ensure('network'))
            self.assertFalse(await manager.ensure('untrusted',activate=True))
            spawn.assert_not_called()
    async def test_switch_stops_owned_process_and_strips_gateway_credentials(self):
        process=SimpleNamespace(returncode=None,pid=987654,terminate=lambda:None,wait=AsyncMock(return_value=0))
        client=SimpleNamespace(get=AsyncMock(return_value=SimpleNamespace(status_code=200)))
        manager=HostedModules(client)
        env={'SUITE_PUBLIC_ORIGIN':'https://suite.example.test','SUITE_AUTH_PASSWORD':'synthetic-do-not-forward','SUITE_AUTH_USER':'operator'}
        with patch.dict('os.environ',env),patch('suite.hosted.asyncio.create_subprocess_exec',AsyncMock(return_value=process)) as spawn,patch('suite.hosted.psutil.Process') as parent:
            parent.return_value.children.return_value=[]
            self.assertTrue(await manager.ensure('network',activate=True))
            self.assertNotIn('SUITE_AUTH_PASSWORD',spawn.call_args.kwargs['env'])
            self.assertTrue(await manager.ensure('network'))
            self.assertFalse(await manager.ensure('telecom'))
            self.assertEqual(spawn.await_count,1)
            self.assertTrue(await manager.ensure('telecom',activate=True))
            self.assertEqual(process.wait.await_count,1)
            self.assertEqual(spawn.await_count,2)
            await manager.stop()
            self.assertIsNone(manager.active)
