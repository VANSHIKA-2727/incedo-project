"""Hosted UI/backend must not expose server repositories, local CI or Docker actions."""
import unittest
from unittest.mock import patch
import dashboard as ui
class HostedModeTests(unittest.TestCase):
    def test_hosted_agent_budget_matches_scanner_cold_start(self):
        from ai.evidence import AgentLimits
        with patch.dict('os.environ',{'SUITE_HOSTED':'1'}):
            self.assertEqual(AgentLimits().tool_timeout,90)
            self.assertEqual(AgentLimits(tool_timeout=10).tool_timeout,10)
        with patch.dict('os.environ',{'SUITE_HOSTED':'0'}):
            self.assertEqual(AgentLimits().tool_timeout,45)

    def test_worker_preserves_hosted_policy_without_gateway_credentials(self):
        import subprocess
        from types import SimpleNamespace
        session=SimpleNamespace(project=ui.FIXTURES,kind='upload',data={})
        with patch.dict('os.environ',{'SUITE_HOSTED':'1','SUITE_AUTH_PASSWORD':'test-only-gateway-credential'}),patch('dashboard.subprocess.run',side_effect=subprocess.TimeoutExpired('worker',1)) as worker:
            with self.assertRaises(ui.DashboardError):ui.cli(session,'investigate',authorized=True)
            env=worker.call_args.kwargs['env']
            self.assertEqual(env['SUITE_HOSTED'],'1')
            self.assertNotIn('SUITE_AUTH_PASSWORD',env)

    def test_public_demo_does_not_list_saved_investigations(self):
        from types import SimpleNamespace
        with patch.dict('os.environ',{'SUITE_HOSTED':'1','SUITE_PUBLIC_ACCESS':'1'}),patch('dashboard.Path.exists',side_effect=AssertionError('History must not touch disk')):
            self.assertEqual(ui.histories(SimpleNamespace(pid='synthetic-project')),[])

    def test_hosted_paths_and_runtime_fail_before_access(self):
        with patch.dict('os.environ',{'SUITE_HOSTED':'1'}),patch('dashboard.validate_project') as validate:
            with self.assertRaises(ui.DashboardError):ui.authorized_local(str(ui.DEMO))
            validate.assert_not_called()
            with self.assertRaises(ui.DashboardError):ui.require_demo(None)
            self.assertEqual(ui.pipeline_options(None),[])
