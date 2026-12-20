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

    def test_hosted_paths_and_runtime_fail_before_access(self):
        with patch.dict('os.environ',{'SUITE_HOSTED':'1'}),patch('dashboard.validate_project') as validate:
            with self.assertRaises(ui.DashboardError):ui.authorized_local(str(ui.DEMO))
            validate.assert_not_called()
            with self.assertRaises(ui.DashboardError):ui.require_demo(None)
            self.assertEqual(ui.pipeline_options(None),[])
