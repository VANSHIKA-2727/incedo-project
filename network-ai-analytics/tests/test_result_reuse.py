"""Session-local reuse must preserve evidence and detect changes in artifacts/settings."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ui.workflow import Workspace,Options
from backend import analytics as a
from backend.monitoring_session import SessionConfig

class ResultReuseTests(unittest.TestCase):
    def test_repeat_reuses_without_provider_and_setting_change_recomputes(self):
        source=Path(__file__).parent/'fixtures/anomalies/c_sustained_latency.csv'
        with tempfile.TemporaryDirectory() as directory:
            w=Workspace(storage_root=Path(directory).resolve());w.upload(source.read_bytes(),source.name)
            w.analyze();old=w.analytics
            with patch('ui.workflow.a.analyze_dataset',wraps=a.analyze_dataset) as run:
                w.analyze();self.assertIs(w.analytics,old);run.assert_not_called()
                w.configure(Options(window_seconds=60));w.analyze();self.assertEqual(run.call_count,1)
            report=Path(w.artifacts['analytics_json']['path']);report.write_text('{}')
            with self.assertRaises(ValueError):w.analyze()

    def test_hosted_collection_is_blocked_before_interface_discovery(self):
        with patch.dict('os.environ',{'SUITE_HOSTED':'1'}),patch('backend.monitoring_session.validate_interface') as discover:
            with self.assertRaises(ValueError):SessionConfig(interface='en0').validate()
            discover.assert_not_called()
