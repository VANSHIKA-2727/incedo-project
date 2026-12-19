"""Public selector regressions; Docker inventory is mocked, no containers created."""
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import dashboard as ui

class RuntimeNavigationTests(unittest.TestCase):
    def test_public_local_demo_reaches_runtime_and_operational_objectives(self):
        app=AppTest.from_file(str(ui.ROOT/'app.py'),default_timeout=30).run()
        try:
            app.radio(key='project_input').set_value('Local directory').run()
            app.text_input[0].set_value(str(ui.DEMO));app.checkbox(key='local_authorized').check().run()
            next(b for b in app.button if b.label=='Select local project').click().run()
            self.assertFalse(app.exception);session=app.session_state['_dashboard'];self.assertEqual(session.kind,'demo')
            app.radio(key='section').set_value('Operations Monitoring').run()
            button=next(b for b in app.button if b.label=='Refresh Docker & authorized targets')
            cid='a'*64
            def inventory(s):
                s.data['runtime_inventory']={'engine':{'available':True},'targets':[{'container_id':cid,'name':'owned-test','status':'running'}],'images':[]}
                return s.data['runtime_inventory']
            with patch('dashboard.refresh_runtime',side_effect=inventory):button.click().run()
            self.assertFalse(app.exception);self.assertEqual(session.data['runtime_target'],cid)
            self.assertTrue(any(b.label=='Collect Runtime Evidence' for b in app.button))
            self.assertTrue(next(b for b in app.button if b.label=='Build trusted demo image').disabled)
            app.radio(key='section').set_value('AI Investigation').run()
            objective=next(v for v in app.selectbox if v.label=='Investigation objective')
            self.assertEqual(objective.options,['security','full','operations'])
            objective.set_value('operations').run();self.assertFalse(app.exception)
        finally:app.session_state['_dashboard'].clear()
    def test_other_local_directories_and_uploaded_demo_copies_stay_static(self):
        for kind,path in [('local',ui.FIXTURES),('upload',ui.DEMO)]:
            session=ui.Session();session.select(path,kind)
            self.assertEqual(session.kind,kind)
            with self.assertRaises(ui.DashboardError):ui.require_demo(session)
            session.clear()
    def test_existing_local_demo_session_migrates_without_losing_results(self):
        session=ui.Session(project=ui.DEMO.resolve(),kind='local');session.data['inspection']={'status':'complete'}
        self.assertEqual(ui.prepare_session(session).kind,'demo')
        self.assertEqual(session.data['inspection']['status'],'complete')
