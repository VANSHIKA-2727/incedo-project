from contextlib import closing
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from demo_app.app import create_app


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'tasks.sqlite3'
        self.env=patch.dict(os.environ,{'DEMO_SCENARIO':'healthy','APP_SERVICE_NAME':'synthetic-demo'})
        self.env.start();self.addCleanup(self.env.stop)
        self.app=create_app({'DATABASE':str(self.path),'TESTING':True})
        self.client=self.app.test_client()

    def test_startup_and_real_database_health(self):
        response=self.client.get('/health')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['checks'],{'configuration':True,'database':True})
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM tasks').fetchone()[0],0)
        self.assertEqual(response.headers['Cache-Control'],'no-store')

    def test_configuration_scenario_logs_and_blocks_tasks(self):
        with patch.dict(os.environ,{'DEMO_SCENARIO':'missing-config'}),self.assertLogs('devsecops.demo',level='INFO') as logs:
            app=create_app({'DATABASE':str(self.path)})
            client=app.test_client()
            response=client.get('/health')
            self.assertEqual(response.status_code,503)
            self.assertFalse(response.json['checks']['configuration'])
            self.assertTrue(response.json['checks']['database'])
            self.assertEqual(client.post('/tasks',json={'title':'Synthetic task'}).status_code,503)
        self.assertIn('configuration_error',' '.join(logs.output))
        self.assertIn('health_check status=unhealthy',' '.join(logs.output))

    def test_create_list_get_and_injection_is_only_text(self):
        title="Synthetic task'); DROP TABLE tasks; --"
        response=self.client.post('/tasks',json={'title':title,'description':'Fictional test data'})
        self.assertEqual(response.status_code,201)
        ident=response.json['id']
        self.assertEqual(response.headers['Location'],f'/tasks/{ident}')
        self.assertEqual(self.client.get(f'/tasks/{ident}').json['title'],title)
        self.assertEqual(len(self.client.get('/tasks').json['tasks']),1)
        self.assertEqual(self.client.get('/tasks/99999').status_code,404)
        self.assertEqual(self.client.get('/tasks/'+str(2**80)).status_code,404)

    def test_input_validation_and_request_limits(self):
        for payload in (None,[],{}, {'title':''},{'title':'  '},{'title':False},{'title':'a'*201},
                        {'title':'Synthetic','description':[]},{'title':'Synthetic','description':'a'*2001},
                        {'title':'Synthetic','admin':True},{'title':'a\x00b'}):
            with self.subTest(payload_type=type(payload).__name__):
                self.assertEqual(self.client.post('/tasks',json=payload).status_code,400)
        self.assertEqual(self.client.post('/tasks',data='{bad',content_type='application/json').status_code,400)
        self.assertEqual(self.client.post('/tasks',data='x'*17000,content_type='application/json').status_code,413)
        for query in ('?limit=0','?limit=101','?offset=-1','?offset=x','?offset='+str(2**80)):
            self.assertEqual(self.client.get('/tasks'+query).status_code,400)

    def test_database_failure_is_observed_and_logged_without_contents(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP TABLE tasks');db.commit()
        with self.assertLogs('devsecops.demo',level='ERROR') as logs:
            response=self.client.get('/health')
        self.assertEqual(response.status_code,503)
        self.assertFalse(response.json['checks']['database'])
        self.assertIn('database_health_error',' '.join(logs.output))
        self.assertNotIn(str(self.path),' '.join(logs.output))

    def test_failed_database_initialization_and_cleanup(self):
        invalid=Path(self.temp.name)/'directory.sqlite3';invalid.mkdir()
        with self.assertLogs('devsecops.demo',level='ERROR') as logs:
            app=create_app({'DATABASE':str(invalid)})
        self.assertIn('database_initialization_error',' '.join(logs.output))
        self.assertEqual(app.test_client().get('/health').status_code,503)
        # Connections are closed after request teardown; no test database is kept.
        self.client.get('/tasks')
        self.path.unlink()
        self.assertFalse(self.path.exists())

    def test_request_body_is_not_logged(self):
        marker='SYNTHETIC_PRIVATE_CONTENT_DO_NOT_LOG'
        with self.assertLogs('devsecops.demo',level='INFO') as logs:
            self.client.post('/tasks',json={'title':marker})
        self.assertNotIn(marker,' '.join(logs.output))


if __name__=='__main__':unittest.main()
