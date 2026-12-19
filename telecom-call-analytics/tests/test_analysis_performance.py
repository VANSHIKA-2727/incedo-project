"""Regression for full validation beyond the bounded twenty-group display cache."""
import copy
import csv
import json
from pathlib import Path
import tempfile
import unittest
from backend.engine import ROOT,analytics_report
from backend.evidence import EvidenceStore

class EvidenceRetentionTests(unittest.TestCase):
    def test_discarded_groups_still_validate_counts_and_utf8(self):
        owner=tempfile.TemporaryDirectory();self.addCleanup(owner.cleanup)
        source=Path(owner.name)/'groups.csv'
        with (ROOT/'tests/fixtures/normal.csv').open(newline='') as stream:row=next(csv.DictReader(stream))
        with source.open('w',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=list(row));writer.writeheader()
            for i in range(30):writer.writerow({**row,'drop_id':f'GROUP-{i}','tower_id':f'GROUP-TOWER-{i}'})
        with analytics_report(source) as (path,provenance):
            data=json.loads(path.read_text())
            candidates=[table for section in ('grouped_analytics','temporal_analytics','composite_analytics') for table in data[section].values() if isinstance(table,dict) and 'groups' in table and len(table['groups'])>20]
            self.assertTrue(candidates)
            with tempfile.TemporaryDirectory() as directory:
                target=Path(directory)/'evidence.json'
                original=copy.deepcopy(data)
                candidates[0]['groups'][20]['counts']['total_records']+=1
                target.write_text(json.dumps(data))
                with self.assertRaises(ValueError):EvidenceStore(target,provenance)
                data=original
                table=next(table for section in ('grouped_analytics','composite_analytics') for table in data[section].values() if isinstance(table,dict) and 'groups' in table and len(table['groups'])>20)
                table['groups'][20]['identity'][0]='\ud800'
                target.write_text(json.dumps(data))
                with self.assertRaises((ValueError,UnicodeError)):EvidenceStore(target,provenance)
