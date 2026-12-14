"""Numerical grounding and causal support are separate contracts."""
import copy
import unittest
from ai.review import review_report, UNDETERMINED
from test_ai import evidence, finding
from ai.agent import verify_findings
from ai.investigate import make_report
from ai.tools import Tools


class ReviewTests(unittest.TestCase):
    def test_model_hypothesis_is_not_a_supported_contributing_factor(self):
        with evidence() as store:
            item = finding(store)
            item.update(possible_cause='weak_coverage', status='possible_contributing_factor', alternatives=['undetermined'])
            verified = verify_findings({'findings': [item]}, store.registry)
            report = make_report(store, Tools(store), {'status': 'completed', 'findings': verified}, 'mock')
            result = report['findings'][0]
            self.assertEqual(result['investigation_status'], 'insufficient_evidence')
            self.assertEqual(result['model_proposed_status'], 'possible_contributing_factor')
            self.assertIn('Weak radio coverage', result['possible_cause'])
            self.assertEqual(result['causal_evidence_status'], 'not_established')
            self.assertFalse(report['verification']['root_cause_confirmed'])
            self.assertEqual(result['observation'], verified[0]['observation'])

    def test_review_is_idempotent_and_does_not_mutate_original(self):
        with evidence() as store:
            item = finding(store)
            verified = verify_findings({'findings': [item]}, store.registry)
            report = make_report(store, Tools(store), {'status': 'completed', 'findings': verified}, 'mock')
            original = copy.deepcopy(report)
            reviewed = review_report(report)
            self.assertEqual(report, original)
            self.assertEqual(reviewed, review_report(reviewed))
            self.assertEqual(reviewed['findings'][0]['possible_cause'], UNDETERMINED)

    def test_mixed_dimension_counts_are_not_presented_as_a_joint_pattern(self):
        with evidence() as store:
            tower = store.grouped('tower', 1)['groups'][0]
            reason = store.grouped('reason', 1)['groups'][0]
            item = finding(store)
            item['claims'] = [{'evidence_id': ref, 'path': ['counts', 'observed_dropped'], 'value': 1}
                              for ref in (tower['evidence_id'], reason['evidence_id'])]
            item['supporting_evidence'] = [c['evidence_id'] for c in item['claims']]
            verified = verify_findings({'findings': [item]}, store.registry)
            report = make_report(store, Tools(store), {'status': 'completed', 'findings': verified}, 'mock')
            self.assertIn('separate analytical views', report['findings'][0]['title'])
            self.assertTrue(any('joined group' in note for note in report['findings'][0]['interpretation_notes']))

    def test_different_groups_in_same_dimension_are_not_one_event(self):
        with evidence('semantic_mixed.csv') as store:
            groups=store.grouped('operator', 5)['groups']
            self.assertGreaterEqual(len(groups),2)
            item=finding(store)
            item['claims']=[{'evidence_id':g['evidence_id'],'path':['counts','observed_dropped'],
                             'value':g['counts']['observed_dropped']} for g in groups[:2]]
            item['supporting_evidence']=[c['evidence_id'] for c in item['claims']]
            verified=verify_findings({'findings':[item]},store.registry)
            report=make_report(store,Tools(store),{'status':'completed','findings':verified},'mock')
            self.assertIn('separate analytical groups',report['findings'][0]['title'])
            self.assertTrue(any('co-occurrence' in n for n in report['findings'][0]['interpretation_notes']))


if __name__ == '__main__':
    unittest.main()
