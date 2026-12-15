import unittest
from backend.completion import completion_rows

class CompletionTests(unittest.TestCase):
    def test_local_completed_does_not_complete_ai_review(self):
        rows=completion_rows({'security':{'scanner_results':[{'category':'secret','status':'completed_with_findings','finding_count':1}]},
            'investigation':{'status':'partial','findings':[],'coverage':{'required_checks':['scan_security:secret','scan_security:sast'],
                'completed_checks':['scan_security:sast'],'missing_checks':['scan_security:secret'],'unassessed_findings':1}}})
        statuses={r['stage']:r['status'] for r in rows}
        self.assertEqual(statuses['Local scan: Secrets'],'Completed')
        self.assertEqual(statuses['AI check: Secrets'],'Pending')
        self.assertEqual(statuses['AI check: Code security'],'Completed')
        self.assertEqual(statuses['AI finding assessments'],'Pending')
    def test_snapshot_limits_cannot_be_shown_as_fully_completed(self):
        rows=completion_rows({'security':{'snapshot':{'partial':True},'scanner_results':[{'category':'sast','status':'completed_without_findings','finding_count':0}]}})
        self.assertEqual(next(r['status'] for r in rows if r['stage']=='Local scan: Code security'),'Partial')

    def test_runtime_and_imported_ci_are_not_omitted(self):
        rows=completion_rows({'operations':{'overall_status':'partial'},'pipeline':{'gate':{'status':'passed'}}})
        statuses={r['stage']:r['status'] for r in rows}
        self.assertEqual(statuses['Runtime monitoring'],'Partial')
        self.assertEqual(statuses['CI evidence'],'Imported')
