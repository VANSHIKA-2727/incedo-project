"""Small explicit CI security policy; failures and policy violations remain distinct."""
import argparse
import json
from pathlib import Path
import sys


def evaluate_gate(reports,image_report,*,tests_passed=False,block_unknown=True):
    reasons=[];blocked=[]
    def reason(value):
        if value not in reasons:reasons.append(value)
    if tests_passed is not True:reason('essential_tests_failed_or_unverified')
    if not isinstance(reports,list) or not reports:reason('required_source_reports_missing');reports=[]
    candidates=[]
    for report in reports:
        if not isinstance(report,dict) or report.get('overall_status')!='completed':reason('source_scanner_execution_incomplete')
        if isinstance(report,dict) and isinstance(report.get('findings'),list):candidates.extend(report['findings'])
        else:reason('invalid_source_report')
    if not isinstance(image_report,dict) or not str(image_report.get('status','')).startswith('completed_') or image_report.get('coverage_incomplete'):
        reason('image_scanner_execution_incomplete')
    if isinstance(image_report,dict) and isinstance(image_report.get('findings'),list):candidates.extend(image_report['findings'])
    else:reason('invalid_image_report')
    for item in candidates:
        if not isinstance(item,dict):reason('invalid_finding');continue
        severity=item.get('severity','unknown')
        blocked_item=False
        if severity in ('critical','high'):reason('critical_or_high_findings');blocked_item=True
        if item.get('category')=='secret':reason('potential_secret_exposure');blocked_item=True
        if severity not in ('critical','high','medium','low') and block_unknown:
            reason('unknown_severity_requires_review');blocked_item=True
        if blocked_item and isinstance(item.get('finding_id'),str):blocked.append(item['finding_id'])
    return {'schema_version':'1.0','policy':{'block_severities':['critical','high'],'block_all_secret_findings':True,
            'block_unknown_severity':block_unknown,'require_successful_tests_and_scanners':True},
            'status':'blocked' if reasons else 'passed','reasons':reasons,'blocking_finding_ids':sorted(set(blocked)),
            'limitations':['Gate results concern selected tools/scopes, not a guarantee of security. No automatic remediation.']}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',action='append',required=True)
    parser.add_argument('--image-report',required=True);parser.add_argument('--tests-passed',action='store_true')
    args=parser.parse_args(argv)
    try:
        reports=[json.loads(Path(p).read_text()) for p in args.report]
        image=json.loads(Path(args.image_report).read_text())
        result=evaluate_gate(reports,image,tests_passed=args.tests_passed)
    except (OSError,ValueError):print('Policy blocked: missing or invalid evidence',file=sys.stderr);return 2
    print(json.dumps(result,indent=2));return 0 if result['status']=='passed' else 1


if __name__=='__main__':raise SystemExit(main())
