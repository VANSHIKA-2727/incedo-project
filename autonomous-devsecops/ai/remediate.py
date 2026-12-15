"""Phase 5 terminal review/approval boundary. None of these commands is an AI tool."""
import argparse
import json
from pathlib import Path
from ai.investigate import load_config
from ai.provider import ProviderError
from ai.remediation import generate_proposal,capture_operations
from backend.remediation import load_proposal,digest,decide,apply,verify_applied,RemediationError


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    plan=sub.add_parser('propose');plan.add_argument('--investigation',required=True)
    selected=plan.add_mutually_exclusive_group(required=True);selected.add_argument('--finding');selected.add_argument('--evidence')
    plan.add_argument('--recipe',choices=('parameterize_query','update_dependency','remove_synthetic_secret','restore_demo_configuration'))
    plan.add_argument('--ai',action='store_true');plan.add_argument('--allow-external',action='store_true');plan.add_argument('--allow-source-excerpt',action='store_true')
    for command in ('review','approve','reject','apply','verify'):
        item=sub.add_parser(command);item.add_argument('--proposal',required=True)
        if command in ('approve','reject'):item.add_argument('--sha256',required=True)
        if command=='approve':item.add_argument('--allow-verification-container',action='store_true')
    capture=sub.add_parser('capture-operations');capture.add_argument('--container',required=True)
    args=parser.parse_args()
    try:
        if args.command=='propose':
            if args.ai:load_config()
            path,p=generate_proposal(args.investigation,finding_id=args.finding,evidence_id=args.evidence,recipe=args.recipe,use_ai=args.ai,allow_external=args.allow_external,allow_source_excerpt=args.allow_source_excerpt)
            print(f"Proposal: {path}\nEligibility: {p['eligibility']}\nSHA-256: {digest(p)}\nNo approval or application has occurred.")
        elif args.command=='review':
            p=load_proposal(args.proposal)
            print(json.dumps({k:p[k] for k in ('remediation_id','project_directory','eligibility','ineligibility_reason','planner','observed_issue','sanitized_diff','risks','verification_plan')},indent=2))
            import backend.remediation as engine
            decision_path=engine.STORE/(p['remediation_id']+'.decision.json')
            if decision_path.exists():print('Decision: '+json.dumps(engine.read_sealed(decision_path)))
            execution_path=Path(args.proposal).parent/'execution.json'
            if execution_path.exists():print('Execution: '+engine.read_sealed(execution_path)['status'])
            print('SHA-256: '+digest(p))
        elif args.command in ('approve','reject'):
            result=decide(args.proposal,args.sha256,approve=args.command=='approve',allow_verification_container=getattr(args,'allow_verification_container',False))
            print('Human decision recorded: '+result['status'])
        elif args.command=='apply':print(json.dumps(apply(args.proposal),indent=2))
        elif args.command=='verify':
            result=verify_applied(args.proposal);print('Outcome: '+result['status']+'; reports: '+str(Path(args.proposal).parent))
            return 0 if result['status'] in ('verification_passed','partially_verified') else 2
        else:
            path,report=capture_operations(args.container);print('Actual deterministic capture: '+str(path))
        return 0
    except (ValueError,OSError,KeyError,TypeError,ProviderError):
        print('Remediation blocked: scope, evidence, proposal integrity, approval, provider or tool requirements were not satisfied. No original project changes were applied.')
        return 2

if __name__=='__main__':raise SystemExit(main())
