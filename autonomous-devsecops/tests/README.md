# DevSecOps test inventory

Run from `autonomous-devsecops/`. Tests map to Problem Statement 3 and its implementation phases: project inspection, scanner integration, controlled runtime/CI, bounded autonomous investigation, controlled remediation backend and frontend integration. Remediation remains a backend compatibility feature, not a visible dashboard action. See the [application README](../README.md) and [security fixture notes](fixtures/security/README.md) for setup and fixture boundaries.

```sh
.venv/bin/python -m pip install -r requirements.txt -r demo_app/requirements.txt
.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v
```

Current inventory: 165 methods. No provider key is needed for unittest. Install Semgrep for the real memory-pattern regression; without it that method explicitly skips. CI installs all three scanners and separately verifies insecure fixtures. No vulnerable fixture is executed. Real Docker acceptance below is opt-in, not part of unittest.

## File inventory

Each entry states its expected contract. “Real” means actual local code/tools run; it does not imply real customer data or a hosted model call. Synthetic fixtures are labelled, and mocked boundaries are explicit.

### `test_project_inspector.py`

- **Category:** Static inspection.
- **Component / original requirement:** S3 project discovery.
- **Purpose, scenarios and expected behaviour:** Languages/manifests, empty/invalid input, exclusions, never-open credentials, unsafe links/files and size/count/depth bounds; partial coverage explicit.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_project_inspector.py' -v`
- **Classification / prerequisites:** Real local temporary files; synthetic projects; no source execution.

### `test_security_scan.py`

- **Category:** Scanner adapter/process contract.
- **Component / original requirement:** S3 security tool integration.
- **Purpose, scenarios and expected behaviour:** Semgrep/Trivy/Gitleaks normalization, exit semantics, private snapshot, redaction, DB errors, timeout/output caps and deduplication; missing DB cannot mean clean.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_security_scan.py' -v`
- **Classification / prerequisites:** Mocked scanner JSON plus real bounded process failures; no live advisory claims.

### `test_memory_safety.py`

- **Category:** Real scanner regression.
- **Component / original requirement:** S3 C/C++ focused SAST.
- **Purpose, scenarios and expected behaviour:** Twelve exact unsafe lifetime/bounds locations must match, safe comparisons must not. Fixtures never compiled/executed; skips without Semgrep.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_memory_safety.py' -v`
- **Classification / prerequisites:** Real installed Semgrep; synthetic C/C++ source; CI installs scanner.

### `test_agent.py`

- **Category:** Agent/evidence integration.
- **Component / original requirement:** S3 autonomous bounded investigation.
- **Purpose, scenarios and expected behaviour:** Actual graph/registry: adaptive routing, tool cache, scope, budget/deadlines, no tracing, scalar claims, pending batches, causality and rate limits; partial stays partial.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_agent.py' -v`
- **Classification / prerequisites:** Mocked model/tools where indicated; real local graph/verifier; no provider key.

### `test_gemini.py`

- **Category:** Provider boundary.
- **Component / original requirement:** S3 AI integration.
- **Purpose, scenarios and expected behaviour:** Provider-specific credential routing, tool/JSON requests, bad providers and bounded 429 handling; no cross-provider key reuse.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_gemini.py' -v`
- **Classification / prerequisites:** Mocked SDK; no external requests.

### `test_operational_assessment.py`

- **Category:** Operational verification regression.
- **Component / original requirement:** S3 runtime AI investigation.
- **Purpose, scenarios and expected behaviour:** Scalar claim paths, repeated samples, repair context, health/log corroboration; unhealthy empty report remains partial, healthy may complete empty.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_operational_assessment.py' -v`
- **Classification / prerequisites:** Mocked runtime/provider; real claim validation.

### `test_operations.py`

- **Category:** Runtime/security policy.
- **Component / original requirement:** S3 deployment and monitoring.
- **Purpose, scenarios and expected behaviour:** Owned image/container identity, localhost constraints, trusted build scope, cleanup, HTTP failures, logs/metrics, sustained incidents and security gate failure classes.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_operations.py' -v`
- **Classification / prerequisites:** Mocked Docker/HTTP; no containers created.

### `test_demo_app.py`

- **Category:** Application integration.
- **Component / original requirement:** S3 controlled deployment target.
- **Purpose, scenarios and expected behaviour:** Flask test client/SQLite: healthy and missing-config, CRUD, injection as text, validation, DB failures and private logging; actual expected HTTP/database behaviour.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_demo_app.py' -v`
- **Classification / prerequisites:** Real trusted app and temporary SQLite; install demo_app/requirements.txt.

### `test_remediation.py`

- **Category:** Retained backend compatibility.
- **Component / original requirement:** S3 controlled remediation phase.
- **Purpose, scenarios and expected behaviour:** Exact digest/approval, stale/tampered proposal, isolated patch, rollback, verification failure and cleanup. No dashboard remediation requirement.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_remediation.py' -v`
- **Classification / prerequisites:** Mocked approval/provider/scanner/Docker; real isolated files; no actual deployment.

### `test_dashboard.py`

- **Category:** UI/session integration.
- **Component / original requirement:** S3 frontend/backend integration.
- **Purpose, scenarios and expected behaviour:** ZIP safety/1GB boundary, switches/in-flight locks, current report/PDF, search, authorization, scanner availability and hidden remediation; no unintended reruns.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_dashboard.py' -v`
- **Classification / prerequisites:** Real AppTest/files/sessions; mocked scanner/provider/runtime.

### `test_runtime_navigation.py`

- **Category:** Public entry-path regression.
- **Component / original requirement:** S3 runtime frontend integration.
- **Purpose, scenarios and expected behaviour:** Canonical local demo exposes runtime/objectives, other local/uploads stay static, old session migrates without losing results.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_runtime_navigation.py' -v`
- **Classification / prerequisites:** Real public widgets; mocked Docker inventory; no containers.

### `test_pdf_report.py`

- **Category:** Export integration.
- **Component / original requirement:** S3 concise human-readable results.
- **Purpose, scenarios and expected behaviour:** Parsed content, redaction, current project/cache, remedies, runtime observations and <=5 pages/omission counts; not exhaustive visual proof.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_pdf_report.py' -v`
- **Classification / prerequisites:** Real PDF generation/pypdf; synthetic scanner/runtime evidence.

### `test_completion.py`

- **Category:** Status contract.
- **Component / original requirement:** S3 honest completion reporting.
- **Purpose, scenarios and expected behaviour:** Local scan does not complete AI, limited snapshot cannot show fully complete, runtime/imported CI not omitted.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_completion.py' -v`
- **Classification / prerequisites:** Synthetic state; real status functions.

### `test_ci_check.py`

- **Category:** Diagnostic privacy.
- **Component / original requirement:** S3 CI failure reporting.
- **Purpose, scenarios and expected behaviour:** Expose failing test location while hiding assertion values/source/credential marker. Full gate policy is tested in test_operations.py.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ci_check.py' -v`
- **Classification / prerequisites:** Synthetic diagnostic text; real sanitizer; no hosted CI.

### `verify_security_tools.py`

- **Category:** Opt-in real scanner integration.
- **Component / original requirement:** S3 three security tool adapters.
- **Purpose, scenarios and expected behaviour:** Run all categories on insecure fixtures, safe demo and temporary language cases; expected findings/redaction/source unchanged, never execute inspected projects.
- **Execution:** `.venv/bin/python tests/verify_security_tools.py`
- **Classification / prerequisites:** Real Semgrep/Trivy/Gitleaks; official DB availability/network may be needed.

### `verify_agent_tools.py`

- **Category:** Opt-in scanner/agent integration.
- **Component / original requirement:** S3 tool selection and paging.
- **Purpose, scenarios and expected behaviour:** Real scans feed adaptive mocked FixtureSelector and scalar claims; tool order/paging/evidence validated, not live AI autonomy.
- **Execution:** `.venv/bin/python tests/verify_agent_tools.py`
- **Classification / prerequisites:** Real three scanners/DB; mocked selector; no AI key.

### `verify_operations.py`

- **Category:** Opt-in deployment acceptance.
- **Component / original requirement:** S3 deployment/monitoring/cleanup.
- **Purpose, scenarios and expected behaviour:** Build trusted demo, scan image, create healthy/unhealthy localhost containers, collect actual evidence and remove owned containers in finally.
- **Execution:** `.venv/bin/python tests/verify_operations.py --authorize`
- **Classification / prerequisites:** Real Docker/Trivy/build network; explicit --authorize; no hosted AI.

## Review findings and boundaries

- Public-entry navigation tests complement helper/session tests: injecting a demo state cannot prove users can reach runtime controls. Keep both contracts.
- `test_remediation.py` protects a retained backend CLI path; removal from navigation does not make its implementation obsolete. Deleting that feature/tests requires a separate scope decision.
- `test_ci_check.py` is narrowly scoped diagnostic privacy coverage, not an end-to-end CI test. Gate policy is covered by `test_operations.py`; hosted build, database availability and actual workflow completion are separate evidence.
- PDF text/page-count tests are meaningful but cannot detect every visual defect. AppTest does not prove native browser save-to-disk or full accessibility.
- Real Semgrep regression covers twelve labelled local lifetime/bounds patterns, not alias analysis, all branches, dynamic bounds or overall C/C++ memory safety. Adapter mocks do not prove current advisory databases are available; use the real verification scripts separately.
- Mocked agent tests establish routing/verification contracts, not live autonomy. Full provider behaviour, long sessions and fault combinations remain bounded acceptance tasks.
- No redundant or obsolete file was established for deletion. No application functionality or test behaviour was changed by this inventory review.

### `test_hosted_mode.py`

- **Category:** hosted authorization boundary; Problem Statement 3 deployment/integration support.
- **Purpose/scenarios:** server path selection, Docker runtime and local CI discovery are unavailable in hosted mode, before filesystem/runtime access.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_hosted_mode.py' -v`
- **Expected:** paths/runtime fail closed and local CI choices remain empty.
- **Prerequisites/classification:** real guards with mocked environment/filesystem validator; no Docker or model requests.
