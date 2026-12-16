# Autonomous DevSecOps

An investigation agent for authorized software projects. It gathers evidence through local security tools, lets a Groq model choose follow-up checks, verifies claims against the evidence and produces a readable PDF.

The agent runs through LangGraph. Its next tool is selected by the model; application code checks the arguments and enforces scope, deadlines and output limits. A deterministic inspection starts the investigation. The model cannot supply shell commands or apply code changes through the dashboard.

## Setup

Run these commands from `incedo-project/autonomous-devsecops`:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.port 8508
```

Open `http://127.0.0.1:8508`. Stop the server with Ctrl+C before starting it again on the same port.

Install Semgrep, Trivy and Gitleaks separately. On macOS:

```sh
brew install semgrep trivy gitleaks
semgrep --version
trivy --version
gitleaks version
```

The scanner runner resolves trusted executable directories (`/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, `/bin`). On Linux, install the executables in one of these directories. Python 3.14 and macOS Apple Silicon were used for local verification. POSIX process controls mean native Windows is unsupported; use a compatible Linux/WSL environment. Docker is optional for source analysis and is needed only for the controlled runtime backend.

### Optional Groq configuration

```sh
cp .env.example .env
```

Edit the ignored `.env` file locally and set `LLM_PROVIDER=groq`, a model available to your account as `LLM_MODEL`, and your key as `LLM_API_KEY`. The loader accepts only these supported AI settings. Do not paste a real key into a README or commit it.

Groq uses `https://api.groq.com/openai/v1`; the OpenAI Python package is the client library. Inspection, scanners and PDF export do not call an AI API. AI investigation requires explicit authorization to send bounded sanitized evidence. Raw source and detected secret values are excluded.

## How to use it

1. **Project Management:** upload a ZIP and authorize extraction, or select an authorized local directory. Local paths must be below `DEVSECOPS_PROJECTS_ROOT`, which defaults to the parent directory of this application. Click **Inspect Project**.
2. **Security Analysis:** select the scan categories and click **Run Security Scan**. Version probes check installation only; successful scanner execution is recorded separately. Search and filters reuse collected findings.
3. **Overview:** read the completion checklist. Independent local scans and AI investigation coverage are separate. Failed or skipped checks cannot be treated as clean results.
4. **AI Investigation:** authorize the evidence transfer and start the review. The model chooses tools and may request more evidence. New investigations require an explicit choice because they consume provider quota.
5. **Reports:** read collected insights and download the PDF. It starts with a short summary, pending work and recommended actions, followed by full technical evidence.

There is no built-in project selector or remediation page. Operations Monitoring is restricted to registered trusted application runtimes; a ZIP upload is never started as a service.

## Tools and architecture

| Component | Responsibility |
|---|---|
| `app.py` | Streamlit interface and explicit user actions |
| `dashboard.py` | Session state, ZIP handling, report association and bounded worker calls |
| `backend/project_inspector.py` | Bounded file/language/manifest inspection |
| `backend/security_scan.py` | Local scanner coordination and coverage reporting |
| `scanners/` | Fixed commands, private snapshots, normalization and redaction |
| `ai/agent.py` | One bounded selector/tool/verification loop |
| `ai/evidence.py`, `ai/verification.py` | Evidence registry, provider-safe projection and claim verification |
| `backend/completion.py` | Shared completed/pending/failed checklist |
| `backend/pdf_report.py` | Local PDF summary and technical appendix |
| `operations/` | Controlled runtime ownership, health, logs and metrics |

```mermaid
flowchart LR
    Input[ZIP or authorized directory] --> Scope[Scope and private snapshot]
    Scope --> Scan[Semgrep / Trivy / Gitleaks]
    Scope --> Agent[LangGraph agent]
    Agent --> Model[Groq selects next tool]
    Model --> Agent
    Agent --> Scan
    Scan --> Evidence[Normalized redacted evidence]
    Evidence --> Verify[Evidence-based claim verification]
    Verify --> Checklist[Completion and pending work]
    Checklist --> PDF[Summary PDF + technical appendix]
```

Semgrep has four local rules: Python SQL concatenation, JavaScript/TypeScript dynamic eval, and C/C++ `gets` and unbounded string copying/concatenation. Trivy checks supported dependency declarations and Dockerfiles; its vulnerability database may need internet access. Gitleaks scans directories using default rules plus an explicitly synthetic test rule, with redaction enabled. None of these local scanners needs an AI API key.

## Limits and failure handling

The ZIP limit is 1 GB compressed, with bounded extraction, path/link checks and generated-directory exclusions. Available RAM matters because Streamlit holds uploads in memory. Default scanner snapshots limit file sizes to 1 MB. **Include larger files** raises this to 16 MB per file and 64 MB total; larger or unsafe inputs remain reported as skipped.

An investigation defaults to at most 12 model turns, 20 tools and a 180-second dashboard deadline. Model requests have at most one retry, honor provider waits up to 30 seconds when the deadline permits, and use a 2,048-token output allowance. Client reuse and compact context reduce overhead. Required-tool mode prevents early finalization while required checks remain missing; the model still chooses the tool and arguments.

Provider quotas remain external limits. A rate-limited investigation can retain supported findings while leaving other work pending. The dashboard respects an unexpired retry delay and requires acknowledgement before a new run. It does not bypass quotas or automatically resume a previous investigation.

A scanner match is an observation, not proof of exploitation. C/C++ pattern checks are not a memory-safety audit. Runtime monitoring requires a registered trusted application and is not available for arbitrary uploaded projects. This local dashboard does not provide public authentication, tenant isolation or unrestricted remediation. The retained controlled remediation backend is for earlier CLI compatibility and tests; no dashboard action applies changes.

PDF exports include current-project evidence only, with explicit bounds on lists/depth. Standard PDF fonts replace unsupported non-Latin glyphs with question marks. Full technical details are retained in the appendix rather than the executive summary.

## Tests

Install the trusted test application's dependencies before running the full suite:

```sh
.venv/bin/python -m pip install -r demo_app/requirements.txt
.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v
.venv/bin/python tests/verify_security_tools.py
.venv/bin/python tests/verify_agent_tools.py
.venv/bin/python -m pip check
```

The first command runs deterministic tests, including explicitly mocked provider/runtime failures. Scanner verification runs real tools against controlled fixtures without executing their source. Agent-tool verification uses real scanners and a mocked model selector. Fixtures under `tests/fixtures/security/` intentionally contain insecure patterns and a synthetic secret marker.

Most recent local verification: 143 tests passed; real scanner checks detected the expected Python/JavaScript and C/C++ patterns, preserved source hashes and omitted synthetic secret values. PDF summary ordering, evidence inclusion, redaction, caching and project isolation were tested and rendered pages were inspected.

The last authorized live Groq trial retained two verified findings and exercised bounded waits, but ended at HTTP 429. It did not complete every check. The later required-tool guard was verified locally, not in another live call. Fresh live runtime containers and hosted CI were not run in that pass. These distinctions matter when presenting the results.

The combined repository's workflow is at `../.github/workflows/devsecops.yml`. It runs from this application directory and keeps controlled insecure fixture verification separate from production gates. Font files under `static/` are bundled with their license, so the browser does not fetch fonts from an external service.

CI test diagnostics include only test IDs, exception types and failure locations, never assertion values or source snippets. The trusted runtime uses a patched Alpine image and removes pip, setuptools and ensurepip after installing Flask because package installers are not needed at runtime. The security gate still blocks high, critical, unknown-severity and secret findings.
