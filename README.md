# Incedo projects

Two FDE mini-projects live here: a telecom call-log analytics application and an autonomous DevSecOps investigation agent. Each has its own source, tests, dependencies and Streamlit dashboard. Use a separate virtual environment for each application.

| Project | What it does | Local address |
|---|---|---|
| [Telecom Call Analytics](telecom-call-analytics/README.md) | Validates call-log CSVs, calculates statistics in C11 and exports PDF reports, with optional AI investigation | `http://127.0.0.1:8501` |
| [Autonomous DevSecOps](autonomous-devsecops/README.md) | Inspects authorized source projects, runs security scanners and lets an AI agent select follow-up checks | `http://127.0.0.1:8508` |

## Get started

```sh
git clone https://github.com/VANSHIKA-2727/incedo-project.git
cd incedo-project
```

The repository is private, so cloning requires access to the GitHub account or an invitation. Development and verification used macOS on Apple Silicon. DevSecOps uses Python 3.14; telecom requires Python 3.11 or later. Linux and WSL need the same tools and compatible Python environments. Native Windows is not currently supported because parts of the backend use POSIX process and file operations.

### Telecom application

Install a C11 compiler, `make`, `ar` and Python. On macOS, Apple's command-line tools provide the build tools: `xcode-select --install`.

```sh
cd telecom-call-analytics
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
make
sh scripts/run_local_app.sh
```

Upload a compatible CSV, choose its dataset type and click **Validate & Run Analysis**. Review rejected rows and warnings, then open **Call Analytics**. In **Reports**, prepare and download the PDF. Optional AI review uses Groq; the C calculations and PDF work without an API key.

The original large dataset is not distributed. Supply your own compatible CSV; small CSVs under `tests/fixtures/` are test data only. The telecom README documents all required columns, optional call status and the distinction between dropped-only data and complete call-attempt coverage.

### DevSecOps application

Open another terminal at the repository root. Install Python 3.14, Semgrep, Trivy and Gitleaks. On macOS, the scanners can be installed with `brew install semgrep trivy gitleaks`.

```sh
cd autonomous-devsecops
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.port 8508
```

Choose **ZIP upload** or **Local directory**, confirm authorization and select the project. Run **Inspect Project**, then **Security Analysis → Run Security Scan**. Overview shows what completed and what remains. AI Investigation is optional. Reports combines collected results into a 3-5 page PDF with priority findings, remedies and technical notes.

Uploaded code is statically inspected; it is never installed, built or executed. Runtime monitoring is a separate controlled backend capability and requires an existing registered trusted application. There is no built-in project picker or remediation page in the dashboard.

## Architecture

```mermaid
flowchart TD
    User[Local Streamlit dashboards]
    User --> Telecom[Telecom Python backend]
    Telecom --> C[C11 parser, validator, analytics and reporting library]
    C --> TelecomEvidence[Calculated statistics and data-quality evidence]
    TelecomEvidence --> TelecomPDF[Telecom PDF]
    TelecomEvidence --> TelecomAI[Optional Groq investigation]
    TelecomAI --> TelecomPDF

    User --> Scope[DevSecOps scope and safe ZIP handling]
    Scope --> Scanners[Local Semgrep, Trivy and Gitleaks]
    Scope --> Agent[Bounded LangGraph agent]
    Agent --> AI[Gemini or Groq selects tools using sanitized evidence]
    AI --> Agent
    Agent --> Scanners
    Scanners --> Evidence[Normalized redacted evidence]
    Evidence --> Verify[Deterministic claim verification]
    Verify --> SecurityPDF[Short PDF and remedies]
    Scope --> Runtime[Optional registered runtime and local CI evidence]
    Runtime --> Evidence
```

The model selects tools and assesses evidence. Application code enforces project boundaries, resource limits and result verification. PDF export is local and does not start an AI request. The `openai` Python package is used as a compatible API client; DevSecOps supports Gemini and Groq; telecom uses Groq.

## API keys and private files

Both apps can run their non-AI workflows without an API key.

- **Telecom:** set `GROQ_API_KEY` and `GROQ_MODEL` in the launching environment or a private `telecom-call-analytics/.streamlit/secrets.toml`. An example configuration is included; `.env` is not automatically loaded by this app.
- **DevSecOps:** copy `.env.example` to `.env` inside `autonomous-devsecops/`, then set `LLM_PROVIDER=gemini`, `LLM_MODEL=gemini-3.1-flash-lite` and `GEMINI_API_KEY` (or configure Groq using `LLM_API_KEY`). The loader reads only those supported AI settings.

Keep credentials on your own machine. `.gitignore` excludes real environment files, Streamlit secrets, virtual environments, uploaded workspaces, reports, scanner databases, runtime state, build outputs and archives. Only placeholder configuration files belong in Git.

## Verification

Run commands from the relevant application folder.

**Telecom:**

```sh
sh tests/run_tests.sh --sanitize
.venv/bin/python -m unittest discover -s tests -p 'test_a*.py'
```

Full-dataset checks require the original dataset supplied locally and are documented in its README.

**DevSecOps:**

```sh
.venv/bin/python -m pip install -r demo_app/requirements.txt
.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v
.venv/bin/python tests/verify_security_tools.py
.venv/bin/python tests/verify_agent_tools.py
```

The last command uses real scanners with an explicitly mocked model selector. It does not establish live model performance. The root GitHub Actions workflow runs separate DevSecOps and telecom test jobs from their application directories. It builds only the trusted controlled image; intentionally insecure fixtures are verified separately from production security gates.

## Limitations

- Gemini and Groq have request and token quotas. A live run can end partially even when the application handles its retry correctly. Completed evidence remains available, and a new key does not create a separate organization allowance.
- Scanner coverage is finite: Semgrep uses nine focused rules, Trivy supports selected dependency/configuration formats, and Gitleaks reports potential exposure rather than validating credentials. Zero findings are not proof of security.
- C/C++ checks include unsafe strings, local use-after-free/delete, repeated deallocation and constant array bounds. They do not cover all aliases, branches, dynamic bounds or cross-function memory safety. The AI cannot confirm exploitability or a physical root cause from scanner evidence alone.
- Telecom dropped-only data cannot establish success or drop rates without a complete attempted-call denominator. Recorded drop reasons are labels, not independently confirmed causes.
- The dashboards are local demonstrations, not authenticated multi-user production services. Uploaded projects are not automatically deployed or repaired.
- Runtime/image monitoring is limited to registered trusted applications. Hosted CI and every operating system combination have not been verified.
- PDF exports retain bounded evidence lists and replace unsupported non-Latin glyphs with question marks. Large uploads depend on available RAM; upload limits do not imply complete scanner coverage.

The project READMEs describe supported inputs, commands and operational boundaries in more detail. The controlled fixtures intentionally contain insecure patterns and a synthetic secret marker; they are test material, not real credentials or deployable applications.
