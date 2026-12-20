# Intelligent Network & DevSecOps Suite

Three local applications share this repository. Each has its own dependencies, tests and Streamlit dashboard. Use a separate virtual environment for each project.

| Project | Purpose | Default local address |
|---|---|---|
| [Telecom Call Analytics](telecom-call-analytics/README.md) | Validate call-log CSVs, calculate statistics in C11 and export PDF reports with optional Groq investigation | `http://127.0.0.1:8501` |
| [Network Analytics](network-ai-analytics/README.md) | Collect interface counters or upload metrics, validate measurements, detect anomalies and prepare Gemini reports | `http://127.0.0.1:8510` |
| [Autonomous DevSecOps](autonomous-devsecops/README.md) | Inspect authorized source, run Semgrep/Trivy/Gitleaks, investigate evidence and export a concise PDF | `http://127.0.0.1:8508` |


## Unified application

Set up each project below, then from the repository root run:

```sh
make -C telecom-call-analytics
network-ai-analytics/.venv/bin/python -m pip install -r suite/requirements.txt
network-ai-analytics/.venv/bin/python -m suite.launch
```

Open **http://127.0.0.1:8620** for Home, Telecom Intelligence, Network Intelligence and Autonomous DevSecOps. Module sessions stay isolated in their original processes and environments. Stop monitoring before closing the tab or stopping the suite. Standalone commands below still work.

See the [suite operating guide](suite/README.md) for navigation, process isolation and hosted-mode limits. The suite also has a public Render demo at https://incedo-project.onrender.com. Hosted limitations are described below.

## Setup

### Render submission deployment

`render.yaml` defines one **Free Docker web service** for the existing unified
suite. Render terminates HTTPS; the suite uses isolated module environments and opens
without a login in public demo mode. Hosted mode runs one module process at a time; switching resets the previous workspace, so download results first. Local mode keeps all three sessions. `scripts/render_start.py` reads Render's assigned
HTTPS URL and `PORT`, and enables the existing hosted restrictions.

After the deployment files are published, connect this repository in Render:
**New → Blueprint → select this repository → review the Free plan → Deploy**.
Set provider keys only in Render's private environment settings. The Blueprint
sets `SUITE_PUBLIC_ACCESS=1`, so reviewers can open the URL without credentials.
Keys stay in Render environment variables, never source files. For private
access, set `SUITE_PUBLIC_ACCESS=0` and configure `SUITE_AUTH_USER` and a
`SUITE_AUTH_PASSWORD` of at least 20 characters.
Without provider keys, deterministic analysis and reports remain available.

The service uses Render's default TCP health check. `/health` follows the
selected public/private access policy. No database,
disk, paid service, or keep-alive job is provisioned by the Blueprint.

Render Free has 512 MB RAM and limited CPU. The complete three-process suite and
scanners can exceed this limit; a successful build is not evidence of reliable
runtime capacity. Use small synthetic inputs and one action at a time. Free
services sleep after inactivity and have ephemeral storage: download reports
before a restart or sleep. Keep-alive traffic does not solve memory exhaustion
or provide an uptime guarantee. API quotas and included platform usage limits
still apply. Do not upgrade or add paid resources unless you intend to pay.

Local Linux/x86 container preparation passed the image build, authentication
checks and actual sessions for all three modules with 512 MB and 1 CPU, but used
about 503 MB before heavy work. At 0.1 CPU under local x86 emulation, startup hit
the existing launcher deadline without an OOM kill. These are local checks, not
Render acceptance: Those measurements describe the original three-process configuration. Hosted mode now starts only the selected module and stops the previous owned process to reduce baseline memory. Heavy workloads and concurrent users still require target-host verification.

Online workflows are Telecom CSV analysis/PDF, Network historical CSV analysis
and Markdown reports, and DevSecOps ZIP inspection/scanning/PDF. Network live
capture/probes and DevSecOps local paths/Docker actions remain disabled online.
The build excludes actual credentials, datasets, generated artifacts, private
review material and submission videos. Linux build and target-host acceptance
must pass before describing a Render deployment as working.

```sh
git clone https://github.com/VANSHIKA-2727/incedo-project.git
cd incedo-project
```

Use Python 3.14 for the pinned dependencies. Development used macOS on Apple Silicon; CI checks the portable paths on Ubuntu. Native Windows is not supported by the POSIX process/file paths; use a compatible Linux environment instead. Cloning a private repository requires access.

### Telecom

Install a C11 compiler, `make`, `ar` and `nm`. On macOS these come with Apple's command-line tools (`xcode-select --install`). On Ubuntu install the corresponding Clang/build tools.

```sh
cd telecom-call-analytics
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
make
sh scripts/run_local_app.sh
```

Upload a compatible call-log CSV, select its dataset type and click **Validate & Run Analysis**. Review data-quality warnings before reading the analytics. AI Investigation is optional; Reports prepares a human-readable PDF. The original large dataset is not distributed. Small files in `tests/fixtures/` are synthetic test inputs, not customer data. See the project README for columns, call statuses and denominator rules.

### Network

Open another terminal at the repository root:

```sh
cd network-ai-analytics
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8510
```

In **Data Collection**, choose live monitoring or a compatible historical CSV. For live monitoring, select the Wi-Fi interface, interval and duration, then use **GO** and **STOP**. Review **Analytics** and **Anomalies** before generating an optional report in **AI Reports**. The report can be previewed and downloaded as Markdown; CSV and analytical downloads are available for the current dataset. Check the project's schema documentation before uploading a file.

Counter collection measures traffic on the selected local interface. It is not an internet speed test. Latency and probe loss require separately enabled, authorized probes; unavailable measurements are not zero or evidence of a healthy connection.

### DevSecOps

Install Semgrep, Trivy and Gitleaks. On macOS: `brew install semgrep trivy gitleaks`. Docker is only needed for the controlled trusted-demo runtime/image workflow.

```sh
cd autonomous-devsecops
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r demo_app/requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8508
```

Choose **ZIP upload** or **Local directory**, confirm authorization and select the project. Inspect its metadata, then open **Security Analysis** and press **Run Security Scan**. Semgrep checks configured source patterns; Trivy checks supported dependencies/configuration; Gitleaks identifies potential secrets. Overview separates completed, pending and unavailable work. AI Investigation is optional. Reports combines collected evidence, priority findings, remedies and technical notes into a bounded 3–5 page PDF.

Uploaded projects are statically inspected and never installed, built or executed. Runtime monitoring is available only for the canonical trusted `demo_app` selected locally and its registered owned containers. There is no built-in project picker or remediation page. See the project README for the explicit runtime authorization flow.

## Architecture

```mermaid
flowchart TD
    Browser[Unified homepage / one local URL] --> Gateway[HTTP and WebSocket gateway]
    Gateway --> TelecomUI[Telecom process]
    Gateway --> NetworkUI[Network process]
    Gateway --> DevUI[DevSecOps process]
    TelecomUI --> C
    NetworkUI --> V
    DevUI --> Scope

    CSV[Call-log CSV] --> C[C11 parser, validator and analytics]
    C --> T[Telecom Python evidence/tools]
    T --> TP[Local PDF]
    T --> G[Optional Groq investigation]
    G --> TP

    Counters[OS counters or compatible CSV] --> V[Network validation and derived metrics]
    V --> N[Scoped statistics and anomaly detector]
    N --> NE[Bounded sanitized evidence]
    NE --> Gemini[Optional Gemini report]
    Gemini --> Check[Evidence validation]
    Check --> Preview[Preview and Markdown download]
    N --> Exports[Local analytical and CSV exports]

    Source[Authorized directory or ZIP] --> Scope[DevSecOps bounded private snapshot]
    Scope --> Tools[Local Semgrep / Trivy / Gitleaks]
    Tools --> Evidence[Normalized redacted findings]
    Runtime[Optional registered trusted runtime] --> Evidence
    Evidence --> Agent[Bounded LangGraph investigation]
    Agent --> Provider[Optional Gemini or Groq]
    Provider --> Claims[Deterministic claim checks]
    Claims --> PDF[Short PDF with remedies]
    Evidence --> PDF
```

AI does not calculate source statistics or replace the scanners. The applications enforce scopes, consent, budgets, evidence associations and failure states. Local export does not itself request a model. The `openai` package, where installed, is used as a compatible client for configured endpoints, not proof of an OpenAI service call.

## Private configuration

Non-AI workflows work without API keys. Keep keys out of source and chat:

- **Telecom:** configure `GROQ_API_KEY` and `GROQ_MODEL` in the launching environment or its ignored `.streamlit/secrets.toml`. Its `.env` is not automatically loaded.
- **Network:** copy `.env.example` to `.env` inside `network-ai-analytics/`; set `GEMINI_API_KEY` and optionally `GEMINI_MODEL`.
- **DevSecOps:** copy its `.env.example` to `.env`; set `LLM_PROVIDER=gemini`, `LLM_MODEL` and `GEMINI_API_KEY`, or use the documented Groq settings with `LLM_API_KEY`.

AI actions require explicit sharing authorization and send bounded sanitized evidence. Provider quotas still apply. Git ignores real environment files, Streamlit secrets, collected/uploaded data, generated reports, runtime state, virtual environments, build outputs, caches, archives and private review material. Placeholder configuration and small reproducible fixtures belong in Git.

## Tests and CI

Run from each application directory:

| Project | Portable verification | Inventory and prerequisites |
|---|---|---|
| Telecom | `sh tests/run_tests.sh --sanitize` followed by `.venv/bin/python -m unittest discover -s tests -p 'test_a*.py' -v` | [Telecom tests](telecom-call-analytics/tests/README.md) |
| Network | `.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v` | [Network tests](network-ai-analytics/tests/README.md) |
| DevSecOps | `.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v` | [DevSecOps tests](autonomous-devsecops/tests/README.md) |

[GitHub Actions](.github/workflows/devsecops.yml) has three jobs: Telecom tests/sanitizers, Network tests and DevSecOps tests/security gate. No AI credentials or external latency probes are required. DevSecOps installs pinned scanners, builds only the trusted demo image and verifies intentionally insecure fixtures separately from the production gate. Network's real macOS `lo0` case skips on Linux; Telecom's optional private-original-data test skips when that data is absent. A skipped check is not a successful execution of that check.

Test inventories explain individual commands, original requirement mappings, expected results, mocks and optional real-tool checks. Full private-data validation, live model behaviour, controlled Docker acceptance and native browser downloads are separate from portable unittest results.

## Limits to keep in mind

- The hosted demo is public by default and shares a single active module and provider quotas. It is for small demonstration inputs, without tenant isolation or durable jobs. Private mode can restore the password prompt. These are not production certifications.
- A provider can reject or rate-limit a request. Evidence is retained and incomplete AI work stays visible; a new key does not necessarily create a new quota.
- Telecom dropped-only records cannot establish success/drop rates without complete attempted-call coverage. Recorded reasons are labels, not confirmed causes.
- Network missing counters, unsupported capacity or disabled probes remain unavailable. Synthetic anomaly tests do not establish field precision/recall or physical root causes. Free-prose AI guards are finite and can reject a report.
- DevSecOps scans have bounded file/rule/format coverage. Gitleaks matches indicate potential exposure, not credential validity. C/C++ rules include local lifetime/bounds patterns but do not prove overall memory safety, alias correctness or cross-function safety.
- Reports are summaries. Large evidence lists are capped and omissions are counted. PDF fonts may substitute unsupported non-Latin glyphs. Upload limits depend on available resources and do not imply full scanner coverage.

The project READMEs contain the detailed input contracts, controls and commands. Intentionally insecure scanner fixtures and synthetic secret markers are test material; do not deploy them.
