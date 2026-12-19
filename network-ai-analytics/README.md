# Network AI Analytics

Turn network counters and metrics into scoped analytics, anomaly evidence and a readable AI report.

**Problem statement:** Generate reports using AI to present analytics and anomalies from network counters and metrics.

This is a local, single-user application for a MacBook Air M1. It measures the selected interface and host, or analyzes compatible CSV measurements. It does not monitor a telecom operator's infrastructure, inspect packet payloads, run speed tests or automatically repair a network.

The current provider is **Google Gemini**, chosen after the initial Groq plan. No API key is needed for collection, validation, analytics or anomaly detection. Gemini is optional and quota-limited; a consumer Gemini subscription does not configure this project's API.


## Setup

Verified on macOS 27.0.1, Apple Silicon arm64, Python 3.14.9. Ubuntu CI checks portable paths; complete native monitoring acceptance on other operating systems remains separate.

```sh
cd incedo-project/network-ai-analytics
# For a fresh checkout only; preserve an existing environment.
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
```

Run the command from the parent of your checkout, or enter your own checkout path. Install Python 3.14 separately if it is absent; the application performs no global installation.

For optional Gemini reporting, copy the empty template once and edit it locally:

```sh
cp -n .env.example .env
```

Set `GEMINI_API_KEY` in `.env`. Do not paste it into chat or commit it. Optional `GEMINI_MODEL` defaults to `gemini-3.1-flash-lite`; `GEMINI_RESPONSE_MODE` defaults to `auto`. The project reads its own ignored `.env` without modifying the launching environment. Keep your account on the intended billing plan and check its API quota.

## Start the application

```sh
source .venv/bin/activate
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8510
```

Open **http://127.0.0.1:8510**. If the port is occupied, use the existing dashboard or select another port, such as `8511`. Do not kill an unrelated process. Keep the terminal open; press Control+C to stop your server.

## User flow

### Collect your Wi-Fi traffic

1. Open **Data Collection → Live Monitoring**. Press **Detect Wi-Fi interface** and confirm the selected interface. `en0` was Wi-Fi on the tested Mac; names are not hardcoded. `lo0` measures local loopback, and a tunnel may represent VPN traffic.
2. Use a five-second sampling interval and a two-minute maximum duration. Leave the optional latency probe blank for passive counter collection.
3. Press **GO — start monitoring** once. Watch the preview while using the computer normally. Press either **STOP monitoring** button to finish early, or let the bounded duration expire.
4. When collection is finalized, press **Run Analysis**. This runs validation, analytics and anomaly detection locally. No model call occurs.
5. Review **Analytics**, then **Anomalies**. Check valid sample counts and coverage warnings before interpreting results.
6. Open **AI Reports**, review the sharing notice, tick consent and press **Generate AI Report** once. Only bounded sanitized evidence goes to Gemini. Read generation and validation status.
7. Use **Preview saved report** or the **Report Preview** sidebar page. **Download AI report (.md)** saves the readable Markdown report directly. Supporting CSV/JSON files are under **Download current dataset and reports → Prepare downloads for this dataset**.

For latency/loss, start a new capture with **Optional latency probe**: enter one authorized target and tick the ICMP authorization box before GO. No probe is enabled automatically. A router target describes a local path; a remote target describes that wider path. ICMP replies may be blocked or deprioritized, so missing replies do not prove application packet loss or an outage. Earlier captures cannot acquire probe measurements retroactively.

### Analyze a CSV

Choose **Historical CSV**, upload a compatible file and press **Validate & select CSV**. Uploading alone does not select or analyze it. Review quality, then **Run Analysis**. Invalid uploads preserve the previous valid input.

If historical probe samples share one compatible target per session/interface, enter an opaque target alias in **Analysis settings** and press **Apply settings**. This is a grouping assertion, not an address to contact. Without target identity, incompatible probe measurements are kept separate or unassessed.

For the controlled demonstration, use `tests/fixtures/anomalies/c_sustained_latency.csv` with alias `synthetic-target`. It is synthetic and should produce one sustained, recovered critical latency event. It is not a live incident.

### Pages and buttons

| Page/control | Purpose |
|---|---|
| Overview | Purpose, current stage and first-interface summary; shortcuts to the next step. Interfaces are never summed. |
| Start New Analysis | Opens Data Collection. |
| Detect Wi-Fi interface | Read-only macOS hardware/route discovery. Confirm before GO. |
| GO / STOP monitoring | Start one bounded worker; safely finalize the same worker. Navigation/reruns do not start another. |
| Validate & select CSV | Validate contents and select a private owned upload copy. |
| Apply settings | Update window, baseline, Z-score, continuity gap and target alias; invalidate affected results. Run Analysis again. |
| Run Analysis | Validate, derive rates, calculate analytics and detect anomalies; no LLM call. |
| Analytics: Traffic | Throughput, valid observed volumes, packet/error/drop rates and statistics. |
| Analytics: Network quality | Compatible probe latency/loss, interface events and capacity-backed utilization when available. |
| Analytics: Host resources | CPU, memory and storage, deduplicated across interface rows. |
| Analytics: Relationships & coverage | Trends, correlations, valid sample counts and data limitations. |
| Anomalies filters / Inspect event | Narrow existing events; view thresholds, prior baseline, timing, recovery and evidence. Filters do not change detection. |
| Generate AI Report | Explicit external Gemini request and local evidence validation. Quotas and bounded retries apply. |
| Findings / Investigation actions / Explanations & limitations | Different views of the saved interpretation; tab changes do not repeat inference. |
| Preview saved report / Report Preview | Render the saved readable report without a new model call. |
| Download AI report (.md) | Download current narrative directly. This project has no PDF export. |
| Prepare downloads | Read and fingerprint-check current-dataset artifacts on demand. |
| Chart zoom/pan/reset/PNG | Change or save the visualization, not the underlying analytics or a complete report. |
| Clear workspace confirmation + New Analysis | Clear selection/results and the owned uploaded copy. Existing saved sessions/reports remain local. Blocked while work is active. |

A failed AI request does not erase deterministic analytics. A saved older report that fails the current checks receives a review-required warning in the UI and readable download. Missing or changed report files are blocked. A server restart/browser refresh may lose the browser's in-memory selection; saved files remain on disk. There is no saved-session importer or automatic report restoration.

## Architecture and tools

```mermaid
flowchart LR
    A[psutil host metrics and interface discovery] --> C[Raw CSV and metadata]
    B[Darwin netstat integer link counters] --> C
    H[Compatible CSV upload] --> D
    C --> D[pandas validation and interval processing]
    D --> E[NumPy scoped analytics]
    D --> F[Thresholds and rolling Z-scores]
    E --> G[Sanitized bounded evidence]
    F --> G
    G --> I[Authorized Gemini request]
    I --> J[Schema and evidence validation]
    E --> K[Streamlit and Plotly]
    F --> K
    J --> K
    J --> L[JSON and readable Markdown]
```

| Component | Responsibility |
|---|---|
| `backend/collector.py`, `monitoring_session.py` | Local discovery, cumulative counters/resources, scheduling, one worker, private raw CSV/metadata. |
| `backend/network_probe.py` | Optional authorized, bounded ICMP echo; no shell, scanning or fallback protocol. |
| `backend/preprocessing.py` | Schema, scope, timestamps, numeric validity, exact integer deltas, rates and quality. |
| `backend/analytics.py` | Statistics, totals, windows, peaks, trends and correlations. |
| `backend/anomaly_detection.py`, `config/anomaly_thresholds.json` | Deterministic rules, prior-only baselines, events, severity, recovery and coverage. |
| `ai/evidence.py`, `prompts.py`, `validation.py`, `report_generator.py` | Evidence selection, provider call, strict structured checks and report output. |
| `ui/workflow.py`, `ui/charts.py`, `app.py` | Per-browser orchestration, bounded charts, forms, state and downloads. |

Semgrep, Trivy and Gitleaks are not network-analysis tools in this product. Existing scanners were used separately for release hygiene. No autonomous agent, database, React, separate application API, training pipeline or remediation system is needed for this scope.

## Supported measurements and CSVs

Two input schemas are supported:

- Raw schema `1.0`: the complete 39-column collector output, including source/status/probe fields. Preserve its header and values.
- `historical-1.0`: `schema_version`, `dataset_kind`, `host_id`, `session_id`, `interface_name`, `data_source`, timezone-aware `timestamp_utc`, plus supported counters **or** metrics. Historical format must use `data_source=historical` or `synthetic`; do not relabel synthetic records as genuine.

For counters use `dataset_kind=counters` and at least one of `bytes_recv`, `bytes_sent`, `packets_recv`, `packets_sent`, `errin`, `errout`, `dropin`, `dropout`. For existing rates use `dataset_kind=metrics` and supported names such as `rx_throughput_mbps`, `tx_throughput_mbps`, packet/event rates, resource percentages or typed probe fields. Counter/rate ambiguity is rejected. Scope identifiers use bounded opaque tokens, not arbitrary text. The upload guidance includes a synthetic template; reproducible fixtures are in `tests/fixtures`.

Inputs are UTF-8 CSV, at most **20 MiB / 50,000 rows**; structural, field-size, intermediate-file and report limits also apply. These are safety ceilings, not a performance or completion guarantee for every maximum-size input. There is no generic arbitrary-CSV interpretation. Missing, malformed or incompatible measurements remain excluded/unavailable, never invented zero values.

### Metric definitions

- Delta = current cumulative counter minus previous valid compatible counter. First observations establish a baseline and contribute no traffic volume.
- Mbps = byte delta × 8 ÷ actual elapsed seconds ÷ 1,000,000. A 5,000,000-byte increase over five seconds is 8 Mbps; over ten seconds it is 4 Mbps.
- Packet/error/drop rate = corresponding delta ÷ actual elapsed seconds. Interface drops are not end-to-end loss.
- Valid observed byte totals describe only valid intervals; no guessed volume across gaps or after the last sample. Decimal MB is bytes ÷ 1,000,000.
- Invalid/nonpositive intervals, counter decreases, gaps and incompatible scopes break rate continuity. Wrap compensation is not guessed.
- On the audited Darwin release, psutil's byte view disagreed with OS link totals. New Darwin captures therefore use built-in `netstat -ibdn` integer link records with a one-second timeout. Parsing failure leaves counters unavailable. Other platforms retain psutil `nowrap=False`. Old captures are preserved and are not retroactively corrected.
- CPU is host utilization; its first nonblocking reading is warmup/unavailable. Memory is psutil's host-memory percentage. Storage describes the filesystem used for the project, not network capacity. macOS outbound drops remain unsupported.
- ICMP RTT is not application response time. Probe loss is count-weighted unanswered probes/attempts; failed/incomplete probe execution does not invent loss. Censored RTT bounds are excluded from exact statistics.
- Utilization requires a declared compatible capacity and provenance. Unknown capacity is unavailable; interface traffic is not ISP subscription speed.

### Analytics and anomaly policy

Statistics use valid observations, sample standard deviation (`ddof=1`) and NumPy linear percentiles. Small-sample percentiles are exploratory. Counter rates have valid-interval weighted means; metric-only historical rates do not imply known interval-average semantics. Correlations use exactly paired compatible observations, minimum five pairs and no constant series; they do not establish cause. Windows attribute whole valid intervals to their ending window, with the boundary limitation disclosed.

Rules use strict threshold crossings and bounded rolling Z-scores from previous compatible observations only. Default rolling requirements are ten previous observations and Z=3. Missing data/gaps reset continuity and baselines. Constant or insufficient baselines do not invent a Z-score. Compatible detections merge into events; sustained/critical severity requires persistence. Recovery needs confirming observations; a point event is not proof that a problem was brief or recovered. Defaults are demonstration policy, not SLAs. Adjust thresholds in the configuration file for a justified operating context, not to force a desired result.

## AI, privacy and report files

Gemini interprets deterministic evidence. It does not calculate the source statistics or discover additional anomalies. Default evidence is bounded to 48 scalar facts, five selected events and 16,000 bytes. Original host labels, probe addresses, raw CSV and credentials are excluded. The API uses the official Google Developer API endpoint; no commands or network-setting tools are available to the model.

The default request budget is two attempts total, each with a 30-second timeout, including correction/transient retry attempts. Output allowance scales from 2,600 tokens to a hard 5,000 ceiling with event count. Longer retry guidance is shown instead of repeatedly waiting/consuming quota. API quotas still apply.

Each selected anomaly requires one keyed response entry. Dataset/digest/source labels, references, exact integer claims, float tolerances, event counts/severity/timestamps/status and unsupported-claim patterns are checked locally. Invalid responses are withheld and a clearly labelled deterministic summary remains available. These checks reduce hallucinations; they do not prove the semantic truth of every sentence. Hypotheses and recommendations remain interpretation requiring investigation.

Raw sessions are in `data/sessions`, owned uploads in `data/uploads`, processed CSVs in `data/processed`, and report JSON/Markdown in `reports`. New output names are exclusive; report/download associations are fingerprinted. Artifact files use private creation modes. `.env`, `.venv`, runtime data/reports and caches are ignored. Do not publish private artifacts manually.

The server binds to localhost. It has no authentication, multi-user deployment boundary or retention service. One process owns at most one active collector. Normal shutdown signals it; hard termination cannot guarantee finalization. Saved reports remain after New Analysis. Do not expose this prototype publicly as-is.

## Verification and demo

```sh
source .venv/bin/activate
python -W error::ResourceWarning -W error::DeprecationWarning -m unittest discover -s tests -v
python -m pip check
python -m backend.collector --list-interfaces
```

Real macOS collection tests require ordinary OS-counter access. A restricted agent sandbox can block `netstat`'s sysctl reads; use a normal authorized terminal rather than weakening validation. Routine provider tests are mocked and send no model requests. No code-coverage percentage or real-world anomaly accuracy is claimed.


## Detection performance check

Run an optional local synthetic benchmark from this project directory:

```sh
.venv/bin/python tests/benchmark_detection.py --rows 10000 --repetitions 3
```

It creates and removes its own synthetic data and does not start monitoring, probes or AI requests. Detection includes fresh processed-file validation/loading. Stage B's paired three-run comparison on the M1 measured a median of 8.96 seconds before and 4.05 seconds after optimization, with identical full results apart from run IDs/timestamps. Rolling detection now calculates only the mean and sample deviation it needs; full analytical percentiles remain available in Analytics. These measurements are examples, not a latency guarantee.

## Test inventory

See [tests/README.md](tests/README.md) for every test file, requirement mapping, independent commands and real/mocked prerequisites. GitHub Actions runs the portable suite without provider keys or external probes; the macOS-only loopback case skips on Linux.

## Unified suite

This application also runs behind the [unified suite](../suite/README.md) without sharing its Python environment or private session data with the other modules. Standalone launch commands above remain supported.
