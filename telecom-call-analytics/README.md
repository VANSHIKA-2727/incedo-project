# Telecom Call Analytics

A call-log analysis tool built around a C11 library, with a Streamlit dashboard and an optional Groq investigation workflow. Upload a compatible CSV, inspect the calculated results, and download a readable PDF.

The C engine does the calculations. AI can look through selected results and suggest what to investigate next, but it does not calculate the statistics or confirm a physical network fault.

## What you need

- Python 3.11 or newer. The project has been tested with Python 3.14.3.
- A C11 compiler, `make`, and `ar`.
- Git to clone the repository.
- A Groq API key only if you want to use AI investigation. Analytics and PDF reports work without one.

The primary tested machine is a MacBook Air M1 with 8 GB RAM. Linux should work with a compatible compiler and Python environment. On Windows, use WSL2 and follow the Linux steps; the CLI uses POSIX file operations, so a native Windows build is not currently supported.

## Install and run

Clone the parent Incedo repository, then run `cd incedo-project/telecom-call-analytics`. Run the commands below from this application directory, not the combined repository root.

On macOS, install Apple's command-line tools if needed:

```sh
xcode-select --install
```

On Ubuntu or Debian, install the build tools and Python environment support:

```sh
sudo apt-get update
sudo apt-get install build-essential clang python3 python3-venv python3-pip git
```

Then, on either platform:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
make
sh scripts/run_local_app.sh
```

Open **http://127.0.0.1:8501**. Keep that terminal running while you use the app. Press **Ctrl+C** to stop it.

If port 8501 is already in use:

```sh
TELECOM_PORT=8502 sh scripts/run_local_app.sh
```

For Linux with GCC instead of Clang, use `make CC=gcc` and launch Streamlit directly:

```sh
make CC=gcc
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

## Using the dashboard

1. Upload your CSV from the sidebar. The default upload limit is 50 MB.
2. Choose **Dropped incidents only**, or the attempted-call option if your file includes `call_status`. Assert complete attempted-call coverage only when you know the file contains all attempts for its stated scope.
3. In **Dataset Management**, click **Validate & Run Analysis**. Check the accepted, rejected and warning counts before interpreting the results. Header-only and empty results cannot start AI investigation.
4. Open **Call Analytics** to view counts, signal and duration measurements, ranked groups and time patterns. The controls reuse the current C results.
5. Optionally open **AI Investigation**, confirm permission to send selected evidence to Groq, and start the investigation.
6. Open **Reports**, click **Prepare PDF report**, then **Download PDF report**. You can do this without running AI.

The PDF covers data quality, overall measurements, the top five groups in each of eleven views, checked AI observations if available, limitations and next steps. It is a summary, not a listing of every call or group.

Changing the file, mode or completeness declaration clears previous results and consent. **Clear current results** releases the current temporary analysis. A new AI run invalidates the old PDF so that it must be prepared again.

### Enable Groq

Create `.streamlit/secrets.toml` locally with your own credentials:

```toml
GROQ_API_KEY = "your-own-key"
GROQ_MODEL = "openai/gpt-oss-20b"
```

Restart Streamlit after changing credentials. Alternatively, export `GROQ_API_KEY` and `GROQ_MODEL` in the terminal before launching. Environment variables take precedence over Streamlit secrets. `.env.example` lists the settings; the application does not automatically load `.env` files.

Do not commit `.streamlit/secrets.toml` or share your key. Groq's hosted free plan has request and token quotas; it is not unlimited. The configured model must be available to your account. Successful requests have no artificial delay. A rate-limit response may trigger one bounded retry using the provider's `Retry-After` hint.

The Python `openai` dependency is the client used for Groq's OpenAI-compatible endpoint. It does not require an OpenAI key for the dashboard. Older provider adapters are retained for existing CLI callers and tests; the dashboard exposes Groq only. Ollama is not required.

## CSV format

Headers are case-sensitive and may appear in any order. Both modes require the eleven columns below. Quoted fields, embedded commas, escaped double quotes, multiline quoted fields, UTF-8 BOM, LF and CRLF are supported.

| Column | Expected value | Maximum text length |
|---|---|---:|
| `drop_id` | Nonblank call identifier; unique among accepted rows | 64 bytes |
| `timestamp` | Valid Gregorian `YYYY-MM-DD HH:MM:SS`, without timezone | 19 bytes |
| `operator` | Nonblank operator name | 32 bytes |
| `calling_number` | Nonblank caller identifier | 32 bytes |
| `called_number` | Nonblank called-party identifier | 32 bytes |
| `tower_id` | Nonblank tower label | 64 bytes |
| `city` | Nonblank city label | 128 bytes |
| `call_duration_before_drop` | Finite nonnegative decimal seconds | Numeric |
| `drop_reason` | Recorded reason; nonblank for dropped calls | 64 bytes |
| `signal_strength_dbm` | Finite decimal dBm value | Numeric |
| `network_type` | Nonblank technology label | 16 bytes |

Text limits are UTF-8 bytes, excluding the C string terminator. Overlong input is rejected rather than truncated. Numeric fields must be decimal values without surrounding whitespace, NaN, infinity or hexadecimal syntax. Phone fields have no country-specific formatting requirement.

**Dropped-only mode:** use the eleven columns above without `call_status`. Every accepted row is marked `DROPPED`; successful or failed calls are never invented.

**Attempted-call mode:** add the required `call_status` column, with exactly `SUCCESS`, `DROPPED` or `FAILED`. The internal/CLI name is `synthetic-attempts` for compatibility; this name does not prove that an uploaded source is synthetic. `drop_reason` can be empty for successful or failed calls. The duration column means completed duration for success, recorded attempt duration for failure, and duration before drop for dropped calls.

A status column alone does not establish complete coverage. Rates need explicit completeness and eligible accepted data. Rejected rows disable the import's complete-attempt assertion. Dropped-only files cannot establish actual success, failure or drop rates; unavailable values stay unavailable rather than becoming zero.

Unknown nonblank operators, reasons and network labels warn by default and remain accepted. They are not restricted to the original demonstration dataset. The C `ValidationConfig` supports replacement category lists, strict category validation and configurable warning thresholds. Default signal warning bounds are -150 to 0 dBm; duration above 86,400 seconds warns. Extra unrelated columns are ignored with diagnostics under the default policy; each row must still match the header's column count. The first accepted occurrence of a duplicate identifier wins.

Download header-only templates from **Dataset Management**. For a small local check, upload `tests/fixtures/normal.csv`; it is deliberately fictional test data. Other fixtures include invalid CSV and are not all valid demonstration inputs. Do not edit their bytes: tests depend on BOMs, line endings, malformed quotes and other edge cases.

The original 100,000-row dataset is not distributed with this repository. It is not required to run the application. Supply your own compatible CSV, or place an authorized copy at `data/dropped_call_records.csv` when running the optional historical full-dataset checks. The engine never writes to the input file.

## Architecture

```mermaid
flowchart TD
    Upload[CSV upload] --> UI[Streamlit dashboard]
    UI --> Backend[Session-owned Python backend]
    Backend --> CLI[C command-line application]
    CLI --> Parser[CSV parser]
    Parser --> Validator[Semantic validator]
    Validator --> Collection[CallCollection]
    Collection --> Analytics[C analytics engine]
    Analytics --> Serializer[C report serializer]
    Serializer --> Evidence[Validated local evidence and bounded group cache]
    Evidence --> Charts[Dashboard charts and tables]
    Evidence --> Agent[LangGraph investigation with Groq]
    Agent --> Verify[Deterministic numerical and reference checks]
    Verify --> Review[Conservative interpretation review]
    Evidence --> PDF[Local PDF builder]
    Review --> PDF
    PDF --> Download[Readable PDF download]
```

| Location | Responsibility |
|---|---|
| `include/` | Public C structures and APIs; ownership and error contracts are documented in the headers |
| `src/csv_parser.c` | Header mapping, CSV syntax, conversion, duplicate handling and collection storage |
| `src/call_validator.c` | Required values, dates, numeric rules and configurable category policies |
| `src/call_analytics.c` | Counts, means, ranges, grouping, temporal views and ranking |
| `src/call_report.c` | Streaming terminal, JSON and CSV serialization |
| `src/main.c`, `src/report_files.c` | CLI coordination and checked file publication |
| `backend/engine.py` | Runs the CLI without a shell; manages temporary files and source/report fingerprints |
| `backend/evidence.py` | Validates C output, masks category identities and supplies bounded evidence |
| `backend/application.py` | Owns the current analysis and upload lifecycle |
| `backend/pdf_report.py` | Produces the human-readable PDF locally, without an AI request |
| `ai/` | Approved evidence tools, provider calls, claim verification and interpretation review |
| `app.py`, `assets/`, `.streamlit/config.toml` | Dashboard pages, styling and theme |
| `examples/` | Standalone C library clients and measurement utilities |
| `tests/` | C regressions, Python/UI tests, reference calculations and synthetic fixtures |

`make` builds `build/libcallanalytics.a` and `build/call_analytics`. The library is independent of Python, Streamlit and AI. The CLI and dashboard use the same C pipeline; Python does not duplicate the aggregation logic.

The eleven views are operator, city, tower, network, reason, hour, date, operator/city, operator/network, tower/network and reason/network. Tower identity includes operator and city. The C engine establishes ranking before identities are masked. Reason and temporal views describe recorded dropped incidents, not complete attempted-call exposure.

C callers initialize owning structures to zero, inspect the returned `CallError`, and release collections with `free_call_records` and summaries with `free_analytics_summary`. The example below demonstrates the public API; header comments describe borrowed strings, limits and callback lifetimes.

## Command-line and library usage

Build and run a standalone library example:

```sh
make example
./build/basic_usage tests/fixtures/normal.csv
```

Run the CLI directly:

```sh
./build/call_analytics --help
./build/call_analytics --input tests/fixtures/normal.csv --format terminal
./build/call_analytics --input tests/fixtures/normal.csv --format json --output build/example.json
./build/call_analytics --input tests/fixtures/synthetic.csv --dataset-type synthetic-attempts --complete-attempts --format terminal
```

Use a new output filename; the CLI protects existing output files. Exit codes are 0 for clean completion, 2 for arguments, 3 for import, 4 for analytics, 5 for output errors, and 6 for usable results with quality diagnostics. A code of 6 needs review rather than being treated as a clean import.

The dashboard offers PDF reports only. The CLI's JSON/CSV interfaces remain available for library users and verification. JSON uses explicit availability flags and null values for unavailable metrics.

## Testing

From the project root:

```sh
make test
make test-sanitize
.venv/bin/python -m unittest discover -s tests -p 'test_a*.py' -v
.venv/bin/python -m pip check
```

C checks use Clang with C11, `-Wall -Wextra -Wpedantic -Werror`. Sanitizer checks exercise AddressSanitizer and UndefinedBehaviorSanitizer. Python tests run the actual C pipeline; providers are mocked unless a test explicitly states otherwise, so routine testing does not spend API quota.

The most recent correctness review passed 37 Python/UI/AI/PDF tests, normal and sanitized C regressions, allocation/write failure checks, CLI subprocess cases, and external-library packaging checks. With the original dataset present, an independent Python reference agreed with 100,000 accepted records and 185,191 groups across eleven dimensions. These are historical verification results for that source, not required counts for uploaded data.

Optional full-source checks require the original file and verify its historical SHA-256:

```sh
sh tests/verify_full_analytics.sh
python3 tests/verify_full_reports.py
```

Expected original hash: `2d5bc303e966cc283f727c6636d6550410c39cada36741b9c10d7ba5e9d34544`. The checks leave that file unchanged. They are expected to fail or skip when the optional source is missing; routine fixture tests do not require it.

## Understanding the results

An incident share is a group's fraction of recorded dropped incidents. It is not the probability that a call will fail. A large count may reflect more traffic, and a small group is weak evidence. Missing time buckets have unknown coverage. Mean dBm is an arithmetic mean of reported dBm values, not average linear radio power.

AI claims must reference retrieved evidence and match its numerical values. Unsupported findings are rejected; a partial or empty investigation is a valid outcome. Proposed causes remain unverified, and observations from separate groups are not treated as a measured relationship. Confirming coverage, congestion or hardware faults needs operational measurements, alarms, traffic exposure and appropriate historical context.

Only selected numerical evidence, time buckets and masked category tokens are sent to Groq after consent. Raw CSV records and calling/called fields are excluded. Category tokens are deterministic pseudonyms, not guaranteed anonymization. Upload copies are removed after C analysis; session-owned analytical files are released on switching or clearing results, or eventual session cleanup. Closing a browser tab may not expire its session immediately.

## If something goes wrong

- **C executable unavailable:** run `make` in the project folder. Check that Clang and the command-line tools are installed.
- **CSV import failed:** check exact header names, mode, encoding, row widths and field limits. Start with the header template.
- **AI button disabled:** finish an analysis with accepted rows, configure your Groq key, restart Streamlit and confirm consent.
- **Authentication, quota or model errors:** check your Groq account, available model and limits. Repeated clicks do not fix exhausted quota.
- **Partial investigation:** inspect the verification explanation and tool trace. Analytics and PDF generation remain available.
- **Large upload takes time:** the engine writes and validates an internal JSON report. Cached chart views are faster afterward. Lower the upload limit with `TELECOM_UPLOAD_LIMIT_MB` if needed.
- **Compiler or flags changed:** run `make clean`, then rebuild. This removes compilation artifacts, not input data.

This is a local demonstration application. Publishing it as a multi-user service also needs access control, resource limits and deployment-specific secret management. No database, Excel import or automatic AI column mapping is included.

## Test inventory

See [tests/README.md](tests/README.md) for file purposes, requirement mappings, commands, expected results and real/synthetic/mocked prerequisites. Optional live checks and private-data checks are distinguished from portable CI tests.

## Unified suite

This application also runs behind the [unified suite](../suite/README.md) without sharing its Python environment or private session data with the other modules. Standalone launch commands above remain supported.
