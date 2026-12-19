# Telecom test inventory

Run from `telecom-call-analytics/`. These tests trace to Problem Statement 1: call-log ingestion/validation, C analytics, reporting and optional evidence-grounded AI investigation. UI, privacy and fault recovery are supporting requirements. See the [application README](../README.md) for input schema and operation; it remains the source for setup.

Install project requirements into `.venv`; C checks require Clang, make, ar and nm. Routine tests do not need a provider key. Run the complete portable suite with:

```sh
sh tests/run_tests.sh --sanitize
.venv/bin/python -m unittest discover -s tests -p 'test_a*.py' -v
```

The Python pattern is intentional: `test_cli.py` is a standalone subprocess script and must not be imported by generic unittest discovery. Current Python inventory: 38 methods; the original-data dashboard test skips on a fresh checkout without the private CSV. C/CLI assertions are separate from this count. Run commands below with the venv on PATH when a runner invokes `python3`.

## File inventory

Each entry states its expected contract. “Real” means actual local code/tools run; it does not imply real customer data or a hosted model call. Synthetic fixtures are labelled, and mocked boundaries are explicit.

### `audit_ai_report.py`

- **Category:** Independent oracle.
- **Component / original requirement:** S1 AI numerical grounding.
- **Purpose, scenarios and expected behaviour:** Compare published numeric claims and source fingerprint with the CSV; reject disagreement. This utility is not the private audit directory.
- **Execution:** `.venv/bin/python tests/audit_ai_report.py --input compatible.csv --report reports/RUN/ai_investigation.json`
- **Classification / prerequisites:** Real local CSV/report; no provider; compatible source without rejected/duplicate rows and an existing AI JSON report.

### `cli_fault_hooks.c`

- **Category:** Fault-injection helper.
- **Component / original requirement:** S1 safe CLI output lifecycle.
- **Purpose, scenarios and expected behaviour:** Inject allocation, open, flush, close, link and unlink failures; report runner must observe safe failure and cleanup. Not a standalone executable.
- **Execution:** `sh tests/run_report_tests.sh`
- **Classification / prerequisites:** Synthetic faults; Clang; compiled by run_report_tests.sh.

### `measure_analytics.py`

- **Category:** Optional benchmark.
- **Component / original requirement:** S1 analytics performance.
- **Purpose, scenarios and expected behaviour:** Five monotonic-clock runs of the optimized inspector; emits timings, not a correctness verdict.
- **Execution:** `python3 tests/measure_analytics.py`
- **Classification / prerequisites:** Real private dataset; optimized inspector from verify_full_analytics.sh.

### `measure_reports.py`

- **Category:** Optional benchmark.
- **Component / original requirement:** S1 export performance.
- **Purpose, scenarios and expected behaviour:** Three serialization/sink/CLI runs; records timings and checks output shape, not analytical correctness.
- **Execution:** `python3 tests/measure_reports.py`
- **Classification / prerequisites:** Real private dataset; Clang/make; writes build outputs.

### `reference_analytics.py`

- **Category:** Independent oracle.
- **Component / original requirement:** S1 grouped analytics.
- **Purpose, scenarios and expected behaviour:** Recompute eleven dimensions, counts, shares, rankings, means and ranges with stdlib CSV; fail on disagreement with C output.
- **Execution:** `python3 tests/reference_analytics.py data/dropped_call_records.csv build/analytics_full.tsv`
- **Classification / prerequisites:** Real private dataset and inspector TSV; stdlib only.

### `run_parser_tests.sh`

- **Category:** C suite runner.
- **Component / original requirement:** S1 parsing and validation.
- **Purpose, scenarios and expected behaviour:** Build public headers, parser, fault parser and validator; optional ASan/UBSan; all subprocesses must exit zero.
- **Execution:** `sh tests/run_parser_tests.sh`
- **Classification / prerequisites:** Real C binaries; synthetic inputs/faults; Clang.

### `run_analytics_tests.sh`

- **Category:** C suite runner.
- **Component / original requirement:** S1 analytics and allocation safety.
- **Purpose, scenarios and expected behaviour:** Runs parser prerequisites, then normal/fault analytics and optional sanitizers; fail on any check.
- **Execution:** `sh tests/run_analytics_tests.sh`
- **Classification / prerequisites:** Real C binaries; synthetic inputs/faults; Clang.

### `run_report_tests.sh`

- **Category:** C/CLI suite runner.
- **Component / original requirement:** S1 human/machine exports and safe publication.
- **Purpose, scenarios and expected behaviour:** Runs analytics prerequisites, report/fault tests and real CLI subprocess cases; normal and optional sanitizer modes must pass.
- **Execution:** `sh tests/run_report_tests.sh`
- **Classification / prerequisites:** Real binaries; generated synthetic CSVs/faults; Clang and python3.

### `run_tests.sh`

- **Category:** Release suite entry point.
- **Component / original requirement:** S1 C library, CLI and exports.
- **Purpose, scenarios and expected behaviour:** Runs nested report suite plus external-library client; --full additionally runs private-dataset oracles. Nonzero on failure.
- **Execution:** `sh tests/run_tests.sh`
- **Classification / prerequisites:** Real C execution; Clang/make/ar/nm/python3; --full needs private data.

### `test_ai.py`

- **Category:** Integration.
- **Component / original requirement:** S1 C-to-AI evidence boundary.
- **Purpose, scenarios and expected behaviour:** Known C metrics, filters, IDs, immutability, privacy, tool bounds, malformed input, provider failure and CLI prepare-only; verified claims only.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai.py' -v`
- **Classification / prerequisites:** Real C/tools/LangGraph with synthetic CSVs; mocked model; project Python dependencies and C compiler.

### `test_ai_groq.py`

- **Category:** Provider contract.
- **Component / original requirement:** S1 optional AI investigation.
- **Purpose, scenarios and expected behaviour:** Endpoint/tool arguments, bounded correction/429 handling, consent, provenance and safe inconclusive results; no unauthorised request.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai_groq.py' -v`
- **Classification / prerequisites:** Mocked SDK; project Python dependencies; no API key.

### `test_ai_local.py`

- **Category:** Compatibility.
- **Component / original requirement:** S1 retained local-provider backend.
- **Purpose, scenarios and expected behaviour:** Native tool adapter, readiness/failure and local consent; frontend must still hide Ollama/OpenAI. Backend compatibility remains supported.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai_local.py' -v`
- **Classification / prerequisites:** Mocked local model; no Ollama process or API key.

### `test_ai_pdf.py`

- **Category:** Export contract.
- **Component / original requirement:** S1 readable report and evidence association.
- **Purpose, scenarios and expected behaviour:** Extract PDF text, escape markup and reject stale source/declaration/count associations. Does not prove every visual layout.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai_pdf.py' -v`
- **Classification / prerequisites:** Real ReportLab/pypdf and synthetic evidence; project dependencies.

### `test_ai_review.py`

- **Category:** Evidence verification.
- **Component / original requirement:** S1 supported interpretation.
- **Purpose, scenarios and expected behaviour:** Grounding is separate from causality; reject joint-pattern claims from unrelated groups and preserve immutable/idempotent review.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai_review.py' -v`
- **Classification / prerequisites:** Synthetic evidence; local deterministic verification.

### `test_app.py`

- **Category:** Dashboard integration.
- **Component / original requirement:** S1 upload, analyse, investigate and download.
- **Purpose, scenarios and expected behaviour:** Real C/AppTest: upload limits, validation gates, lazy pages, report invalidation, privacy and temp cleanup; optional private original upload skips if absent.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_app.py' -v`
- **Classification / prerequisites:** Real local C/widgets/PDF; mocked AI; optional private data.

### `test_call_analytics.c`

- **Category:** C known-answer/fault.
- **Component / original requirement:** S1 metric and grouping correctness.
- **Purpose, scenarios and expected behaviour:** Eleven groups, eligible denominators, mixed statuses, ties, empty input and allocation cleanup; exact expected statistics.
- **Execution:** `sh tests/run_analytics_tests.sh`
- **Classification / prerequisites:** Real C; synthetic records and compile-time faults; Clang.

### `test_call_report.c`

- **Category:** C export/fault.
- **Component / original requirement:** S1 terminal/JSON/CSV output.
- **Purpose, scenarios and expected behaviour:** Formats, unavailable reasons, privacy and stream write failures; valid output or safe error without fabricated values.
- **Execution:** `sh tests/run_report_tests.sh`
- **Classification / prerequisites:** Real C; synthetic evidence/stream faults; Clang.

### `test_call_validator.c`

- **Category:** C unit.
- **Component / original requirement:** S1 record validation.
- **Purpose, scenarios and expected behaviour:** Schema, timestamps, category and numeric/range boundaries; valid records accepted, invalid rejected.
- **Execution:** `sh tests/run_parser_tests.sh`
- **Classification / prerequisites:** Real C; synthetic records; Clang.

### `test_cli.py`

- **Category:** Subprocess acceptance.
- **Component / original requirement:** S1 command-line contract.
- **Purpose, scenarios and expected behaviour:** Exit codes, arguments, formats, counts, privacy and atomic failure handling; 137 cases per full mode. Standalone script, not unittest.
- **Execution:** `python3 tests/test_cli.py build/call_analytics build/call_analytics_faults`
- **Classification / prerequisites:** Real CLI; synthetic temporary fixtures; built normal/fault binaries.

### `test_csv_parser.c`

- **Category:** C parser/fault.
- **Component / original requirement:** S1 robust ingestion.
- **Purpose, scenarios and expected behaviour:** Quotes, BOM/CRLF, malformed/oversized rows, duplicate/missing fields, read/allocation failures and cleanup; preserve import policy.
- **Execution:** `sh tests/run_parser_tests.sh`
- **Classification / prerequisites:** Real C; synthetic streams/faults; Clang.

### `test_headers.c`

- **Category:** C public API.
- **Component / original requirement:** S1 reusable library interface.
- **Purpose, scenarios and expected behaviour:** Compile public enums and zero-initialized structures; public headers remain self-contained and usable.
- **Execution:** `sh tests/run_parser_tests.sh`
- **Classification / prerequisites:** Real C compile/run; Clang.

### `verify_full_analytics.sh`

- **Category:** Optional full-dataset acceptance.
- **Component / original requirement:** S1 complete original-data analytics.
- **Purpose, scenarios and expected behaviour:** Check original SHA, independent grouped oracle, sanitized/normal output and static compiler analysis; source stays unchanged.
- **Execution:** `sh tests/verify_full_analytics.sh`
- **Classification / prerequisites:** Real private original CSV; Clang/Python; not portable fixture CI.

### `verify_full_reports.py`

- **Category:** Optional full-dataset oracle.
- **Component / original requirement:** S1 source-to-export correctness.
- **Purpose, scenarios and expected behaviour:** Stream JSON/CSV/terminal outputs independently; compare metrics and privacy, output collision handling; fail on disagreement.
- **Execution:** `mkdir -p reports && python3 tests/verify_full_reports.py`
- **Classification / prerequisites:** Real private original CSV; built CLI; create reports/ first.

### `verify_library.py`

- **Category:** Library integration.
- **Component / original requirement:** S1 external consumer compatibility.
- **Purpose, scenarios and expected behaviour:** Inspect archive symbols and compile a client using public headers; no CLI main/test symbols; optional original data skipped if absent.
- **Execution:** `make && python3 tests/verify_library.py`
- **Classification / prerequisites:** Real compiler/archive tools; synthetic client data, optional private data.

## Review findings and boundaries

- The nested shell runners deliberately reuse prerequisites. Use `run_tests.sh` once for a release check; running every runner in succession repeats work and is not additional independent coverage.
- `test_ai_local.py` is retained backend compatibility coverage, not evidence that the current UI offers a local provider. No file was judged safe to delete in this review.
- `test_ai_pdf.py` has only a few extracted-text/association assertions. It cannot catch every clipping, font or page-layout issue; native rendering remains a separate acceptance check.
- Private full-dataset checks are optional and cannot run from a clean public checkout. Portable synthetic fixtures still exercise semantics and failure paths. Sanitizers establish no runtime errors in exercised paths, not a general memory-safety proof.
- Mocked Groq success is not a live service check. Real-provider quotas, long sessions, exhaustive accessibility and native browser saves are outside these deterministic tests.
- Oracle helpers use Python `assert` in places: run without `-O`, which can disable those checks. Benchmarks record performance, not correctness or portable speed guarantees.

## Optional original-data checks

Provide the original `data/dropped_call_records.csv` locally; do not commit it. `verify_full_analytics.sh` checks its expected fingerprint and builds the optimized inspector. Then run the reference oracle. For full reporting create `reports/` first. `run_tests.sh --sanitize --full` coordinates the full checks. `verify_library.py --sanitize` checks the sanitized archive after the sanitizer build. `audit_ai_report.py` instead accepts a compatible CSV and an already generated local AI report; it never requests a model.

C files are normally executed through their listed runner, which supplies all translation units and fault macros. The runner source contains the exact compile/link command for each binary, so a single C case can be rebuilt independently without guessing flags. Fault hooks have no standalone main. No tests were added, removed or changed by this documentation review.

### `test_analysis_performance.py`

- **Category:** evidence-validation regression; Problem Statement 1 C-to-AI boundary.
- **Purpose/scenarios:** generate thirty distinct groups and corrupt counts/UTF-8 beyond the twenty retained groups. Every group must still be rejected when invalid; bounded retention must not weaken validation.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_analysis_performance.py' -v`
- **Expected:** corrupt discarded groups raise validation errors.
- **Prerequisites/classification:** real compiled C, synthetic temporary CSV/JSON; no provider.
