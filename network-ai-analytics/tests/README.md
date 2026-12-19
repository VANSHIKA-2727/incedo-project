# Network test inventory

Run from `network-ai-analytics/`. Tests map to Problem Statement 2: collect/receive network measurements, validate and process them, compute analytics, detect anomalies and generate grounded AI reports. GO/STOP, previews, downloads and privacy are supporting workflow requirements. See the [application README](../README.md) for schemas, setup and monitoring controls.

```sh
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s tests -v
```

Current inventory: 290 methods. No Gemini key or external probes are needed. One real-counter case selects macOS `lo0`; Linux CI skips it rather than treating an unavailable interface as a successful measurement. Other OS/transport boundary cases use mocks. The optional benchmark is not a unittest or a timing gate.

## File inventory

Each entry states its expected contract. “Real” means actual local code/tools run; it does not imply real customer data or a hosted model call. Synthetic fixtures are labelled, and mocked boundaries are explicit.

### `test_preprocessing.py`

- **Category:** Unit/integration.
- **Component / original requirement:** S2 processing and validation.
- **Purpose, scenarios and expected behaviour:** Exact integer counters, irregular intervals, resets, gaps, missing/invalid fields, provenance, schema and atomic export; unknown stays missing.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_preprocessing.py' -v`
- **Classification / prerequisites:** Synthetic CSVs; real local pipeline; no network.

### `test_analytics.py`

- **Category:** Known-answer integration.
- **Component / original requirement:** S2 scoped analytics.
- **Purpose, scenarios and expected behaviour:** Independent means/sample SD/quantiles, weighted rates/loss, large totals, trends, windows, host deduplication and missing probes; exact scoped expectations.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_analytics.py' -v`
- **Classification / prerequisites:** Synthetic CSVs; real statistics/export functions.

### `test_anomaly_detection.py`

- **Category:** Known-answer integration.
- **Component / original requirement:** S2 anomaly detection.
- **Purpose, scenarios and expected behaviour:** Strict thresholds, past-only baselines, warmup, gaps, persistence/recovery, severity, twelve scenarios, scope isolation and output failures; no fabricated recovery.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_anomaly_detection.py' -v`
- **Classification / prerequisites:** Synthetic labelled scenarios; real detector; not field accuracy.

### `test_collector.py`

- **Category:** Collector/lifecycle contract.
- **Component / original requirement:** S2 counter/metric collection.
- **Purpose, scenarios and expected behaviour:** Darwin parser, psutil selection, subprocess probe bounds, timeouts/cancellation, CSV faults, worker GO/STOP and scheduling; bounded collection.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_collector.py' -v`
- **Classification / prerequisites:** Mocked OS/probe responses with real local thread/file lifecycle; no external probes.

### `test_ai_report_generator.py`

- **Category:** AI evidence/transport contract.
- **Component / original requirement:** S2 grounded AI reporting.
- **Purpose, scenarios and expected behaviour:** Exact facts/units/IDs, four anomalies exactly once, privacy, unsupported causes, malformed output, bounded retries, atomic exports and consent; reject unsupported output.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_ai_report_generator.py' -v`
- **Classification / prerequisites:** Real evidence pipeline; mocked Gemini SDK/output; no API key.

### `test_app.py`

- **Category:** Dashboard/workflow integration.
- **Component / original requirement:** S2 collect/upload/explore/report/download.
- **Purpose, scenarios and expected behaviour:** Dataset switching, cache freshness, GO/STOP, preview/download payloads, no automatic AI calls and UI gates. One real lo0 capture skips where unavailable.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_app.py' -v`
- **Classification / prerequisites:** Synthetic/mocked provider and UI plus real macOS loopback counters; local OS permission for that case.

### `test_detection_baselines.py`

- **Category:** Independent numerical regression.
- **Component / original requirement:** S2 baseline correctness after optimization.
- **Purpose, scenarios and expected behaviour:** Compare NumPy rolling mean/sample SD/z-score with Python statistics; warmup, constant data and overflow stay consistent.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_detection_baselines.py' -v`
- **Classification / prerequisites:** Synthetic numerical series; real deterministic functions.

### `benchmark_detection.py`

- **Category:** Optional benchmark.
- **Component / original requirement:** S2 detector performance.
- **Purpose, scenarios and expected behaviour:** Repeat selected row count and report median detection time including load/validation; not a CI timing threshold.
- **Execution:** `.venv/bin/python tests/benchmark_detection.py --rows 10000 --repetitions 3`
- **Classification / prerequisites:** Synthetic temporary data; no monitoring/probes/AI.

## Review findings and boundaries

- The detector suites overlap intentionally: broad scenario tests exercise event semantics; `test_detection_baselines.py` supplies an independent Python-statistics oracle for the optimized numerical kernel. Neither is a duplicate replacement for the other.
- Some UI checks assert payload presence or successful widget rendering. Stronger numerical and report-content checks live in backend suites; widget success alone does not prove a browser saved a file. Downloads still need a native browser acceptance check when browser settings change.
- The real-counter test is macOS-specific and brief. Linux counter/probe behaviour is primarily mocked, and long-running disconnect/termination behaviour is not exhaustively tested.
- Twelve labelled synthetic scenarios test configured rules; they do not estimate field precision/recall. Threshold tuning needs representative labelled captures before operational claims.
- Mocked Gemini tests verify validation and transport contracts, not model availability or perfect semantic truth. A live report can still fail closed; unsupported prose is not semantically proven safe by finite guards.
- No obsolete test file or deletion candidate was established. The optional benchmark is correctly separate from regression tests. No tests or application behaviour were changed for this documentation review.

### `test_result_reuse.py`

- **Category:** workflow/invalidation and hosted-boundary regression; Problem Statement 2.
- **Purpose/scenarios:** unchanged results reuse without recomputation, changed settings produce a fresh analysis, modified outputs are rejected and hosted collection is blocked before interface discovery.
- **Execution:** `.venv/bin/python -m unittest discover -s tests -p 'test_result_reuse.py' -v`
- **Expected:** numerically valid current results only; no overwrite collision or unauthorized live collection.
- **Prerequisites/classification:** real local synthetic pipeline; mocked environment/discovery; no model or external probe.
