# Unified suite

The homepage routes three independent Streamlit apps through one HTTP/WebSocket gateway. Each retains its own virtual environment, working directory and session state. This avoids collisions between their `backend`/`ai` modules and conflicting dependency pins. Standalone launch commands remain available in the [parent README](../README.md).

## Run

Set up the three project environments first. From the repository root:

```sh
make -C telecom-call-analytics
network-ai-analytics/.venv/bin/python -m pip install -r suite/requirements.txt
network-ai-analytics/.venv/bin/python -m suite.launch
```

Open **http://127.0.0.1:8620**. Use `--port 8621` if the gateway port is occupied. Module ports 8631–8633 must be free; the launcher refuses occupied ports and never kills an existing application. It builds nothing during navigation and starts no analytics, scans or AI requests automatically.

Home opens Telecom, Network or DevSecOps. Use each module's existing upload/analysis/report workflow. Switching modules hides the frame without destroying its session. Stop monitoring before closing/reloading the tab or stopping the launcher. Ctrl+C stops only the processes owned by that launcher. Logs are stored in the private temporary directory printed at startup.

The launcher uses each project's `.venv/bin/python`; optional interpreter overrides are `SUITE_TELECOM_PYTHON`, `SUITE_NETWORK_PYTHON` and `SUITE_DEVSECOPS_PYTHON`. Do not combine their dependencies into one environment.

## Verify

```sh
network-ai-analytics/.venv/bin/python -m unittest discover -s suite/tests -v
# With the suite running on its default localhost port:
network-ai-analytics/.venv/bin/python suite/verify_local.py
```

The second command uploads a synthetic CSV, runs real C analytics, checks CSV/PDF delivery and rejects a Telecom upload session at Network's endpoint. Neither command requests a model. See [test details](tests/README.md) and run each project's regression suite as documented in the parent README. Protocol tests do not prove native browser rendering or save-to-disk behaviour.

## Access and limits

Default access is loopback-only. External binding requires `SUITE_HOSTED=1` and an exact HTTPS `SUITE_PUBLIC_ORIGIN`. Generic hosted launches default to private access using `SUITE_AUTH_USER` and a `SUITE_AUTH_PASSWORD` of at least 20 characters. The Render entrypoint and Blueprint select `SUITE_PUBLIC_ACCESS=1` for a submission demo without a login; set it to `0` to restore private access. A separately configured TLS ingress is required; these settings alone do not deploy the app. Keep module ports private and place keys in deployment secrets, never source files.

Hosted mode disables Network live collection/probes and DevSecOps local paths, local CI discovery and Docker actions. CSV/ZIP workflows remain supported. A cloud server cannot inspect the browser user's laptop. The public demo is intended for small demonstration inputs, without multi-tenant isolation or durable job recovery. All visitors share the active module and configured provider quotas; opening another module can interrupt another visitor. Saved DevSecOps investigation browsing is disabled in public mode. Upload/scan/resource bounds and provider quotas still apply. No private data or reports are cached globally.

Hosted mode runs one module process at a time to fit the Free service memory budget. Download results before switching: switching resets the previous workspace. Local mode retains its existing three-process sessions. Background WebSocket reconnects cannot activate or replace a hosted workspace.

## Loading performance

Bundled Streamlit JavaScript and CSS with content hashes share one cache URL across modules. Only trusted library assets are cached; application pages, uploads and report responses remain `no-store`. Network numerical/charting libraries load when used, and DevSecOps loads its agent/provider stack on the AI page. Docker precompiles trusted project source during the build. These reduce startup work and repeated downloads; they do not remove Render Free cold starts or the one-active-module memory limit.
