# Controlled Task API

This is the local demonstration application for the DevSecOps mini-project. It uses Flask 3.1.3 and Python's built-in SQLite module. Use fictional task titles and descriptions only. No authentication or public deployment is provided.

From the repository root, use the existing project environment:

```sh
.venv/bin/python -m pip install -r demo_app/requirements.txt
.venv/bin/python demo_app/app.py
```

The default address is **http://127.0.0.1:5000**. Debug mode and the reloader are off. Stop the server with Ctrl+C. This is Flask's local development server, not a production deployment configuration.

## Endpoints

| Method/path | Result |
|---|---|
| `GET /health` | 200 if configuration and the SQLite tasks table are usable; otherwise 503 |
| `GET /tasks` | JSON task list; default/maximum page size 100; optional `limit` and nonnegative `offset` |
| `POST /tasks` | JSON `title` and optional `description`; returns 201, new ID and Location header |
| `GET /tasks/<id>` | Task JSON, or 404 |

```sh
curl -i http://127.0.0.1:5000/health
curl -i -X POST http://127.0.0.1:5000/tasks \
  -H 'Content-Type: application/json' \
  -d '{"title":"Synthetic demonstration task","description":"Fictional data only"}'
curl http://127.0.0.1:5000/tasks
curl http://127.0.0.1:5000/tasks/1
```

The title must be a nonblank string of at most 200 characters; description is at most 2,000 characters. Unknown JSON keys, NUL characters and invalid JSON objects are rejected. The request-body limit is 16 KiB. Queries use bound SQL parameters. Errors return fixed JSON messages rather than stack traces or database paths. There are no real credentials or sample records seeded automatically.

## Configuration and observable scenarios

| Variable | Default | Meaning |
|---|---|---|
| `DEMO_SCENARIO` | `healthy` | `healthy` or `missing-config`; other values fail startup |
| `APP_SERVICE_NAME` | `task-demo` | Required nonblank operational label; explicitly empty is unhealthy |
| `TASK_DATABASE` | `demo_app/instance/tasks.sqlite3` | SQLite file; parent created locally at startup |
| `TASK_HOST` | `127.0.0.1` | All-interface `0.0.0.0` binding is explicit and intended only inside a future approved container |

Environment settings are read at application startup. `.env` files are not loaded automatically. The database directory is Git-ignored and persists local synthetic tasks between normal starts. Tests use temporary databases and close connections during request teardown.

Scenario A:

```sh
DEMO_SCENARIO=healthy .venv/bin/python demo_app/app.py
```

Scenario B, after stopping Scenario A:

```sh
DEMO_SCENARIO=missing-config .venv/bin/python demo_app/app.py
```

Scenario B deliberately removes the required operational label. Startup logs `configuration_error required=APP_SERVICE_NAME`, and `/health` actually returns 503 with `configuration: false`. The database still initializes, allowing the report to distinguish a configuration failure from a database failure. Task routes return 503 while the app is unready. Set `DEMO_SCENARIO=healthy` and restart to recover.

Timestamped standard-library logs cover startup, configuration, database initialization, health results, task IDs and fixed application error categories. Request bodies, environment values, stack traces and database paths are not logged. The default Werkzeug request logger is limited to errors so routine URL/query strings are not recorded.

## Container definition — not deployed in Phase 1

`Dockerfile` uses the official multi-architecture `python:3.14-slim` image and non-root UID/GID 10001. It installs only this app's safe requirements, copies only `app.py`, stores SQLite data in its writable instance directory and defines `/health` as its health check. Port 5000 is the container port.

For a future approved build, the context must be **`demo_app/`**, not the repository root. `.dockerignore` is an explicit allowlist; local databases, `.env` files, tests, project code and insecure fixtures are excluded. The build itself has not been tested, and no image was pulled, built or run in Phase 1. Resolve a concrete image digest during deployment verification rather than treating a mutable tag as a permanent artifact.

Phase 3 will cover container deployment, loopback-only port publication, container resource evidence and deployment verification. No Docker Compose or CI/CD pipeline has been introduced here.


Phase 3 update: this Dockerfile was successfully built as a native ARM64 image and deployed in two authorized, resource-limited loopback-only containers. Healthy/unhealthy behavior, metrics and logs were verified, then both containers were removed. Trivy found image vulnerabilities; the CI gate blocks them rather than treating a working demo as a secure image. See the root README for lifecycle commands, actual findings, monitoring and policy details. No production deployment is claimed.
