# Intentionally insecure, scan-only fixtures

**Never execute, import, install, build or deploy these fixtures.** They are separate from the safe Task API and outside its Docker context. Everything is synthetic; no real credential is present.

| File | Intentional issue | Expected future check category |
|---|---|---|
| `insecure_query.py` | SQL assembled by string concatenation of an untrusted argument | Semgrep SQL-injection/code-pattern review |
| `requirements.txt` | `requests==2.31.0`, a documented affected dependency | Trivy dependency vulnerability review |
| `synthetic-secret.txt` | Clearly fake project-specific test token | Gitleaks explicit test rule |
| `Dockerfile` | Root runtime and no health check | Trivy container configuration review |

Requests versions before 2.32.4 are affected by [GHSA-9hjg-9r4m-mvj7 / CVE-2024-47081](https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7), a `.netrc` credential-disclosure issue. The fixture records an affected version only; it is not installed, imported or exploited. This advisory lookup is documentation, not a scanner result.

The synthetic credential is deliberately unsuitable as a live provider credential. Phase 2 should use a dedicated Gitleaks test rule rather than pretending every default ruleset detects it. The planned rule pattern is:

```toml
[[rules]]
id = "devsecops-synthetic-token"
description = "Synthetic demonstration token only"
regex = '''DEVSECOPS_TEST_ONLY_[0-9A-F]{32}'''
keywords = ["DEVSECOPS_TEST_ONLY_"]
```

This is a documented test pattern, not an active scanner integration. Actual rules, exit codes, database availability and detection coverage must be exercised in Phase 2. The initial Phase 1 documentation did not claim scanner execution. Phase 2 has now executed the checks listed below. Some configuration findings depend on a scanner's selected checks. The static project inspector skips files named as secrets and does not substitute for secret scanning.


## Actual Phase 2 verification

Semgrep 1.189.0 detected `python-sql-string-concat` in `insecure_query.py`, line 3. Trivy 0.77.0 reported requests 2.31.0 advisories CVE-2024-35195 (fixed 2.32.0), CVE-2024-47081 (fixed 2.32.4), and CVE-2026-25645 (fixed 2.33.0), all with scanner severity MEDIUM in this database snapshot. These are scanner-reported affected-version matches, not exploit verification.

Trivy reported `DS-0002` (root user, HIGH, Dockerfile line 3) and `DS-0026` (missing health check, LOW, no line available). Gitleaks 8.30.1 detected `devsecops-synthetic-token` in `synthetic-secret.txt`, line 2. Its value is omitted from normalized output and severity is unknown, because Gitleaks did not supply one.

The small active test rules now live in `scanners/rules/`; Gitleaks retains its default rules as well as the explicit synthetic rule. Future results can change with scanner or vulnerability database updates. All fixture files remain scan-only and were never executed, installed or built.
