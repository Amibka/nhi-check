# `nhi-check` v0.1 Architecture

Languages: **English** | [Русский](ARCHITECTURE.ru.md)

A compact, local, read-only CLI scanner for Non-Human Identities (NHIs) in GitHub organizations with deterministic risk scoring and pre-audit artifact export for **SOC 2 CC6.2**.

---

## 1. Scope and Non-Goals

### In Scope (v0.1)
- Reads `GITHUB_TOKEN` exclusively from the environment and the organization login from `--org`.
- Strictly `GET`-only requests against the official GitHub REST API (`X-GitHub-Api-Version: 2022-11-28`).
- Collects metadata only (no secrets, no SSH public key blobs):
  - active organization members (`members`);
  - approved fine-grained PATs (`personal-access-tokens`);
  - installed GitHub Apps (`installations`);
  - repository Deploy Keys across all organization repositories (`repos/{owner}/{repo}/keys`).
- Deterministic risk scoring (`0..100`) and severity levels (`CRITICAL / HIGH / MEDIUM / LOW / INFO`).
- Terminal summary and table via `rich`, plus report export (`json | csv | md`) with a UTC timestamp and sibling `.sha256` checksum file.
- Built-in `--demo` mode with mock data requiring no token and no network access.
- CI gate flag `--fail-on [info|low|medium|high|critical]` (exits with code `1` when findings meet or exceed the threshold; `2` on config/API/schema errors).

### Out of Scope (Non-Goals)
- No web UI, REST API server, database, Docker, or OAuth backend.
- No LLMs inside the scanner.
- No mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) and no automated revocation — only auditing, GitHub Settings UI links, and manual `gh api` commands where supported.

---

## 2. Data Flow and Module Layout

```mermaid
flowchart LR
    ENV["ENV: GITHUB_TOKEN"] --> CLI["cli.py"]
    DEMO["demo.py"] --> CLI
    CLI --> CLIENT["client.py\nAsync httpx (GET-only) + Link pagination\nRate-limit + 403/404 + schema guards"]
    CLIENT --> MODELS["models.py\nPydantic v2 schemas"]
    DEMO --> MODELS
    MODELS --> RULES["rules.py\nDeterministic Risk Engine"]
    RULES --> REPORTER["reporter.py\nRich Table + JSON/CSV/MD + SHA-256"]
```

| File | Responsibility |
| --- | --- |
| `src/nhi_check/__init__.py` | Package version (`0.1.0`) |
| `src/nhi_check/models.py` | Immutable Pydantic v2 API schemas and domain models (`OrgSnapshot`, `NHIFinding`, `ScanReport`) |
| `src/nhi_check/client.py` | Read-only `GitHubReadOnlyClient` (`GET` only), `Link` pagination guards, rate limits, `403/404` degradation, schema validation |
| `src/nhi_check/demo.py` | Built-in realistic mock dataset for `--demo` |
| `src/nhi_check/rules.py` | Deterministic `0..100` risk scoring, Settings URLs, and quoted manual `gh api` commands |
| `src/nhi_check/reporter.py` | `rich` terminal rendering (escaped markup, `n/a`/`never`, `overflow="fold"`), `json`/`csv`/`md` export + `.sha256` |
| `src/nhi_check/cli.py` | `typer` CLI (`--org`, `--demo`, `--format`, `--output`, `--min-severity`, `--fail-on`) |

---

## 3. Official GitHub REST API Endpoints (`2022-11-28`)

| Endpoint (`GET`) | Response Format | Nuances and Degradation |
| --- | --- | --- |
| `/orgs/{org}` | JSON object | Pre-flight check for token validity (`401` → `AuthenticationError`) and org existence (`404` → `OrganizationNotFoundError`). |
| `/orgs/{org}/members?per_page=100` | Flat array `[...]` | Logins normalized with `.lower()`. On `403`/`404` or an empty `200 OK []` list (concealed memberships), an `EndpointWarning` is recorded and `ORPHANED_OWNER` is skipped to avoid false positives. |
| `/orgs/{org}/personal-access-tokens?per_page=100` | Flat array `[...]` | Approved **fine-grained PATs**. **Not supported by fine-grained PAT auth** — requires a GitHub App token with Organization `Personal access tokens: read` (or an org-owner classic PAT with `admin:org`). On `403`/`404`, records `EndpointWarning` and continues. |
| `/orgs/{org}/installations?per_page=100` | Wrapper `{"total_count": N, "installations": [...]}` | Paginated via `Link: rel="next"`, extracted via `list_key="installations"`, and checked against `total_count` so truncated responses fail with `GitHubAPIError`. GitHub API exposes no `last_used` field, so `UNUSED_OVER_90D` is skipped for Apps. |
| `/orgs/{org}/repos?type=all&per_page=100` | Flat array `[...]` | Enumerates repositories (including `archived`). On `403`/`404`, records `EndpointWarning`. |
| `/repos/{org}/{repo}/keys?per_page=100` | Flat array `[...]` | Bounded by `asyncio.Semaphore(8)`. `added_by` is `str | null`, `last_used` is `ISO-8601 | null`. Public SSH key blob (`key`) is dropped by Pydantic (`extra="ignore"`). |

- **Strict pagination integrity:** Non-object elements in any paginated array (e.g., `/repos → [null]`) and `pydantic.ValidationError` failures are converted to `GitHubAPIError` (CLI exit code `2`), never silently dropped or exited with `0`/`1`.
- **Classic PAT API boundary:** Standard GitHub REST API provides no org-wide listing endpoint for classic PATs on Free/Team organizations (only `/orgs/{org}/credential-authorizations` for SAML SSO on GitHub Enterprise Cloud). This boundary is explicitly documented in warnings, reports, and `README.md`.

---

## 4. Zero-Secret and Security Invariants

1. **No `--token` CLI flag:** `GITHUB_TOKEN` is read only from `os.environ` and wrapped in `pydantic.SecretStr`.
2. **Isolated auth:** `_BearerAuth(httpx.Auth)` injects `Authorization: Bearer ...` only at request time; `__repr__` and `__str__` always return `"_BearerAuth(***REDACTED***)"`.
3. **Token scrubbing & cleared exception context:** `_scrub()` redacts the raw token from all API error messages and `EndpointWarning` text. Caught `httpx.HTTPError`, `Invalid JSON`, `ValidationError`, and `404` org checks raise `GitHubAPIError` **outside** the `except` block so `__context__` and `__cause__` remain `None` (no retained `httpx.Request` or headers).
4. **Redirect & pagination guards:** `httpx.AsyncClient` uses `follow_redirects=False` and explicitly rejects `3xx`. Before following `Link: rel="next"`, the client rejects malformed URLs (`httpx.InvalidURL`), URLs containing the raw token, cross-origin URLs, cyclic URLs (`seen_urls`), and pagination exceeding `max_pages=200`.
5. **Rate limits are never swallowed:** `_collect_optional` re-raises `RateLimitExceededError` before handling `403`/`404` degradation, preventing false-green CI runs under `--fail-on`.
6. **Safe CLI output and exports:** `typer.Typer(pretty_exceptions_show_locals=False)` prevents leaking locals in tracebacks; `gh api` paths use `shlex.quote`; all external strings rendered by `rich` pass through `rich.markup.escape`; CSV exports neutralize formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`); Markdown table cells escape `|` and newlines.
7. **Data minimization:** SSH public key material (`key`) is excluded from Pydantic models and discarded on parse.

---

## 5. Deterministic Risk Scoring

`build_scan_report(snapshot, now=None)` is pure and deterministic. Total score: `risk_score = min(100, sum(points))`.

| Signal Code | NHI Types | Condition | Points |
| --- | --- | --- | --- |
| `ORPHANED_OWNER` | PAT, Deploy Key | `members_available=True` with non-empty `members` and owner not active (`+45`), or Deploy Key `added_by is None` (`+30`) | `+30` / `+45` |
| `NO_EXPIRATION` | PAT, Deploy Key | PAT `token_expires_at is None` (`+30`); Deploy Keys do not expire in GitHub (`+15`) | `+15` / `+30` |
| `UNUSED_OVER_90D` | PAT, Deploy Key | `last_used` older than 90 days, or `last_used is None` with age `> 90` days | `+25` |
| `NEVER_USED` | PAT, Deploy Key | `last_used is None` with age `<= 90` days | `+10` |
| `EXCESSIVE_PERMISSIONS` | PAT, App, Deploy Key | Deploy Key `read_only=False` (`+30`); PAT/App with any `admin` or sensitive `write` (`+35` for `all`/org-level, `+25` for `selected`/`subset`) | `+25`..`+35` |
| `ORG_ADMIN_APP` | GitHub App | `repository_selection == "all"` with `admin` on `administration` / `members` / `organization_administration` | `+20` |
| `ARCHIVED_REPO_ACCESS` | Deploy Key | Key attached to an archived repository (`repo.archived == True`) | `+15` |
| `STALE_INACTIVE` | PAT, App, Deploy Key | Expired PAT (`token_expired=True`), suspended App (`suspended_at != None`), or disabled Deploy Key (`enabled=False`) — score capped at `15` (`LOW`) | `=15` |

### Severity Scale

| `risk_score` Range | `Severity` |
| --- | --- |
| `75..100` | `CRITICAL` |
| `50..74` | `HIGH` |
| `25..49` | `MEDIUM` |
| `1..24` | `LOW` |
| `0` | `INFO` |

### Sorting and Remediation
- Deterministic sort order: `(-risk_score, nhi_type.value, name.lower(), identity_id)`.
- Every finding includes a read-only `remediation_url` to GitHub Settings.
- `remediation_command` (`shlex.quote`-escaped `gh api ...`) is emitted for fine-grained PATs and Deploy Keys only. For GitHub Apps, `remediation_command` is `None` because GitHub has no `DELETE /orgs/{org}/installations/{id}` endpoint for org admins (only Settings UI or App JWT `DELETE /app/installations/{installation_id}`).

---

## 6. Pre-Audit Artifact Format (SOC 2 CC6.2)

- Supported formats: `json`, `csv`, `md` (UTF-8 with `\n`).
- Required metadata: `soc2_control = "CC6.2"`, `scanner_version`, `generated_at_utc` (ISO-8601 `Z`), `organization`, `mode` (`live` | `demo`), `members_count`, `warnings`, and full findings list.
- Writes a sibling `<report_file>.sha256` sidecar file without modifying the report afterwards:
  ```text
  <sha256_hex>  <report_filename>
  ```
  Compatible with `sha256sum -c` (Linux/macOS) and `Get-FileHash -Algorithm SHA256` (PowerShell).
