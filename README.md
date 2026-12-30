# nhi-check

Languages: **English** | [Русский](README.ru.md)

Read-only (`GET`-only), Zero-Secret CLI scanner for GitHub organization Non-Human Identities (fine-grained PATs, GitHub Apps, Deploy Keys) with deterministic risk scoring and SHA-256 pre-audit artifacts for SOC 2 CC6.2.

![nhi-check terminal output](docs/screenshot.png)

## Quickstart

Local clone:

```bash
uv sync
uv run nhi-check --demo
```

One-shot via `uvx` (without cloning):

```bash
uvx --from git+https://github.com/Amibka/nhi-check nhi-check --demo
```

## Live Scan & CI Gate

PowerShell:

```powershell
$env:GITHUB_TOKEN = "<token>"
uv run nhi-check --org <org> --format md --output audit.md --fail-on high
Remove-Item Env:GITHUB_TOKEN
```

Bash:

```bash
export GITHUB_TOKEN="<token>"
uv run nhi-check --org <org> --format json --fail-on high
unset GITHUB_TOKEN
```

CLI options: `--org/-o`, `--demo`, `--format/-f [json|csv|md]`, `--output`, `--min-severity`, `--fail-on`.

Exit codes:
- `0`: scan completed and no finding met `--fail-on` threshold (or `--fail-on` omitted).
- `1`: scan completed and at least one finding met or exceeded `--fail-on` threshold (report is still written).
- `2`: configuration error, missing `GITHUB_TOKEN`, authentication failure (`401`), missing org (`404`), or rate-limit/API error.

## Minimum Permissions

`GITHUB_TOKEN` is read exclusively from the environment (no `--token` flag).

| Endpoint (`GET`) | Fine-Grained PAT | GitHub App Token | Classic PAT |
| --- | --- | --- | --- |
| `/orgs/{org}/members` | Org `Members: read` | Org `Members: read` | `read:org` |
| `/orgs/{org}/personal-access-tokens` | **Not supported** | Org `Personal access tokens: read` | `admin:org` (org owner) |
| `/orgs/{org}/installations` | Org `Administration: read` | Org `Administration: read` | `read:org` (org owner) |
| `/orgs/{org}/repos?type=all` | Repo `Metadata: read` | Repo `Metadata: read` | `repo` (for private repos) |
| `/repos/{org}/{repo}/keys` | Repo `Administration: read` | Repo `Administration: read` | `repo` (repo admin) |

## GitHub API Boundaries & Graceful Degradation

- `GET /orgs/{org}/personal-access-tokens` is not supported by fine-grained PATs (GitHub does not expose a `Personal access tokens` permission checkbox for them). Scanning with a fine-grained PAT records a `403` in `Endpoint Warnings` and continues auditing the remaining sources.
- Classic PATs have no org-wide listing endpoint on standard GitHub REST API (only `/orgs/{org}/credential-authorizations` for SAML SSO on GitHub Enterprise Cloud).
- GitHub App installations do not expose a `last_used` timestamp in the REST API (`UNUSED_OVER_90D` is skipped for Apps) and cannot be uninstalled via `DELETE /orgs/{org}/installations/{id}` by an org admin (only via GitHub Settings UI or App JWT `DELETE /app/installations/{id}`).
- If `/orgs/{org}/members` returns `403`/`404` or an empty `200 OK []` list (concealed memberships), `ORPHANED_OWNER` checks are automatically skipped to avoid false positives.
- HTTP redirects (`3xx`) and cross-origin `Link` pagination URLs are rejected; `Authorization` headers are never logged or attached to raised exceptions.
- CSV exports neutralize formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

## SOC 2 CC6.2 Artifact Verification

Each `--format json|csv|md` export writes a sibling `<filename>.sha256` file (`<sha256>  <filename>`) without modifying the report afterwards.

PowerShell:

```powershell
Get-FileHash audit.md -Algorithm SHA256
Get-Content audit.md.sha256
```

Linux / macOS:

```bash
sha256sum -c audit.md.sha256
```

## Development

```bash
uv run pytest -v
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run bandit -c pyproject.toml -r src
```

See [ARCHITECTURE.md](ARCHITECTURE.md) ([Русский](ARCHITECTURE.ru.md)) for module design, API schemas, and scoring weights.

## License

[MIT](LICENSE)
