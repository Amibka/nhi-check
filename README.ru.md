# nhi-check

Языки: [English](README.md) | **Русский**

Read-only (строго `GET`), Zero-Secret CLI-сканер нечеловеческих идентичностей (fine-grained PAT, GitHub Apps, Deploy Keys) в GitHub-организациях с детерминированным скорингом рисков и SHA-256 пред-аудиторскими артефактами для SOC 2 CC6.2.

![nhi-check terminal output](docs/screenshot.jpg)

## Быстрый старт

Локальный клон:

```bash
uv sync
uv run nhi-check --demo
```

Разовый запуск через `uvx` (без клонирования):

```bash
uvx --from git+https://github.com/Amibka/nhi-check nhi-check --demo
```

## Живой скан и CI-гейт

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

Флаги CLI: `--org/-o`, `--demo`, `--format/-f [json|csv|md]`, `--output`, `--min-severity`, `--fail-on`.

Коды выхода:
- `0`: скан завершён, ни одна находка не достигла порога `--fail-on` (или `--fail-on` не задан).
- `1`: скан завершён, как минимум одна находка достигла или превысила порог `--fail-on` (отчёт при этом сохраняется).
- `2`: ошибка конфигурации, отсутствует `GITHUB_TOKEN`, ошибка аутентификации (`401`), организация не найдена (`404`), превышение rate limit, ошибка API или невалидная схема ответа.

## Минимальные права

`GITHUB_TOKEN` читается исключительно из переменной окружения (флага `--token` нет).

| Эндпоинт (`GET`) | Fine-Grained PAT | GitHub App Token | Classic PAT |
| --- | --- | --- | --- |
| `/orgs/{org}/members` | Org `Members: read` | Org `Members: read` | `read:org` |
| `/orgs/{org}/personal-access-tokens` | **Не поддерживается** | Org `Personal access tokens: read` | `admin:org` (владелец орги) |
| `/orgs/{org}/installations` | Org `Administration: read` | Org `Administration: read` | `read:org` (владелец орги) |
| `/orgs/{org}/repos?type=all` | Repo `Metadata: read` | Repo `Metadata: read` | `repo` (для приватных репо) |
| `/repos/{org}/{repo}/keys` | Repo `Administration: read` | Repo `Administration: read` | `repo` (админ репо) |

## Границы GitHub API и отказоустойчивость

- `GET /orgs/{org}/personal-access-tokens` не поддерживается при аутентификации через fine-grained PAT (в настройках fine-grained PAT нет такого разрешения). При запуске с fine-grained PAT в `Endpoint Warnings` записывается `403`, а скан продолжает работу по остальным источникам.
- Classic PAT не имеют общего эндпоинта листинга в стандартном GitHub REST API (только `/orgs/{org}/credential-authorizations` для SAML SSO в GitHub Enterprise Cloud).
- Установки GitHub App не отдают `last_used` в REST API (`UNUSED_OVER_90D` для Apps не применяется) и не могут быть удалены админом организации через `DELETE /orgs/{org}/installations/{id}` (только через GitHub Settings UI либо через App JWT `DELETE /app/installations/{installation_id}`).
- Если `/orgs/{org}/members` возвращает `403`/`404` или пустой список `200 OK []` (скрытое членство), проверка `ORPHANED_OWNER` автоматически пропускается, чтобы избежать ложных срабатываний.
- Не-объектные элементы в ответах, несоответствие `total_count` у GitHub Apps и ошибки `ValidationError` завершают скан с кодом `2` (не маскируются под успешный код `0`).
- HTTP-редиректы (`3xx`), cross-origin и циклические `Link`-ссылки, битые URL и ссылки с отражённым токеном отклоняются; превышение `max_pages=200` завершает скан с ошибкой.
- `Authorization` и сырой токен вырезаются из ошибок/предупреждений и никогда не остаются в `__context__`.
- Экспорт CSV нейтрализует formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`), Markdown экранирует `|` и переводы строк, Rich-вывод экранирует разметку.

## Верификация артефакта SOC 2 CC6.2 (SHA-256)

Каждый экспорт `--format json|csv|md` создаёт рядом файл `<filename>.sha256` (`<sha256>  <filename>`) без изменения самого отчёта.

PowerShell:

```powershell
Get-FileHash audit.md -Algorithm SHA256
Get-Content audit.md.sha256
```

Linux / macOS:

```bash
sha256sum -c audit.md.sha256
```

## Разработка

```bash
uv run pytest -v
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run bandit -c pyproject.toml -r src
```

Описание модулей, схем API и весов скоринга: [ARCHITECTURE.ru.md](ARCHITECTURE.ru.md) ([English](ARCHITECTURE.md)).

## Лицензия

[MIT](LICENSE)
