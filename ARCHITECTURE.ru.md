# Архитектура `nhi-check` v0.1

Языки: [English](ARCHITECTURE.md) | **Русский**

Компактный локальный read-only CLI-сканер нечеловеческих идентичностей (Non-Human Identities, NHI) для GitHub-организаций с детерминированным скорингом рисков и экспортом пред-аудиторских артефактов под **SOC 2 CC6.2**.

---

## 1. Цели и жёсткие ограничения (Non-Goals)

### В скоупе v0.1
- Чтение `GITHUB_TOKEN` исключительно из переменной окружения и имени организации из `--org`.
- Строго `GET`-запросы к официальному GitHub REST API (`X-GitHub-Api-Version: 2022-11-28`).
- Сбор только метаданных (без секретов и без публичных блобов SSH-ключей):
  - активные участники организации (`members`);
  - одобренные fine-grained PAT (`personal-access-tokens`);
  - установленные GitHub Apps (`installations`);
  - Deploy Keys по всем репозиториям организации (`repos/{owner}/{repo}/keys`).
- Детерминированный скоринг рисков `0..100` и уровни критичности `CRITICAL / HIGH / MEDIUM / LOW / INFO`.
- Сводная таблица в терминале через `rich` и экспорт отчётов (`json | csv | md`) с UTC-таймстампом и sidecar-файлом `.sha256`.
- Встроенный режим `--demo` с моковыми данными без токена и без сетевых вызовов.
- CI-гейт `--fail-on [info|low|medium|high|critical]` (код выхода `1`, если есть находки `>=` порога; `2` при ошибках конфигурации, API или схемы).

### Вне скоупа v0.1 (строго запрещено)
- Веб-интерфейс, REST API сервер, база данных, Docker, OAuth-бэкенд.
- Любые LLM внутри сканера.
- Любые мутирующие HTTP-методы (`POST`, `PUT`, `PATCH`, `DELETE`) и автоотзыв — только аудит, ссылки в GitHub UI и текстовые команды `gh api` там, где они поддерживаются API.

---

## 2. Поток данных и модульная архитектура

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

| Файл | Назначение |
| --- | --- |
| `src/nhi_check/__init__.py` | Версия пакета (`0.1.0`) |
| `src/nhi_check/models.py` | Неизменяемые Pydantic v2 схемы API и доменные модели (`OrgSnapshot`, `NHIFinding`, `ScanReport`) |
| `src/nhi_check/client.py` | Read-only `GitHubReadOnlyClient` (`GET` only), защита пагинации `Link`, rate limits, деградация `403/404`, валидация схем |
| `src/nhi_check/demo.py` | Встроенные реалистичные мок-ответы API для `--demo` |
| `src/nhi_check/rules.py` | Детерминированный скоринг `0..100`, ссылки и экранированные ручные `gh api` команды |
| `src/nhi_check/reporter.py` | Вывод таблицы через `rich` (экранирование разметки, `n/a`/`never`, `overflow="fold"`), экспорт `json`/`csv`/`md` + `.sha256` |
| `src/nhi_check/cli.py` | `typer` CLI (`--org`, `--demo`, `--format`, `--output`, `--min-severity`, `--fail-on`) |

---

## 3. Официальные ручки GitHub REST API (`2022-11-28`)

| Эндпоинт (`GET`) | Формат ответа | Нюансы и деградация |
| --- | --- | --- |
| `/orgs/{org}` | JSON-объект | Предварительная проверка валидности токена (`401` → `AuthenticationError`) и существования организации (`404` → `OrganizationNotFoundError`). |
| `/orgs/{org}/members?per_page=100` | Плоский массив `[...]` | Логины приводятся к `.lower()`. При `403`/`404` или пустом `200 OK []` (скрытое членство) пишется `EndpointWarning`, а правило `ORPHANED_OWNER` пропускается, чтобы избежать ложных «сирот». |
| `/orgs/{org}/personal-access-tokens?per_page=100` | Плоский массив `[...]` | Одобренные **fine-grained PAT**. **Не поддерживается при аутентификации fine-grained PAT** — требуется токен GitHub App с правом организации `Personal access tokens: read` (либо classic PAT владельца организации с `admin:org`). При `403`/`404` пишется `EndpointWarning`. |
| `/orgs/{org}/installations?per_page=100` | Обёртка `{"total_count": N, "installations": [...]}` | Пагинация по `Link: rel="next"`, извлечение по `list_key="installations"` и сверка с `total_count` (неполный ответ завершается `GitHubAPIError`). Поля `last_used` в API нет, поэтому `UNUSED_OVER_90D` к GitHub Apps не применяется. |
| `/orgs/{org}/repos?type=all&per_page=100` | Плоский массив `[...]` | Источник списка репозиториев (включая `archived`). При `403`/`404` пишется `EndpointWarning`. |
| `/repos/{org}/{repo}/keys?per_page=100` | Плоский массив `[...]` | Обход ограничен `asyncio.Semaphore(8)`. Поле `added_by` — строка логина или `null`. Поле `last_used` — ISO-8601 или `null`. Публичный SSH-блоб `key` отбрасывается на уровне Pydantic (`extra="ignore"`). |

- **Строгая целостность пагинации:** не-объектные элементы в ответе (например, `/repos → [null]`) и ошибки `pydantic.ValidationError` оборачиваются в `GitHubAPIError` (код выхода CLI `2`), без молчаливого отбрасывания или ложного кода `0`/`1`.
- **Граница API по Classic PATs:** стандартный GitHub REST API не предоставляет эндпоинт для получения списка classic PAT участников на бесплатных и Team-организациях (только `/orgs/{org}/credential-authorizations` для SAML SSO в GitHub Enterprise Cloud). Это ограничение явно фиксируется в предупреждениях, отчётах и `README.md`.

---

## 4. Zero-Secret и безопасность

1. **Нет флага `--token`:** токен читается исключительно из `os.environ["GITHUB_TOKEN"]` и сразу оборачивается в `pydantic.SecretStr`.
2. **Изолированная авторизация:** `_BearerAuth(httpx.Auth)` подставляет `Authorization: Bearer ...` только в момент отправки запроса; `__repr__` и `__str__` всегда возвращают `"_BearerAuth(***REDACTED***)"`.
3. **Скраббинг токена и очистка контекста:** `_scrub()` вырезает сырой токен из любых сообщений об ошибках и `EndpointWarning`. При перехвате `httpx.HTTPError`, некорректного JSON, `ValidationError` и `404` на `/orgs/{org}` исключение `GitHubAPIError` выбрасывается **вне** блока `except`, поэтому `__context__` и `__cause__` всегда `None`.
4. **Защита от редиректов и атак на пагинацию:** `httpx.AsyncClient` создан с `follow_redirects=False` и явно отклоняет `3xx`. Перед переходом по `Link: rel="next"` отклоняются битые URL (`httpx.InvalidURL`), URL с отражённым токеном, cross-origin ссылки, циклы (`seen_urls`) и превышение `max_pages=200`.
5. **Rate limits не глушатся:** `_collect_optional` перебрасывает `RateLimitExceededError` до обработки `403`/`404`, чтобы CI с `--fail-on` не получал ложный код `0`.
6. **Безопасный вывод и экспорт:** `typer.Typer(pretty_exceptions_show_locals=False)` отключает дамп локальных переменных; пути в `gh api` экранируются через `shlex.quote`; все внешние строки в `rich` проходят через `rich.markup.escape`; CSV нейтрализует formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`); ячейки Markdown экранируют `|` и переводы строк.
7. **Минимизация данных:** публичный материал SSH-ключей (`key`) не включается в модели Pydantic и отбрасывается при парсинге.

---

## 5. Детерминированный скоринг рисков

Базовая функция `build_scan_report(snapshot, now=None)` — чистая и детерминированная. Итоговый балл: `risk_score = min(100, sum(points))`.

| Код сигнала | Типы NHI | Условие | Баллы |
| --- | --- | --- | --- |
| `ORPHANED_OWNER` | PAT, Deploy Key | `members_available=True` при непустом `members` и владелец не активен (`+45`), либо у Deploy Key `added_by is None` (`+30`) | `+30` / `+45` |
| `NO_EXPIRATION` | PAT, Deploy Key | У PAT `token_expires_at is None` (`+30`); у Deploy Key нет срока жизни в GitHub (`+15`) | `+15` / `+30` |
| `UNUSED_OVER_90D` | PAT, Deploy Key | `last_used` старше 90 дней, либо `last_used is None` при возрасте `> 90` дней | `+25` |
| `NEVER_USED` | PAT, Deploy Key | `last_used is None` при возрасте `<= 90` дней | `+10` |
| `EXCESSIVE_PERMISSIONS` | PAT, App, Deploy Key | Deploy Key с `read_only=False` (`+30`); PAT/App с любым `admin` или чувствительным `write` (`+35` при `all`/org-уровне, `+25` при `selected`/`subset`) | `+25`..`+35` |
| `ORG_ADMIN_APP` | GitHub App | При `repository_selection == "all"` и правах `admin` на `administration` / `members` / `organization_administration` | `+20` |
| `ARCHIVED_REPO_ACCESS` | Deploy Key | Ключ привязан к архивному репозиторию (`repo.archived == True`) | `+15` |
| `STALE_INACTIVE` | PAT, App, Deploy Key | Истёкший PAT (`token_expired=True`), приостановленный App (`suspended_at != None`) или отключённый Deploy Key (`enabled=False`) — скор фиксируется на `15` (`LOW`) | `=15` |

### Шкала критичности

| Диапазон `risk_score` | Уровень `Severity` |
| --- | --- |
| `75..100` | `CRITICAL` |
| `50..74` | `HIGH` |
| `25..49` | `MEDIUM` |
| `1..24` | `LOW` |
| `0` | `INFO` |

### Сортировка и рекомендации
- Стабильная сортировка находок: `(-risk_score, nhi_type.value, name.lower(), identity_id)`.
- Для каждой находки формируется read-only `remediation_url` в настройки GitHub Org/Repo.
- Текстовая команда `remediation_command` (`gh api ...` с `shlex.quote`) генерируется только для fine-grained PAT и Deploy Keys. Для GitHub Apps значение `remediation_command` равно `None`, так как в GitHub REST API нет `DELETE /orgs/{org}/installations/{id}` для админа организации (только Settings UI либо App JWT `DELETE /app/installations/{installation_id}`).

---

## 6. Формат пред-аудиторских артефактов (SOC 2 CC6.2)

- Поддерживаемые форматы: `json`, `csv`, `md` (строго UTF-8 с `\n`).
- Обязательные метаданные отчёта: `soc2_control = "CC6.2"`, `scanner_version`, `generated_at_utc` (ISO-8601 `Z`), `organization`, `mode` (`live` | `demo`), `members_count`, `warnings` и полный список находок.
- Рядом с файлом отчёта создаётся sidecar-файл `<report_file>.sha256` без изменения самого отчёта:
  ```text
  <sha256_hex>  <report_filename>
  ```
  Совместим с `sha256sum -c` (Linux/macOS) и сверкой через `Get-FileHash -Algorithm SHA256` (PowerShell).
