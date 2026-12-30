"""Read-only Zero-Secret async GitHub REST API client."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Generator, Mapping
from datetime import UTC, datetime
from typing import Any, Self

import httpx
from pydantic import BaseModel, SecretStr, ValidationError

from nhi_check import __version__
from nhi_check.models import (
    AppInstallation,
    DeployKey,
    EndpointWarning,
    FineGrainedPAT,
    GitHubRepo,
    GitHubUser,
    OrgSnapshot,
    RepoDeployKey,
)

GITHUB_API_VERSION = "2022-11-28"
DEFAULT_BASE_URL = "https://api.github.com"
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
_MAX_RATE_LIMIT_RETRIES = 2
_DEPLOY_KEY_CONCURRENCY = 8


class GitHubAPIError(Exception):
    """Sanitized API error that never attaches raw request objects or headers."""

    def __init__(self, status_code: int | None, endpoint: str, detail: str) -> None:
        self.status_code = status_code
        self.endpoint = endpoint
        self.detail = detail
        status_label = f"HTTP {status_code}" if status_code is not None else "Network/API error"
        super().__init__(f"{status_label} on {endpoint}: {detail}")


class AuthenticationError(GitHubAPIError):
    """Raised when GITHUB_TOKEN is invalid or expired (401)."""


class OrganizationNotFoundError(GitHubAPIError):
    """Raised when the target organization does not exist (404 on /orgs/{org})."""


class RateLimitExceededError(GitHubAPIError):
    """Raised when rate-limit reset exceeds allowed wait time or retries are exhausted."""


class _BearerAuth(httpx.Auth):
    """Injects Authorization header without exposing secret in repr/str."""

    def __init__(self, secret: SecretStr) -> None:
        self._secret = secret

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = f"Bearer {self._secret.get_secret_value()}"
        yield request

    def __repr__(self) -> str:
        return "_BearerAuth(***REDACTED***)"

    __str__ = __repr__


def _extract_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    match = _LINK_NEXT_RE.search(link_header)
    return match.group(1) if match else None


def _response_message(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return response.reason_phrase or "Unexpected error"
    if isinstance(payload, dict):
        msg = payload.get("message")
        if isinstance(msg, str):
            return msg
    return response.reason_phrase or "Unexpected error"


def _rate_limit_wait(response: httpx.Response) -> float | None:
    retry_after = response.headers.get("Retry-After")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            pass
    reset_at = response.headers.get("X-RateLimit-Reset")
    if reset_at:
        try:
            wait = float(reset_at) - datetime.now(UTC).timestamp()
            return max(0.0, wait)
        except ValueError:
            pass
    return None


class GitHubReadOnlyClient:
    """Strictly GET-only async client for GitHub organization NHI metadata."""

    def __init__(
        self,
        token: SecretStr,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 20.0,
        max_rate_limit_sleep: float = 60.0,
        max_pages: int = 200,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._token = token
        self._base_url = httpx.URL(base_url)
        self._max_rate_limit_sleep = max_rate_limit_sleep
        self._max_pages = max_pages
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            auth=_BearerAuth(token),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
                "User-Agent": f"nhi-check/{__version__}",
            },
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    def __repr__(self) -> str:
        return f"GitHubReadOnlyClient(base_url={str(self._base_url)!r}, auth=***REDACTED***)"

    __str__ = __repr__

    async def __aenter__(self) -> Self:
        await self._client.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        await self._client.__aexit__(exc_type, exc, None)

    async def aclose(self) -> None:
        await self._client.aclose()

    def _scrub(self, text: str) -> str:
        raw = self._token.get_secret_value()
        return text.replace(raw, "***REDACTED***") if raw else text

    def _validate_item[T: BaseModel](
        self, model_cls: type[T], item: dict[str, Any], endpoint: str
    ) -> T:
        err_detail: str | None = None
        try:
            return model_cls.model_validate(item)
        except ValidationError as exc:
            err_detail = self._scrub(str(exc))
        raise GitHubAPIError(
            None, endpoint, f"Invalid response schema for {model_cls.__name__}: {err_detail}"
        )

    def _validate_same_origin(self, target_url: str, endpoint: str) -> str:
        raw = self._token.get_secret_value()
        if raw and raw in target_url:
            raise GitHubAPIError(None, endpoint, "Refusing pagination link containing credentials")
        invalid_url = False
        parsed: httpx.URL | None = None
        try:
            parsed = httpx.URL(target_url)
        except httpx.InvalidURL:
            invalid_url = True
        if invalid_url or parsed is None:
            raise GitHubAPIError(None, endpoint, "Invalid pagination link URL")
        if not parsed.is_absolute_url:
            return target_url
        if (
            parsed.scheme != self._base_url.scheme
            or parsed.host != self._base_url.host
            or parsed.port != self._base_url.port
        ):
            raise GitHubAPIError(None, endpoint, "Refusing cross-origin pagination link")
        return target_url

    async def _request_json(
        self,
        url_or_path: str,
        *,
        endpoint: str,
        params: Mapping[str, str | int] | None = None,
    ) -> tuple[Any, httpx.Headers]:
        for attempt in range(_MAX_RATE_LIMIT_RETRIES + 1):
            err_name: str | None = None
            try:
                response = await self._client.get(url_or_path, params=params)
            except httpx.HTTPError as exc:
                err_name = type(exc).__name__
            if err_name is not None:
                raise GitHubAPIError(None, endpoint, f"Request failed: {err_name}")

            message = self._scrub(_response_message(response))
            if response.status_code == 401:
                raise AuthenticationError(401, endpoint, message)

            is_rate_limit = response.status_code == 429 or (
                response.status_code == 403
                and (
                    response.headers.get("X-RateLimit-Remaining") == "0"
                    or "rate limit" in message.lower()
                )
            )
            if is_rate_limit:
                wait = _rate_limit_wait(response)
                if (
                    wait is not None
                    and wait <= self._max_rate_limit_sleep
                    and attempt < _MAX_RATE_LIMIT_RETRIES
                ):
                    await asyncio.sleep(wait)
                    continue
                detail = f"{message} (retry after {int(wait)}s)" if wait is not None else message
                raise RateLimitExceededError(response.status_code, endpoint, detail)

            if 300 <= response.status_code < 400:
                raise GitHubAPIError(
                    response.status_code,
                    endpoint,
                    "Unexpected redirect response (redirects disabled)",
                )

            if response.status_code >= 400:
                raise GitHubAPIError(response.status_code, endpoint, message)

            invalid_json = False
            try:
                payload = response.json()
            except ValueError:
                invalid_json = True
            if invalid_json:
                raise GitHubAPIError(response.status_code, endpoint, "Invalid JSON body")
            return payload, response.headers

        raise RateLimitExceededError(429, endpoint, "Rate limit retry budget exhausted")

    async def _get_paginated(
        self,
        path: str,
        *,
        params: Mapping[str, str | int] | None = None,
        list_key: str | None = None,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        next_url: str | None = path
        current_params: Mapping[str, str | int] | None = {"per_page": 100, **(params or {})}
        seen_urls: set[str] = set()
        pages = 0
        expected_total: int | None = None

        while next_url is not None:
            target = httpx.URL(next_url)
            if current_params:
                target = target.copy_merge_params(current_params)
            canonical = str(self._base_url.join(target))
            if canonical in seen_urls:
                raise GitHubAPIError(None, path, "Cyclic pagination link detected")
            if pages >= self._max_pages:
                raise GitHubAPIError(
                    None, path, f"Pagination exceeded max_pages limit ({self._max_pages})"
                )
            seen_urls.add(canonical)
            pages += 1

            payload, headers = await self._request_json(
                next_url, endpoint=path, params=current_params
            )
            current_params = None
            if list_key and isinstance(payload, dict):
                total = payload.get("total_count")
                if isinstance(total, int) and not isinstance(total, bool):
                    expected_total = total
                raw_list = payload.get(list_key)
            else:
                raw_list = payload
            if not isinstance(raw_list, list):
                raise GitHubAPIError(None, path, "Unexpected paginated response schema")
            if any(not isinstance(entry, dict) for entry in raw_list):
                raise GitHubAPIError(None, path, "Unexpected non-object item in paginated response")
            items.extend(raw_list)

            candidate = _extract_next_link(headers.get("Link"))
            next_url = self._validate_same_origin(candidate, path) if candidate else None

        if expected_total is not None and len(items) < expected_total:
            raise GitHubAPIError(
                None,
                path,
                f"Incomplete paginated response: expected {expected_total} items, got {len(items)}",
            )

        return items

    async def collect_org_snapshot(self, org: str) -> OrgSnapshot:
        """Collect metadata for members, fine-grained PATs, GitHub Apps, and Deploy Keys."""
        org_path = f"/orgs/{org}"
        await self._safe_org_check(org_path)

        warnings: list[EndpointWarning] = []
        members, members_available = await self._collect_optional(
            f"/orgs/{org}/members",
            "Requires 'Members: read' permission",
            warnings,
        )
        if members_available and not members:
            warnings.append(
                EndpointWarning(
                    endpoint=f"/orgs/{org}/members",
                    status_code=200,
                    message=(
                        "Empty members list returned (members may be concealed); "
                        "ORPHANED_OWNER checks skipped."
                    ),
                )
            )
        raw_pats, _ = await self._collect_optional(
            f"/orgs/{org}/personal-access-tokens",
            (
                "Not supported by fine-grained PATs; requires a GitHub App token with "
                "Organization 'Personal access tokens: read' "
                "(or org-owner classic PAT with 'admin:org')"
            ),
            warnings,
        )
        raw_installs, _ = await self._collect_optional(
            f"/orgs/{org}/installations",
            "Requires org owner or 'Administration: read' permission",
            warnings,
            list_key="installations",
        )
        raw_repos, _ = await self._collect_optional(
            f"/orgs/{org}/repos",
            "Requires 'Metadata: read' permission to enumerate repositories",
            warnings,
            params={"type": "all"},
        )

        repos = [self._validate_item(GitHubRepo, item, f"/orgs/{org}/repos") for item in raw_repos]
        deploy_keys = await self._collect_deploy_keys(org, repos, warnings)

        return OrgSnapshot(
            organization=org,
            collected_at=datetime.now(UTC),
            mode="live",
            members=tuple(
                self._validate_item(GitHubUser, item, f"/orgs/{org}/members") for item in members
            ),
            members_available=members_available,
            pats=tuple(
                self._validate_item(FineGrainedPAT, item, f"/orgs/{org}/personal-access-tokens")
                for item in raw_pats
            ),
            installations=tuple(
                self._validate_item(AppInstallation, item, f"/orgs/{org}/installations")
                for item in raw_installs
            ),
            deploy_keys=tuple(deploy_keys),
            warnings=tuple(warnings),
        )

    async def _safe_org_check(self, org_path: str) -> None:
        not_found_detail: str | None = None
        try:
            await self._request_json(org_path, endpoint=org_path)
        except GitHubAPIError as exc:
            if exc.status_code == 404:
                not_found_detail = exc.detail
            else:
                raise
        if not_found_detail is not None:
            raise OrganizationNotFoundError(404, org_path, self._scrub(not_found_detail))

    async def _collect_optional(
        self,
        path: str,
        hint: str,
        warnings: list[EndpointWarning],
        *,
        params: Mapping[str, str | int] | None = None,
        list_key: str | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        try:
            data = await self._get_paginated(path, params=params, list_key=list_key)
            return data, True
        except RateLimitExceededError:
            raise
        except GitHubAPIError as exc:
            if exc.status_code in {403, 404}:
                warnings.append(
                    EndpointWarning(
                        endpoint=path,
                        status_code=exc.status_code,
                        message=f"{self._scrub(exc.detail)}. {hint}",
                    )
                )
                return [], False
            raise

    async def _collect_deploy_keys(
        self,
        org: str,
        repos: list[GitHubRepo],
        warnings: list[EndpointWarning],
    ) -> list[RepoDeployKey]:
        sem = asyncio.Semaphore(_DEPLOY_KEY_CONCURRENCY)
        results: list[RepoDeployKey] = []

        async def fetch_repo_keys(repo: GitHubRepo) -> None:
            path = f"/repos/{org}/{repo.name}/keys"
            async with sem:
                raw_keys, _ = await self._collect_optional(
                    path,
                    "Requires repository 'Administration: read' permission for deploy keys",
                    warnings,
                )
            for item in raw_keys:
                results.append(
                    RepoDeployKey(repo=repo, key=self._validate_item(DeployKey, item, path))
                )

        await asyncio.gather(*(fetch_repo_keys(repo) for repo in repos))
        return results
