"""Tests for read-only GitHub API client, pagination, rate limits, and Zero-Secret guarantees."""

from __future__ import annotations

import traceback
from datetime import UTC, datetime

import httpx
import pytest
import respx
from pydantic import SecretStr

from nhi_check.client import (
    DEFAULT_BASE_URL,
    AuthenticationError,
    GitHubAPIError,
    GitHubReadOnlyClient,
    OrganizationNotFoundError,
    RateLimitExceededError,
)


def _sample_pat(pat_id: int = 1, login: str = "alice") -> dict[str, object]:
    return {
        "id": pat_id,
        "token_id": 900 + pat_id,
        "token_name": f"pat-{pat_id}",
        "owner": {"id": 10, "login": login},
        "repository_selection": "all",
        "permissions": {"repository": {"contents": "read"}},
        "access_granted_at": "2026-01-01T00:00:00Z",
        "token_expired": False,
        "token_expires_at": None,
        "token_last_used_at": None,
    }


def _sample_install(install_id: int, slug: str) -> dict[str, object]:
    return {
        "id": install_id,
        "app_id": 100 + install_id,
        "app_slug": slug,
        "repository_selection": "selected",
        "permissions": {"metadata": "read"},
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
        "suspended_at": None,
    }


@respx.mock
async def test_pagination_members_and_wrapped_installations() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"per_page": "100"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 1, "login": "alice"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=2>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"page": "2"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 2, "login": "bob"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=3>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"page": "3"}).mock(
        return_value=httpx.Response(200, json=[{"id": 3, "login": "carol"}])
    )

    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[_sample_pat()])
    )

    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations", params={"per_page": "100"}).mock(
        return_value=httpx.Response(
            200,
            json={"total_count": 3, "installations": [_sample_install(1, "app-a")]},
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/installations?page=2>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations", params={"page": "2"}).mock(
        return_value=httpx.Response(
            200,
            json={
                "total_count": 3,
                "installations": [_sample_install(2, "app-b"), _sample_install(3, "app-c")],
            },
        )
    )

    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": 77,
                    "name": "core",
                    "full_name": "acme/core",
                    "private": True,
                    "archived": False,
                    "html_url": "https://github.com/acme/core",
                }
            ],
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/repos/acme/core/keys").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": 501,
                    "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISECRETBLOBSHOULDBEDROPPED",
                    "title": "deploy-key-1",
                    "verified": True,
                    "created_at": "2026-01-01T00:00:00Z",
                    "read_only": True,
                    "added_by": "alice",
                    "last_used": None,
                }
            ],
        )
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        snapshot = await client.collect_org_snapshot("acme")

    assert snapshot.members_available is True
    assert [m.login for m in snapshot.members] == ["alice", "bob", "carol"]
    assert len(snapshot.pats) == 1
    assert [i.app_slug for i in snapshot.installations] == ["app-a", "app-b", "app-c"]
    assert len(snapshot.deploy_keys) == 1
    assert "key" not in snapshot.deploy_keys[0].key.model_dump()
    assert snapshot.warnings == ()


@respx.mock
async def test_cross_origin_pagination_link_rejected() -> None:
    evil_route = respx.get("https://evil.example/steal").mock(return_value=httpx.Response(200))
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 1, "login": "alice"}],
            headers={"Link": '<https://evil.example/steal?page=2>; rel="next"'},
        )
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        with pytest.raises(GitHubAPIError, match="cross-origin"):
            await client.collect_org_snapshot("acme")

    assert evil_route.called is False


@respx.mock
async def test_partial_403_and_404_degrade_gracefully() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(403, json={"message": "Resource not accessible"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(403, json={"message": "Forbidden"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(
            200, json={"total_count": 1, "installations": [_sample_install(1, "ci")]}
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"id": 1, "name": "ok-repo", "full_name": "acme/ok-repo"},
                {"id": 2, "name": "locked-repo", "full_name": "acme/locked-repo"},
            ],
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/repos/acme/ok-repo/keys").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/repos/acme/locked-repo/keys").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        snapshot = await client.collect_org_snapshot("acme")

    assert snapshot.members_available is False
    assert len(snapshot.installations) == 1
    endpoints = {w.endpoint for w in snapshot.warnings}
    assert endpoints == {
        "/orgs/acme/members",
        "/orgs/acme/personal-access-tokens",
        "/repos/acme/locked-repo/keys",
    }


@respx.mock
async def test_rate_limit_retry_and_exceeded() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        side_effect=[
            httpx.Response(
                429, headers={"Retry-After": "0"}, json={"message": "Too many requests"}
            ),
            httpx.Response(200, json={"login": "acme"}),
        ]
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(return_value=httpx.Response(200, json=[]))

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        snapshot = await client.collect_org_snapshot("acme")
    assert snapshot.organization == "acme"

    future_reset = str(int(datetime.now(UTC).timestamp()) + 3600)
    respx.get(f"{DEFAULT_BASE_URL}/orgs/slow-org").mock(
        return_value=httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": future_reset},
            json={"message": "API rate limit exceeded"},
        )
    )
    async with GitHubReadOnlyClient(
        SecretStr("ghp_mock_token"), max_rate_limit_sleep=1.0
    ) as client:
        with pytest.raises(RateLimitExceededError):
            await client.collect_org_snapshot("slow-org")


@respx.mock
async def test_org_not_found_and_zero_secret_leak() -> None:
    sentinel = "ghp_SUPER_SECRET_SENTINEL_999"
    respx.get(f"{DEFAULT_BASE_URL}/orgs/missing").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/unauth").mock(
        return_value=httpx.Response(401, json={"message": "Bad credentials"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/boom").mock(side_effect=httpx.ConnectError("boom"))

    async with GitHubReadOnlyClient(SecretStr(sentinel)) as client:
        assert sentinel not in repr(client)
        assert sentinel not in str(client)

        with pytest.raises(OrganizationNotFoundError):
            await client.collect_org_snapshot("missing")

        for org, exc_type in (("unauth", AuthenticationError), ("boom", GitHubAPIError)):
            try:
                await client.collect_org_snapshot(org)
            except exc_type as exc:
                tb = traceback.format_exc()
                assert sentinel not in str(exc)
                assert sentinel not in repr(exc)
                assert sentinel not in tb
            else:
                pytest.fail(f"Expected {exc_type.__name__} for org={org}")


@respx.mock
async def test_redirects_are_not_followed() -> None:
    evil_route = respx.get("https://evil.example/steal").mock(return_value=httpx.Response(200))
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(
            302, headers={"Location": "https://evil.example/steal"}, json={"message": "Moved"}
        )
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        assert client._client.follow_redirects is False
        with pytest.raises(GitHubAPIError, match="redirect"):
            await client.collect_org_snapshot("acme")

    assert evil_route.called is False


@respx.mock
async def test_empty_members_200_records_warning() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(return_value=httpx.Response(200, json=[]))

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        snapshot = await client.collect_org_snapshot("acme")

    assert snapshot.members == ()
    assert any(
        w.endpoint == "/orgs/acme/members" and w.status_code == 200 for w in snapshot.warnings
    )


@respx.mock
async def test_token_scrubbed_from_api_error_and_warning() -> None:
    sentinel = "ghp_ECHOED_TOKEN_SECRET_42"
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(403, json={"message": f"Denied for token {sentinel}"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(return_value=httpx.Response(200, json=[]))
    respx.get(f"{DEFAULT_BASE_URL}/orgs/boom").mock(
        return_value=httpx.Response(500, json={"message": f"Internal error leaking {sentinel}"})
    )

    async with GitHubReadOnlyClient(SecretStr(sentinel)) as client:
        snapshot = await client.collect_org_snapshot("acme")
        pat_warning = next(
            w for w in snapshot.warnings if w.endpoint == "/orgs/acme/personal-access-tokens"
        )
        assert sentinel not in pat_warning.message
        assert "***REDACTED***" in pat_warning.message

        with pytest.raises(GitHubAPIError) as exc_info:
            await client.collect_org_snapshot("boom")
        assert sentinel not in str(exc_info.value)
        assert "***REDACTED***" in str(exc_info.value)


@respx.mock
async def test_httpx_exception_context_is_cleared() -> None:
    sentinel = "ghp_CONTEXT_LEAK_SECRET_77"
    raw_req = httpx.Request(
        "GET",
        f"{DEFAULT_BASE_URL}/orgs/boom",
        headers={"Authorization": f"Bearer {sentinel}"},
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/boom").mock(
        side_effect=httpx.ConnectError("connection reset", request=raw_req)
    )

    async with GitHubReadOnlyClient(SecretStr(sentinel)) as client:
        with pytest.raises(GitHubAPIError) as exc_info:
            await client.collect_org_snapshot("boom")

    assert exc_info.value.__context__ is None
    assert exc_info.value.__cause__ is None
    assert sentinel not in str(exc_info.value)


@respx.mock
async def test_cyclic_pagination_raises_error() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"per_page": "100"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 1, "login": "alice"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=2>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"page": "2"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 2, "login": "bob"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?per_page=100>; rel="next"'},
        )
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        with pytest.raises(GitHubAPIError, match="Cyclic pagination"):
            await client.collect_org_snapshot("acme")


@respx.mock
async def test_pagination_max_pages_limit() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"per_page": "100"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 1, "login": "alice"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=2>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"page": "2"}).mock(
        return_value=httpx.Response(
            200,
            json=[{"id": 2, "login": "bob"}],
            headers={"Link": f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=3>; rel="next"'},
        )
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members", params={"page": "3"}).mock(
        return_value=httpx.Response(200, json=[{"id": 3, "login": "carol"}])
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token"), max_pages=2) as client:
        with pytest.raises(GitHubAPIError, match="max_pages"):
            await client.collect_org_snapshot("acme")


@respx.mock
async def test_rate_limit_403_on_optional_endpoint_is_not_swallowed() -> None:
    future_reset = str(int(datetime.now(UTC).timestamp()) + 3600)
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": future_reset},
            json={"message": "API rate limit exceeded"},
        )
    )

    async with GitHubReadOnlyClient(
        SecretStr("ghp_mock_token"), max_rate_limit_sleep=1.0
    ) as client:
        with pytest.raises(RateLimitExceededError):
            await client.collect_org_snapshot("acme")


@respx.mock
async def test_non_dict_item_in_paginated_response_raises_api_error() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(
        return_value=httpx.Response(200, json=[None])
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        with pytest.raises(GitHubAPIError, match="non-object"):
            await client.collect_org_snapshot("acme")


@respx.mock
async def test_installations_total_count_mismatch_raises_api_error() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 1, "installations": []})
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        with pytest.raises(GitHubAPIError, match="Incomplete paginated response"):
            await client.collect_org_snapshot("acme")


@respx.mock
async def test_validation_error_wrapped_as_api_error() -> None:
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/personal-access-tokens").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/installations").mock(
        return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(
        return_value=httpx.Response(
            200, json=[{"id": None, "name": "broken", "full_name": "acme/broken"}]
        )
    )

    async with GitHubReadOnlyClient(SecretStr("ghp_mock_token")) as client:
        with pytest.raises(GitHubAPIError, match="Invalid response schema") as exc_info:
            await client.collect_org_snapshot("acme")
    assert exc_info.value.__context__ is None


@respx.mock
async def test_invalid_link_url_and_token_in_link_url_rejected() -> None:
    sentinel = "ghp_URL_REFLECT_SECRET_55"
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme").mock(
        return_value=httpx.Response(200, json={"login": "acme"})
    )
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/members").mock(
        side_effect=[
            httpx.Response(
                200,
                json=[{"id": 1, "login": "alice"}],
                headers={"Link": '<http://[::1>; rel="next"'},
            ),
            httpx.Response(
                200,
                json=[{"id": 1, "login": "alice"}],
                headers={
                    "Link": (
                        f'<{DEFAULT_BASE_URL}/orgs/acme/members?page=2&tok={sentinel}>; rel="next"'
                    )
                },
            ),
        ]
    )

    async with GitHubReadOnlyClient(SecretStr(sentinel)) as client:
        with pytest.raises(GitHubAPIError, match="Invalid pagination link"):
            await client.collect_org_snapshot("acme")
        with pytest.raises(GitHubAPIError, match="credentials"):
            await client.collect_org_snapshot("acme")
