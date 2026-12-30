"""Unit tests for the deterministic NHI risk scoring engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from nhi_check.models import (
    AppInstallation,
    DeployKey,
    FineGrainedPAT,
    GitHubRepo,
    GitHubUser,
    NHIType,
    OrgSnapshot,
    PATPermissions,
    RepoDeployKey,
    Severity,
)
from nhi_check.rules import build_scan_report

NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)


def _snapshot(
    *,
    members: tuple[GitHubUser, ...] = (GitHubUser(id=1, login="Alice"),),
    members_available: bool = True,
    pats: tuple[FineGrainedPAT, ...] = (),
    installations: tuple[AppInstallation, ...] = (),
    deploy_keys: tuple[RepoDeployKey, ...] = (),
) -> OrgSnapshot:
    return OrgSnapshot(
        organization="acme",
        collected_at=NOW,
        mode="demo",
        members=members,
        members_available=members_available,
        pats=pats,
        installations=installations,
        deploy_keys=deploy_keys,
    )


def test_orphaned_non_expiring_write_pat_is_critical() -> None:
    pat = FineGrainedPAT(
        id=1,
        token_id=10,
        token_name="danger-pat",
        owner=GitHubUser(id=2, login="former-dev"),
        repository_selection="all",
        permissions=PATPermissions(repository={"contents": "write"}),
        access_granted_at=NOW - timedelta(days=120),
        token_expired=False,
        token_expires_at=None,
        token_last_used_at=NOW - timedelta(days=100),
    )
    report = build_scan_report(_snapshot(pats=(pat,)), now=NOW)
    finding = report.findings[0]
    assert finding.nhi_type is NHIType.FINE_GRAINED_PAT
    assert finding.severity is Severity.CRITICAL
    assert finding.risk_score == 100
    assert {s.code for s in finding.signals} == {
        "ORPHANED_OWNER",
        "NO_EXPIRATION",
        "UNUSED_OVER_90D",
        "EXCESSIVE_PERMISSIONS",
    }


def test_members_unavailable_skips_orphaned_owner_rule() -> None:
    pat = FineGrainedPAT(
        id=2,
        token_id=20,
        token_name="maybe-orphan",
        owner=GitHubUser(id=99, login="ghost"),
        repository_selection="subset",
        permissions=PATPermissions(repository={"metadata": "read"}),
        access_granted_at=NOW - timedelta(days=5),
        token_expires_at=NOW + timedelta(days=30),
        token_last_used_at=NOW - timedelta(days=1),
    )
    report = build_scan_report(_snapshot(members_available=False, pats=(pat,)), now=NOW)
    assert report.members_count is None
    assert report.findings[0].risk_score == 0
    assert report.findings[0].severity is Severity.INFO


def test_expired_pat_and_suspended_app_are_capped_low() -> None:
    expired = FineGrainedPAT(
        id=3,
        token_id=30,
        token_name="old-expired",
        owner=GitHubUser(id=99, login="ghost"),
        repository_selection="all",
        permissions=PATPermissions(organization={"administration": "admin"}),
        token_expired=True,
    )
    suspended = AppInstallation(
        id=4,
        app_id=40,
        app_slug="old-app",
        repository_selection="all",
        permissions={"administration": "admin"},
        created_at=NOW - timedelta(days=400),
        updated_at=NOW - timedelta(days=200),
        suspended_at=NOW - timedelta(days=100),
    )
    report = build_scan_report(_snapshot(pats=(expired,), installations=(suspended,)), now=NOW)
    assert len(report.findings) == 2
    for finding in report.findings:
        assert finding.is_active is False
        assert finding.risk_score == 15
        assert finding.severity is Severity.LOW
        assert [s.code for s in finding.signals] == ["STALE_INACTIVE"]


def test_deploy_key_null_last_used_fresh_vs_old_and_archived() -> None:
    repo_archived = GitHubRepo(id=1, name="old", full_name="acme/old", archived=True)
    fresh_key = RepoDeployKey(
        repo=GitHubRepo(id=2, name="active", full_name="acme/active"),
        key=DeployKey(
            id=11,
            title="fresh",
            created_at=NOW - timedelta(days=5),
            read_only=True,
            added_by="alice",
            last_used=None,
        ),
    )
    old_null_owner = RepoDeployKey(
        repo=repo_archived,
        key=DeployKey(
            id=12,
            title="old-unknown",
            created_at=NOW - timedelta(days=120),
            read_only=False,
            added_by=None,
            last_used=None,
        ),
    )
    report = build_scan_report(_snapshot(deploy_keys=(fresh_key, old_null_owner)), now=NOW)
    by_name = {f.name: f for f in report.findings}

    assert {s.code for s in by_name["fresh"].signals} == {"NO_EXPIRATION", "NEVER_USED"}
    assert by_name["fresh"].risk_score == 25
    assert by_name["fresh"].severity is Severity.MEDIUM

    assert {s.code for s in by_name["old-unknown"].signals} == {
        "ORPHANED_OWNER",
        "NO_EXPIRATION",
        "UNUSED_OVER_90D",
        "EXCESSIVE_PERMISSIONS",
        "ARCHIVED_REPO_ACCESS",
    }
    assert by_name["old-unknown"].risk_score == 100
    assert by_name["old-unknown"].severity is Severity.CRITICAL


def test_org_admin_app_scores_high_and_has_no_unused_rule() -> None:
    app = AppInstallation(
        id=5,
        app_id=50,
        app_slug="super-admin-bot",
        repository_selection="all",
        permissions={"administration": "admin", "contents": "write"},
        created_at=NOW - timedelta(days=365),
        updated_at=NOW - timedelta(days=200),
    )
    report = build_scan_report(_snapshot(installations=(app,)), now=NOW)
    finding = report.findings[0]
    assert finding.risk_score == 55
    assert finding.severity is Severity.HIGH
    assert {s.code for s in finding.signals} == {"EXCESSIVE_PERMISSIONS", "ORG_ADMIN_APP"}
    assert finding.remediation_command is None
    assert finding.remediation_url.endswith("/settings/installations/5")


def test_empty_members_200_skips_orphaned_owner() -> None:
    pat = FineGrainedPAT(
        id=6,
        token_id=60,
        token_name="concealed-org-pat",
        owner=GitHubUser(id=99, login="hidden-member"),
        repository_selection="subset",
        permissions=PATPermissions(repository={"metadata": "read"}),
        access_granted_at=NOW - timedelta(days=5),
        token_expires_at=NOW + timedelta(days=30),
        token_last_used_at=NOW - timedelta(days=1),
    )
    report = build_scan_report(_snapshot(members=(), members_available=True, pats=(pat,)), now=NOW)
    assert report.findings[0].risk_score == 0
    assert report.findings[0].severity is Severity.INFO


def test_remediation_command_uses_shlex_quote() -> None:
    weird_repo = GitHubRepo(id=99, name="repo;whoami", full_name="acme/repo;whoami")
    key = RepoDeployKey(
        repo=weird_repo,
        key=DeployKey(
            id=77,
            title="k",
            created_at=NOW - timedelta(days=2),
            read_only=False,
            added_by="alice",
        ),
    )
    report = build_scan_report(_snapshot(deploy_keys=(key,)), now=NOW)
    cmd = report.findings[0].remediation_command
    assert cmd is not None
    assert "'/repos/acme/repo;whoami/keys/77'" in cmd


def test_disabled_deploy_key_is_capped_low() -> None:
    archived_repo = GitHubRepo(id=1, name="old", full_name="acme/old", archived=True)
    disabled_key = RepoDeployKey(
        repo=archived_repo,
        key=DeployKey(
            id=88,
            title="disabled-write-key",
            created_at=NOW - timedelta(days=300),
            read_only=False,
            added_by="former-dev",
            last_used=None,
            enabled=False,
        ),
    )
    report = build_scan_report(_snapshot(deploy_keys=(disabled_key,)), now=NOW)
    finding = report.findings[0]
    assert finding.is_active is False
    assert finding.risk_score == 15
    assert finding.severity is Severity.LOW
    assert [s.code for s in finding.signals] == ["STALE_INACTIVE"]
