"""Deterministic risk scoring engine for GitHub Non-Human Identities."""

from __future__ import annotations

import shlex
from datetime import UTC, datetime, timedelta

from nhi_check import __version__
from nhi_check.models import (
    AppInstallation,
    FineGrainedPAT,
    NHIFinding,
    NHIType,
    OrgSnapshot,
    RepoDeployKey,
    RiskSignal,
    ScanReport,
    Severity,
)

_STALE_DAYS = 90
_STALE_INACTIVE_SCORE = 15
_SENSITIVE_WRITE_SCOPES = frozenset(
    {
        "contents",
        "actions",
        "workflows",
        "administration",
        "members",
        "secrets",
        "organization_administration",
        "organization_secrets",
        "packages",
        "environments",
        "repository_hooks",
        "organization_hooks",
    }
)
_ORG_ADMIN_SCOPES = frozenset({"administration", "members", "organization_administration"})


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _severity_for_score(score: int) -> Severity:
    if score >= 75:
        return Severity.CRITICAL
    if score >= 50:
        return Severity.HIGH
    if score >= 25:
        return Severity.MEDIUM
    return Severity.LOW if score >= 1 else Severity.INFO


def _make_finding(
    nhi_type: NHIType,
    identity_id: str,
    name: str,
    owner: str | None,
    scope: str,
    created_at: datetime | None,
    last_used_at: datetime | None,
    expires_at: datetime | None,
    is_active: bool,
    signals: list[RiskSignal],
    url: str,
    cmd: str | None,
) -> NHIFinding:
    score = min(100, sum(sig.points for sig in signals))
    return NHIFinding(
        nhi_type=nhi_type,
        identity_id=identity_id,
        name=name,
        owner=owner,
        scope=scope,
        created_at=created_at,
        last_used_at=last_used_at,
        expires_at=expires_at,
        is_active=is_active,
        risk_score=score,
        severity=_severity_for_score(score),
        signals=tuple(signals),
        remediation_url=url,
        remediation_command=cmd,
    )


def _staleness_signal(
    last_used: datetime | None, created: datetime | None, now: datetime
) -> RiskSignal | None:
    cutoff = timedelta(days=_STALE_DAYS)
    if last_used is not None:
        if now - _ensure_utc(last_used) > cutoff:
            return RiskSignal(
                code="UNUSED_OVER_90D", points=25, reason=f"Unused for over {_STALE_DAYS} days"
            )
        return None
    if created is not None and now - _ensure_utc(created) > cutoff:
        return RiskSignal(
            code="UNUSED_OVER_90D",
            points=25,
            reason=f"Never used and older than {_STALE_DAYS} days",
        )
    return RiskSignal(code="NEVER_USED", points=10, reason="Never used (last_used is null)")


def _risky_perms(perms: dict[str, str]) -> list[str]:
    return [
        f"{k}:{v}"
        for k, v in sorted(perms.items())
        if v.lower() == "admin" or (k.lower() in _SENSITIVE_WRITE_SCOPES and v.lower() == "write")
    ]


def _eval_pat(pat: FineGrainedPAT, org: str, members: set[str] | None, now: datetime) -> NHIFinding:
    url = f"https://github.com/organizations/{org}/settings/personal-access-tokens/active"
    pat_endpoint = shlex.quote(f"/orgs/{org}/personal-access-tokens/{pat.id}")
    cmd = f"gh api --method POST {pat_endpoint} -f action=revoke"
    created = pat.effective_created_at
    scope = f"repos:{pat.repository_selection}"
    if pat.token_expired:
        sig = RiskSignal(
            code="STALE_INACTIVE", points=_STALE_INACTIVE_SCORE, reason="Expired token grant"
        )
        return _make_finding(
            NHIType.FINE_GRAINED_PAT,
            str(pat.id),
            pat.token_name,
            pat.owner.login,
            scope,
            created,
            pat.token_last_used_at,
            pat.token_expires_at,
            False,
            [sig],
            url,
            cmd,
        )

    signals: list[RiskSignal] = []
    if members is not None and pat.owner.login.lower() not in members:
        signals.append(
            RiskSignal(
                code="ORPHANED_OWNER", points=45, reason=f"Owner '{pat.owner.login}' not active"
            )
        )
    if pat.token_expires_at is None:
        signals.append(
            RiskSignal(code="NO_EXPIRATION", points=30, reason="PAT has no expiration date")
        )
    if (stale := _staleness_signal(pat.token_last_used_at, created, now)) is not None:
        signals.append(stale)

    org_risky = _risky_perms(pat.permissions.organization)
    all_risky = org_risky + _risky_perms(pat.permissions.repository)
    if all_risky:
        pts = 35 if (pat.repository_selection == "all" or org_risky) else 25
        signals.append(
            RiskSignal(code="EXCESSIVE_PERMISSIONS", points=pts, reason=", ".join(all_risky[:4]))
        )

    return _make_finding(
        NHIType.FINE_GRAINED_PAT,
        str(pat.id),
        pat.token_name,
        pat.owner.login,
        scope,
        created,
        pat.token_last_used_at,
        pat.token_expires_at,
        True,
        signals,
        url,
        cmd,
    )


def _eval_app(app: AppInstallation, org: str) -> NHIFinding:
    url = f"https://github.com/organizations/{org}/settings/installations/{app.id}"
    cmd: str | None = None
    scope = f"repos:{app.repository_selection}"
    if app.suspended_at is not None:
        sig = RiskSignal(
            code="STALE_INACTIVE", points=_STALE_INACTIVE_SCORE, reason="Suspended GitHub App"
        )
        return _make_finding(
            NHIType.GITHUB_APP,
            str(app.id),
            app.app_slug,
            None,
            scope,
            app.created_at,
            None,
            None,
            False,
            [sig],
            url,
            cmd,
        )

    signals: list[RiskSignal] = []
    risky = _risky_perms(app.permissions)
    if risky:
        wide = app.repository_selection == "all"
        signals.append(
            RiskSignal(
                code="EXCESSIVE_PERMISSIONS", points=35 if wide else 25, reason=", ".join(risky[:4])
            )
        )
        if wide and any(
            k.lower() in _ORG_ADMIN_SCOPES and v.lower() == "admin"
            for k, v in app.permissions.items()
        ):
            signals.append(
                RiskSignal(code="ORG_ADMIN_APP", points=20, reason="Org-wide admin GitHub App")
            )

    return _make_finding(
        NHIType.GITHUB_APP,
        str(app.id),
        app.app_slug,
        None,
        scope,
        app.created_at,
        None,
        None,
        True,
        signals,
        url,
        cmd,
    )


def _eval_deploy_key(item: RepoDeployKey, members: set[str] | None, now: datetime) -> NHIFinding:
    repo, key = item.repo, item.key
    url = f"https://github.com/{repo.full_name}/settings/keys"
    key_endpoint = shlex.quote(f"/repos/{repo.full_name}/keys/{key.id}")
    cmd = f"gh api --method DELETE {key_endpoint}"
    scope = f"{repo.full_name} (archived)" if repo.archived else repo.full_name
    if key.enabled is False:
        sig = RiskSignal(
            code="STALE_INACTIVE", points=_STALE_INACTIVE_SCORE, reason="Deploy key is disabled"
        )
        return _make_finding(
            NHIType.DEPLOY_KEY,
            f"{repo.name}:{key.id}",
            key.title,
            key.added_by,
            scope,
            key.created_at,
            key.last_used,
            None,
            False,
            [sig],
            url,
            cmd,
        )

    signals: list[RiskSignal] = []

    if members is not None:
        if key.added_by is None:
            signals.append(RiskSignal(code="ORPHANED_OWNER", points=30, reason="added_by is null"))
        elif key.added_by.lower() not in members:
            signals.append(
                RiskSignal(
                    code="ORPHANED_OWNER", points=45, reason=f"Creator '{key.added_by}' not active"
                )
            )

    signals.append(RiskSignal(code="NO_EXPIRATION", points=15, reason="Deploy keys do not expire"))
    if (stale := _staleness_signal(key.last_used, key.created_at, now)) is not None:
        signals.append(stale)
    if not key.read_only:
        signals.append(
            RiskSignal(code="EXCESSIVE_PERMISSIONS", points=30, reason="Write access enabled")
        )
    if repo.archived:
        signals.append(
            RiskSignal(
                code="ARCHIVED_REPO_ACCESS", points=15, reason=f"Archived repo '{repo.full_name}'"
            )
        )

    return _make_finding(
        NHIType.DEPLOY_KEY,
        f"{repo.name}:{key.id}",
        key.title,
        key.added_by,
        scope,
        key.created_at,
        key.last_used,
        None,
        True,
        signals,
        url,
        cmd,
    )


def build_scan_report(snapshot: OrgSnapshot, *, now: datetime | None = None) -> ScanReport:
    """Evaluate all collected identities deterministically and return a sorted ScanReport."""
    ref_now = _ensure_utc(now or snapshot.collected_at)
    members = (
        {m.login.lower() for m in snapshot.members}
        if (snapshot.members_available and snapshot.members)
        else None
    )
    findings = [
        *(_eval_pat(pat, snapshot.organization, members, ref_now) for pat in snapshot.pats),
        *(_eval_app(app, snapshot.organization) for app in snapshot.installations),
        *(_eval_deploy_key(item, members, ref_now) for item in snapshot.deploy_keys),
    ]
    findings.sort(key=lambda f: (-f.risk_score, f.nhi_type.value, f.name.lower(), f.identity_id))
    return ScanReport(
        scanner_version=__version__,
        generated_at_utc=ref_now,
        organization=snapshot.organization,
        mode=snapshot.mode,
        members_count=len(snapshot.members) if snapshot.members_available else None,
        findings=tuple(findings),
        warnings=snapshot.warnings,
    )
