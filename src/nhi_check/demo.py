"""Built-in mock GitHub organization snapshot for --demo mode."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from nhi_check.models import (
    AppInstallation,
    DeployKey,
    EndpointWarning,
    FineGrainedPAT,
    GitHubRepo,
    GitHubUser,
    OrgSnapshot,
    PATPermissions,
    RepoDeployKey,
)


def build_demo_snapshot(
    org: str = "acme-fintech-demo",
    *,
    now: datetime | None = None,
) -> OrgSnapshot:
    """Generate a realistic OrgSnapshot covering dirty edge cases without network access."""
    ref = now or datetime.now(UTC)

    def ago(days: int) -> datetime:
        return ref - timedelta(days=days)

    alice = GitHubUser(id=101, login="alice-sec")
    bob = GitHubUser(id=102, login="bob-platform")
    carol = GitHubUser(id=103, login="carol-dev")
    ex_contractor = GitHubUser(id=901, login="ex-contractor")

    pats = (
        FineGrainedPAT(  # nosec B106
            id=1001,
            token_id=5001,
            token_name="ci-release-master",
            owner=ex_contractor,
            repository_selection="all",
            permissions=PATPermissions(repository={"contents": "write", "actions": "write"}),
            access_granted_at=ago(260),
            token_expired=False,
            token_expires_at=None,
            token_last_used_at=ago(145),
        ),
        FineGrainedPAT(  # nosec B106
            id=1002,
            token_id=5002,
            token_name="terraform-drift-bot",
            owner=bob,
            repository_selection="all",
            permissions=PATPermissions(organization={"administration": "admin"}),
            access_granted_at=ago(60),
            token_expired=False,
            token_expires_at=None,
            token_last_used_at=ago(2),
        ),
        FineGrainedPAT(  # nosec B106
            id=1003,
            token_id=5003,
            token_name="expired-migration-pat",
            owner=ex_contractor,
            repository_selection="subset",
            permissions=PATPermissions(repository={"contents": "write"}),
            access_granted_at=ago(300),
            token_expired=True,
            token_expires_at=ago(40),
            token_last_used_at=ago(190),
        ),
        FineGrainedPAT(  # nosec B106
            id=1004,
            token_id=5004,
            token_name="readonly-metrics-pat",
            owner=alice,
            repository_selection="subset",
            permissions=PATPermissions(repository={"metadata": "read"}),
            access_granted_at=ago(30),
            token_expired=False,
            token_expires_at=ref + timedelta(days=60),
            token_last_used_at=ago(1),
        ),
    )
    apps = (
        AppInstallation(
            id=2001,
            app_id=7001,
            app_slug="legacy-automerge-pro",
            repository_selection="all",
            permissions={"contents": "write", "administration": "admin"},
            created_at=ago(420),
            updated_at=ago(120),
        ),
        AppInstallation(
            id=2002,
            app_id=7002,
            app_slug="suspended-codecov-old",
            repository_selection="selected",
            permissions={"checks": "write"},
            created_at=ago(500),
            updated_at=ago(200),
            suspended_at=ago(180),
        ),
        AppInstallation(
            id=2003,
            app_id=7003,
            app_slug="renovate-readonly-check",
            repository_selection="selected",
            permissions={"metadata": "read", "pull_requests": "read"},
            created_at=ago(90),
            updated_at=ago(3),
        ),
    )
    payments = GitHubRepo(
        id=301, name="payments-core", full_name=f"{org}/payments-core", private=True
    )
    gitops = GitHubRepo(id=302, name="infra-gitops", full_name=f"{org}/infra-gitops", private=True)
    legacy = GitHubRepo(
        id=303,
        name="legacy-monolith",
        full_name=f"{org}/legacy-monolith",
        private=True,
        archived=True,
    )
    keys = (
        RepoDeployKey(
            repo=payments,
            key=DeployKey(
                id=4001,
                title="jenkins-prod-push",
                created_at=ago(400),
                read_only=False,
                added_by="former-devops",
            ),
        ),
        RepoDeployKey(
            repo=legacy,
            key=DeployKey(
                id=4002,
                title="argocd-archived-key",
                created_at=ago(520),
                read_only=False,
                added_by=None,
                last_used=ago(200),
            ),
        ),
        RepoDeployKey(
            repo=gitops,
            key=DeployKey(
                id=4003,
                title="staging-pull-key",
                created_at=ago(40),
                read_only=True,
                added_by="carol-dev",
                last_used=ago(5),
            ),
        ),
        RepoDeployKey(
            repo=payments,
            key=DeployKey(
                id=4004,
                title="new-canary-key",
                created_at=ago(3),
                read_only=True,
                added_by="bob-platform",
            ),
        ),
    )
    warning = EndpointWarning(
        endpoint=f"/orgs/{org}/credential-authorizations",
        status_code=404,
        message="Classic PATs are only exposed on GitHub Enterprise SAML SSO.",
    )
    return OrgSnapshot(
        organization=org,
        collected_at=ref,
        mode="demo",
        members=(alice, bob, carol),
        members_available=True,
        pats=pats,
        installations=apps,
        deploy_keys=keys,
        warnings=(warning,),
    )
