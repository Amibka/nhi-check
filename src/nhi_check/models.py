"""Pydantic v2 schemas for GitHub REST API responses and audit reports."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _BaseSchema(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class NHIType(StrEnum):
    FINE_GRAINED_PAT = "fine_grained_pat"
    GITHUB_APP = "github_app"
    DEPLOY_KEY = "deploy_key"


class GitHubUser(_BaseSchema):
    id: int
    login: str
    html_url: str | None = None
    type: str = "User"


class GitHubRepo(_BaseSchema):
    id: int
    name: str
    full_name: str
    private: bool = False
    archived: bool = False
    disabled: bool = False
    html_url: str = ""


class PATPermissions(_BaseSchema):
    organization: dict[str, str] = Field(default_factory=dict)
    repository: dict[str, str] = Field(default_factory=dict)
    other: dict[str, str] = Field(default_factory=dict)


class FineGrainedPAT(_BaseSchema):
    id: int
    token_id: int
    token_name: str
    owner: GitHubUser
    repository_selection: Literal["none", "all", "subset", "selected"] = "none"
    permissions: PATPermissions = Field(default_factory=PATPermissions)
    access_granted_at: datetime | None = None
    created_at: datetime | None = None
    token_expired: bool = False
    token_expires_at: datetime | None = None
    token_last_used_at: datetime | None = None

    @property
    def effective_created_at(self) -> datetime | None:
        return self.access_granted_at or self.created_at


class AppInstallation(_BaseSchema):
    id: int
    app_id: int
    app_slug: str
    repository_selection: Literal["all", "selected"] = "selected"
    permissions: dict[str, str] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    suspended_at: datetime | None = None


class DeployKey(_BaseSchema):
    """Deploy key metadata only; SSH public key blob (`key`) is ignored."""

    id: int
    title: str
    verified: bool = True
    created_at: datetime
    read_only: bool
    added_by: str | None = None
    last_used: datetime | None = None
    enabled: bool | None = True


class RepoDeployKey(_BaseSchema):
    repo: GitHubRepo
    key: DeployKey


class EndpointWarning(_BaseSchema):
    endpoint: str
    status_code: int
    message: str


class OrgSnapshot(_BaseSchema):
    organization: str
    collected_at: datetime
    mode: Literal["live", "demo"]
    members: tuple[GitHubUser, ...]
    members_available: bool
    pats: tuple[FineGrainedPAT, ...]
    installations: tuple[AppInstallation, ...]
    deploy_keys: tuple[RepoDeployKey, ...]
    warnings: tuple[EndpointWarning, ...] = ()


class RiskSignal(_BaseSchema):
    code: str
    points: int
    reason: str


class NHIFinding(_BaseSchema):
    nhi_type: NHIType
    identity_id: str
    name: str
    owner: str | None
    scope: str
    created_at: datetime | None
    last_used_at: datetime | None
    expires_at: datetime | None
    is_active: bool
    risk_score: int
    severity: Severity
    signals: tuple[RiskSignal, ...]
    remediation_url: str
    remediation_command: str | None = None


class ScanReport(_BaseSchema):
    scanner_version: str
    soc2_control: str = "CC6.2"
    generated_at_utc: datetime
    organization: str
    mode: Literal["live", "demo"]
    members_count: int | None
    findings: tuple[NHIFinding, ...]
    warnings: tuple[EndpointWarning, ...] = ()
