"""Integration tests for Typer CLI, --demo mode, live mocked scan, and SOC 2 exports."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import httpx
import pytest
import respx
from rich.console import Console
from typer.testing import CliRunner

from nhi_check.cli import app
from nhi_check.client import DEFAULT_BASE_URL
from nhi_check.demo import build_demo_snapshot
from nhi_check.models import (
    EndpointWarning,
    FineGrainedPAT,
    GitHubUser,
    NHIFinding,
    NHIType,
    OrgSnapshot,
    PATPermissions,
    RiskSignal,
    ScanReport,
    Severity,
)
from nhi_check.reporter import _render_csv, _render_md, render_terminal_report
from nhi_check.rules import build_scan_report

runner = CliRunner()


def test_cli_demo_renders_summary() -> None:
    result = runner.invoke(app, ["--demo"])
    assert result.exit_code == 0
    assert "acme-fintech-demo" in result.output
    assert "SOC 2 CC6.2" in result.output
    assert "CRITICAL" in result.output


def test_cli_missing_token_fails_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    result = runner.invoke(app, ["--org", "acme"])
    assert result.exit_code == 2
    assert "GITHUB_TOKEN" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("fmt", ["json", "csv", "md"])
def test_cli_export_and_sha256_integrity(tmp_path: Path, fmt: str) -> None:
    out_file = tmp_path / f"audit.{fmt}"
    result = runner.invoke(app, ["--demo", "--format", fmt, "--output", str(out_file)])
    assert result.exit_code == 0
    assert out_file.exists()

    sha_file = tmp_path / f"audit.{fmt}.sha256"
    assert sha_file.exists()
    recorded_digest, recorded_name = sha_file.read_text(encoding="utf-8").strip().split("  ")
    actual_digest = hashlib.sha256(out_file.read_bytes()).hexdigest()
    assert recorded_digest == actual_digest
    assert recorded_name == out_file.name

    text = out_file.read_text(encoding="utf-8")
    if fmt == "json":
        data = json.loads(text)
        assert data["metadata"]["soc2_control"] == "CC6.2"
        assert len(data["findings"]) == 11
    elif fmt == "csv":
        rows = list(csv.DictReader(text.splitlines()))
        assert len(rows) == 11
        assert rows[0]["soc2_control"] == "CC6.2"
    else:
        assert "SOC 2 CC6.2" in text
        assert "## Severity Summary" in text


@respx.mock
def test_cli_live_mode_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_MOCK_LIVE_999")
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
    respx.get(f"{DEFAULT_BASE_URL}/orgs/acme/repos").mock(return_value=httpx.Response(200, json=[]))

    result = runner.invoke(app, ["--org", "acme"])
    assert result.exit_code == 0
    assert "Mode: LIVE" in result.output
    assert "ghp_MOCK_LIVE_999" not in result.output


def test_csv_formula_injection_neutralized() -> None:
    from datetime import UTC, datetime

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    pats = tuple(
        FineGrainedPAT(
            id=idx,
            token_id=100 + idx,
            token_name=f"{prefix}PAYLOAD()",
            owner=GitHubUser(id=idx, login=f"{prefix}user"),
            repository_selection="subset",
            permissions=PATPermissions(repository={"metadata": "read"}),
            access_granted_at=now,
            token_expires_at=now,
            token_last_used_at=now,
        )
        for idx, prefix in enumerate(("=", "+", "-", "@"), start=1)
    )
    snapshot = OrgSnapshot(
        organization="acme",
        collected_at=now,
        mode="demo",
        members=(),
        members_available=True,
        pats=pats,
        installations=(),
        deploy_keys=(),
    )
    report = build_scan_report(snapshot, now=now)
    rows = list(csv.DictReader(_render_csv(report).splitlines()))
    assert len(rows) == 4
    for row in rows:
        assert row["name"].startswith("'")
        assert row["owner"].startswith("'")


def test_cli_fail_on_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_file = tmp_path / "gate.json"
    fail_result = runner.invoke(
        app,
        ["--demo", "--fail-on", "critical", "--format", "json", "--output", str(out_file)],
    )
    assert fail_result.exit_code == 1
    assert out_file.exists()

    monkeypatch.setenv("GITHUB_TOKEN", "ghp_MOCK_CLEAN")
    with respx.mock:
        respx.get(f"{DEFAULT_BASE_URL}/orgs/clean-org").mock(
            return_value=httpx.Response(200, json={"login": "clean-org"})
        )
        respx.get(f"{DEFAULT_BASE_URL}/orgs/clean-org/members").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "login": "alice"}])
        )
        respx.get(f"{DEFAULT_BASE_URL}/orgs/clean-org/personal-access-tokens").mock(
            return_value=httpx.Response(200, json=[])
        )
        respx.get(f"{DEFAULT_BASE_URL}/orgs/clean-org/installations").mock(
            return_value=httpx.Response(200, json={"total_count": 0, "installations": []})
        )
        respx.get(f"{DEFAULT_BASE_URL}/orgs/clean-org/repos").mock(
            return_value=httpx.Response(200, json=[])
        )
        pass_result = runner.invoke(app, ["--org", "clean-org", "--fail-on", "medium"])
    assert pass_result.exit_code == 0


def test_terminal_table_shows_na_and_no_ellipsis_truncation() -> None:
    report = build_scan_report(build_demo_snapshot())
    console = Console(width=140, record=True)
    render_terminal_report(report, console=console)
    rendered = console.export_text()

    assert "n/a" in rendered
    assert "never/none" not in rendered
    assert "…" not in rendered
    assert "ci-release-master" in rendered
    assert "ex-contractor" in rendered
    assert "ORPHANED_OWNER" in rendered
    assert any(
        f.nhi_type is NHIType.GITHUB_APP and f.remediation_command is None for f in report.findings
    )


def test_rich_markup_in_external_strings_is_escaped() -> None:
    from datetime import UTC, datetime

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    report = ScanReport(
        scanner_version="0.1.0",
        generated_at_utc=now,
        organization="org[/bold]",
        mode="live",
        members_count=1,
        warnings=(
            EndpointWarning(
                endpoint="/orgs/[/yellow]/keys",
                status_code=403,
                message="Bad [/yellow][bold]msg",
            ),
        ),
        findings=(
            NHIFinding(
                nhi_type=NHIType.DEPLOY_KEY,
                identity_id="1",
                name="key[/red][bold]evil",
                owner="user[/bold]",
                scope="org/repo[/italic]",
                created_at=now,
                last_used_at=None,
                expires_at=None,
                is_active=True,
                risk_score=80,
                severity=Severity.CRITICAL,
                signals=(RiskSignal(code="ORPHANED_OWNER", points=80, reason="test"),),
                remediation_url="https://github.com/org/repo[/bold]/settings/keys",
                remediation_command="gh api --method DELETE '/repos/org/repo[/bold]/keys/1'",
            ),
        ),
    )
    console = Console(width=140, record=True)
    render_terminal_report(report, console=console)
    rendered = console.export_text()

    assert "org[/bold]" in rendered
    assert "Bad [/yellow][bold]msg" in rendered
    assert "key[/red][bold]evil" in rendered
    assert "user[/bold]" in rendered
    assert "org/repo[/italic]" in rendered


def test_markdown_table_escapes_pipe_and_newlines() -> None:
    from datetime import UTC, datetime

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    report = ScanReport(
        scanner_version="0.1.0",
        generated_at_utc=now,
        organization="acme",
        mode="live",
        members_count=1,
        findings=(
            NHIFinding(
                nhi_type=NHIType.DEPLOY_KEY,
                identity_id="1",
                name="key|with\nnewline",
                owner="alice|sec",
                scope="acme/repo",
                created_at=now,
                last_used_at=None,
                expires_at=None,
                is_active=True,
                risk_score=15,
                severity=Severity.LOW,
                signals=(RiskSignal(code="NO_EXPIRATION", points=15, reason="test"),),
                remediation_url="https://github.com/acme/repo/settings/keys",
                remediation_command="gh api --method DELETE '/repos/acme/repo/keys/1'",
            ),
        ),
    )
    md = _render_md(report)
    assert r"key\|with newline" in md
    assert r"alice\|sec" in md
