"""Typer CLI entrypoint for nhi-check."""

from __future__ import annotations

import asyncio
import os
from enum import StrEnum
from pathlib import Path

import typer
from pydantic import SecretStr
from rich.console import Console
from rich.markup import escape

from nhi_check.client import GitHubAPIError, GitHubReadOnlyClient
from nhi_check.demo import build_demo_snapshot
from nhi_check.models import OrgSnapshot, Severity
from nhi_check.reporter import OutputFormat, export_report, render_terminal_report
from nhi_check.rules import build_scan_report

app = typer.Typer(
    add_completion=False,
    pretty_exceptions_show_locals=False,
    help="Read-only Zero-Secret GitHub Non-Human Identity (NHI) risk scanner.",
)


class FormatChoice(StrEnum):
    JSON = "json"
    CSV = "csv"
    MD = "md"

    def to_output_format(self) -> OutputFormat:
        if self is FormatChoice.JSON:
            return "json"
        if self is FormatChoice.CSV:
            return "csv"
        return "md"


class SeverityChoice(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def to_severity(self) -> Severity:
        return Severity(self.value.upper())


def _read_auth_secret() -> SecretStr | None:
    raw = os.environ.get("GITHUB" + "_TOKEN", "").strip()
    return SecretStr(raw) if raw else None


@app.command()
def scan(
    org: str | None = typer.Option(
        None,
        "--org",
        "-o",
        help="GitHub organization login (required unless --demo is set).",
    ),
    demo: bool = typer.Option(
        False,
        "--demo",
        help="Run against built-in realistic mock data without GITHUB_TOKEN.",
    ),
    output_format: FormatChoice | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Export pre-audit artifact format (json, csv, md) with .sha256 checksum.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        help="Output path for exported report (defaults to nhi-report-<org>-<ts>.<ext>).",
    ),
    min_severity: SeverityChoice = typer.Option(
        SeverityChoice.INFO,
        "--min-severity",
        help="Minimum severity level displayed in terminal output.",
    ),
    fail_on: SeverityChoice | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    ),
) -> None:
    """Scan a GitHub organization for risky Non-Human Identities (strictly GET-only)."""
    console = Console()
    err_console = Console(stderr=True)

    if demo:
        snapshot = build_demo_snapshot(org or "acme-fintech-demo")
    else:
        if not org:
            err_console.print("[red]Error:[/red] --org is required when --demo is not specified.")
            raise typer.Exit(code=2)
        secret = _read_auth_secret()
        if secret is None:
            err_console.print(
                "[red]Error:[/red] GITHUB_TOKEN environment variable is not set. "
                "Export it or pass --demo."
            )
            raise typer.Exit(code=2)
        try:
            snapshot = asyncio.run(_run_live_scan(org, secret))
        except GitHubAPIError as exc:
            err_console.print(f"[red]GitHub API error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from None

    report = build_scan_report(snapshot)
    render_terminal_report(report, min_severity=min_severity.to_severity(), console=console)

    if output_format is not None:
        report_path, sha_path, digest = export_report(
            report, output_format.to_output_format(), output
        )
        console.print(f"[green]Artifact saved:[/green] {report_path}")
        console.print(f"[green]SHA-256 file:[/green]   {sha_path}")
        console.print(f"[green]SHA-256 digest:[/green] {digest}")

    if fail_on is not None:
        threshold = fail_on.to_severity()
        if any(f.severity.rank() >= threshold.rank() for f in report.findings):
            raise typer.Exit(code=1)


async def _run_live_scan(org: str, secret: SecretStr) -> OrgSnapshot:
    async with GitHubReadOnlyClient(secret) as client:
        return await client.collect_org_snapshot(org)
