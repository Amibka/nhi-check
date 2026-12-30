"""Rich terminal output for nhi-check reports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Literal

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from nhi_check.models import NHIFinding, NHIType, ScanReport, Severity

OutputFormat = Literal["json", "csv", "md"]
_CLASSIC_PAT_NOTE = (
    "Classic PATs are not exposed by standard GitHub REST API outside Enterprise SAML SSO."
)

_SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "green",
}


def severity_counts(report: ScanReport) -> dict[str, int]:
    counts = {sev.value: 0 for sev in Severity}
    for finding in report.findings:
        counts[finding.severity.value] += 1
    return counts


def _fmt_last_used(finding: NHIFinding) -> str:
    if finding.nhi_type is NHIType.GITHUB_APP:
        return "n/a"
    return (
        finding.last_used_at.strftime("%Y-%m-%d") if finding.last_used_at is not None else "never"
    )


def _fmt_expires(finding: NHIFinding) -> str:
    if finding.nhi_type in {NHIType.GITHUB_APP, NHIType.DEPLOY_KEY}:
        return "n/a"
    return finding.expires_at.strftime("%Y-%m-%d") if finding.expires_at is not None else "never"


def _csv_safe(value: str | int) -> str | int:
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return f"'{value}"
    return value


def _md_cell(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def render_terminal_report(
    report: ScanReport,
    *,
    min_severity: Severity = Severity.INFO,
    console: Console | None = None,
) -> None:
    """Render summary panel, endpoint warnings, findings table, and remediation hints."""
    out = console or Console()
    counts = severity_counts(report)
    members_label = str(report.members_count) if report.members_count is not None else "unavailable"
    gen_ts = report.generated_at_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    summary_text = (
        f"[bold]Organization:[/bold] {escape(report.organization)}  |  "
        f"[bold]Mode:[/bold] {report.mode.upper()}  |  "
        f"[bold]Control:[/bold] SOC 2 {escape(report.soc2_control)}\n"
        f"[bold]Generated (UTC):[/bold] {gen_ts}  |  "
        f"[bold]Active Members:[/bold] {members_label}  |  "
        f"[bold]Total NHIs:[/bold] {len(report.findings)}\n"
        f"[bold red]CRITICAL:[/bold red] {counts['CRITICAL']}  "
        f"[red]HIGH:[/red] {counts['HIGH']}  "
        f"[yellow]MEDIUM:[/yellow] {counts['MEDIUM']}  "
        f"[cyan]LOW:[/cyan] {counts['LOW']}  "
        f"[green]INFO:[/green] {counts['INFO']}"
    )
    out.print(Panel(summary_text, title=f"nhi-check v{report.scanner_version}", box=box.ROUNDED))

    if report.warnings:
        warn_lines = [
            f"- [yellow]{w.status_code}[/yellow] `{escape(w.endpoint)}`: {escape(w.message)}"
            for w in report.warnings
        ]
        out.print(Panel("\n".join(warn_lines), title="Endpoint Warnings", border_style="yellow"))

    visible = [f for f in report.findings if f.severity.rank() >= min_severity.rank()]
    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold", expand=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Score", justify="right", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Identity", overflow="fold")
    table.add_column("Owner", overflow="fold")
    table.add_column("Scope", overflow="fold")
    table.add_column("Last Used", no_wrap=True)
    table.add_column("Expires", no_wrap=True)
    table.add_column("Rules", overflow="fold")

    for f in visible:
        style = _SEVERITY_STYLES[f.severity]
        rules = ", ".join(s.code for s in f.signals) if f.signals else "-"
        table.add_row(
            f"[{style}]{f.severity.value}[/{style}]",
            str(f.risk_score),
            f.nhi_type.value,
            escape(f.name),
            escape(f.owner) if f.owner else "-",
            escape(f.scope),
            _fmt_last_used(f),
            _fmt_expires(f),
            escape(rules),
        )

    out.print(table)

    urgent = [f for f in visible if f.severity in {Severity.CRITICAL, Severity.HIGH}]
    if urgent:
        out.print("[bold]Remediation commands (manual review, read-only scanner):[/bold]")
        for f in urgent:
            out.print(
                f"  [{_SEVERITY_STYLES[f.severity]}]{f.severity.value}[/] {escape(f.name)}: "
                f"{escape(f.remediation_url)}"
            )
            if f.remediation_command is not None:
                out.print(f"    {escape(f.remediation_command)}")
            else:
                out.print("    (uninstall/review via GitHub Settings UI)")


def _iso_or_empty(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt is not None else ""


def _render_json(report: ScanReport) -> str:
    payload = {
        "metadata": {
            "soc2_control": report.soc2_control,
            "scanner_version": report.scanner_version,
            "generated_at_utc": _iso_or_empty(report.generated_at_utc),
            "organization": report.organization,
            "mode": report.mode,
            "members_count": report.members_count,
            "summary_by_severity": severity_counts(report),
            "classic_pat_note": _CLASSIC_PAT_NOTE,
        },
        "warnings": [w.model_dump(mode="json") for w in report.warnings],
        "findings": [f.model_dump(mode="json") for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "soc2_control",
            "generated_at_utc",
            "organization",
            "mode",
            "severity",
            "risk_score",
            "nhi_type",
            "identity_id",
            "name",
            "owner",
            "scope",
            "is_active",
            "created_at",
            "last_used_at",
            "expires_at",
            "rules_triggered",
            "remediation_url",
            "remediation_command",
        ]
    )
    gen_ts = _iso_or_empty(report.generated_at_utc)
    for f in report.findings:
        writer.writerow(
            [
                _csv_safe(cell)
                for cell in (
                    report.soc2_control,
                    gen_ts,
                    report.organization,
                    report.mode,
                    f.severity.value,
                    f.risk_score,
                    f.nhi_type.value,
                    f.identity_id,
                    f.name,
                    f.owner or "",
                    f.scope,
                    str(f.is_active).lower(),
                    _iso_or_empty(f.created_at),
                    _iso_or_empty(f.last_used_at),
                    _iso_or_empty(f.expires_at),
                    ",".join(s.code for s in f.signals),
                    f.remediation_url,
                    f.remediation_command or "",
                )
            ]
        )
    return buf.getvalue()


def _render_md(report: ScanReport) -> str:
    counts = severity_counts(report)
    members = str(report.members_count) if report.members_count is not None else "unavailable"
    lines = [
        f"# NHI Pre-Audit Report - `{report.organization}`",
        "",
        f"- **Control:** SOC 2 {report.soc2_control}",
        f"- **Scanner:** `nhi-check` v{report.scanner_version}",
        f"- **Generated (UTC):** `{_iso_or_empty(report.generated_at_utc)}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Active Members:** {members}",
        f"- **API Boundary:** {_CLASSIC_PAT_NOTE}",
        "",
        "## Severity Summary",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO | Total |",
        "| --- | --- | --- | --- | --- | --- |",
        (
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} "
            f"| {counts['LOW']} | {counts['INFO']} | {len(report.findings)} |"
        ),
        "",
    ]
    if report.warnings:
        lines.extend(["## Endpoint Warnings", ""])
        for w in report.warnings:
            lines.append(f"- `{w.status_code}` `{w.endpoint}`: {w.message}")
        lines.append("")

    lines.extend(
        [
            "## Findings",
            "",
            "| Severity | Score | Type | Identity | Owner | Scope | Last Used | Expires | Rules |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for f in report.findings:
        rules = ", ".join(s.code for s in f.signals) if f.signals else "-"
        lines.append(
            f"| {f.severity.value} | {f.risk_score} | `{f.nhi_type.value}` | {_md_cell(f.name)} "
            f"| {_md_cell(f.owner or '-')} | `{_md_cell(f.scope)}` | {_fmt_last_used(f)} "
            f"| {_fmt_expires(f)} | {_md_cell(rules)} |"
        )
    urgent = [f for f in report.findings if f.severity in {Severity.CRITICAL, Severity.HIGH}]
    if urgent:
        lines.extend(["", "## Manual Remediation (CRITICAL / HIGH)", ""])
        for f in urgent:
            lines.append(f"### {f.severity.value} ({f.risk_score}) - {f.name}")
            lines.append(f"- Settings URL: {f.remediation_url}")
            if f.remediation_command is not None:
                lines.append(f"- Command: `{f.remediation_command}`")
            else:
                lines.append("- Action: Uninstall/review via GitHub Settings UI")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def export_report(
    report: ScanReport,
    fmt: OutputFormat,
    output_path: Path | None = None,
) -> tuple[Path, Path, str]:
    """Write report in UTF-8 (LF) and create a sibling .sha256 checksum file."""
    ts = report.generated_at_utc.strftime("%Y%m%dT%H%M%SZ")
    target = output_path or Path(f"nhi-report-{report.organization}-{ts}.{fmt}")
    target.parent.mkdir(parents=True, exist_ok=True)

    content = {"json": _render_json, "csv": _render_csv, "md": _render_md}[fmt](report)
    raw = content.encode("utf-8")
    target.write_bytes(raw)

    digest = hashlib.sha256(raw).hexdigest()
    sha_path = target.with_name(f"{target.name}.sha256")
    sha_path.write_text(f"{digest}  {target.name}\n", encoding="utf-8", newline="\n")
    return target, sha_path, digest
