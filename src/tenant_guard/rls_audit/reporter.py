# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Text, JSON, Markdown, and GitHub Actions reporting for PostgreSQL RLS migration audits."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from tenant_guard.rls_audit.models import AuditReport


def format_text_report(report: AuditReport, *, title: str | None = None) -> str:
    """Format an ``AuditReport`` as plain human-readable console lines."""
    lines: list[str] = []
    if title:
        lines.append(title)
    lines.append(f"[{report.status.upper()}] {report.summary}")
    for finding in report.findings:
        lines.append(
            f"  - {finding.rule_id} {finding.file}:{finding.line} ({finding.target}): {finding.message}"
        )
    return "\n".join(lines)


def format_markdown_summary(report: AuditReport) -> str:
    """Format an ``AuditReport`` as a GitHub Actions Markdown step summary."""
    lines = [
        "## Postgres RLS Migration Guard",
        "",
        f"- **Status:** `{report.status}`",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Tables checked:** {report.tables_checked}",
        f"- **Findings:** {report.finding_count}",
        f"- **Rules:** `{', '.join(report.rules)}`",
        "",
    ]
    if report.findings:
        lines += [
            "| Rule | File | Line | Target | Issue |",
            "|---|---|---|---|---|",
        ]
        for finding in report.findings:
            msg = finding.message.replace("|", "\\|")
            lines.append(
                f"| `{finding.rule_id}` | `{finding.file}` | {finding.line} | `{finding.target}` | {msg} |"
            )
    else:
        lines.append("All checked migrations satisfy the selected RLS rules.")
    lines.append("")
    return "\n".join(lines)


def write_github_output(output_path: Path, report: AuditReport) -> None:
    """Append GitHub Actions output key-value pairs to ``output_path``."""
    safe_summary = " ".join(report.summary.splitlines())
    pairs = [
        ("status", report.status),
        ("passed", "true" if report.passed else "false"),
        ("files_scanned", str(report.files_scanned)),
        ("tables_checked", str(report.tables_checked)),
        ("finding_count", str(report.finding_count)),
        ("summary", safe_summary),
    ]
    payload = "".join(f"{key}={value}\n" for key, value in pairs)
    with output_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)


def write_github_step_summary(summary_path: Path, report: AuditReport) -> None:
    """Append a Markdown summary to ``GITHUB_STEP_SUMMARY``."""
    with summary_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(format_markdown_summary(report))


def emit_report(
    report: AuditReport,
    *,
    json_output: bool,
    github_output: Path | None,
    github_step_summary: Path | None,
    out: TextIO,
) -> None:
    """Write ``report`` to ``out`` and optional GitHub Actions files."""
    if json_output:
        print(json.dumps(report.to_dict(), indent=2), file=out)
    else:
        print(format_text_report(report), file=out)
    if github_output is not None:
        write_github_output(github_output, report)
    if github_step_summary is not None:
        write_github_step_summary(github_step_summary, report)
