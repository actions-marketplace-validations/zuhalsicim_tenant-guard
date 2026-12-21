# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Command-line interface for the PostgreSQL RLS migration auditor (pg-rls-audit)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from tenant_guard.rls_audit.models import (
    DEFAULT_IGNORE_TABLES,
    DEMO_SECURE_SQL,
    DEMO_VULNERABLE_SQL,
    RULE_TITLES,
)
from tenant_guard.rls_audit.reporter import (
    emit_report,
    format_text_report,
    write_github_output,
    write_github_step_summary,
)
from tenant_guard.rls_audit.rules import audit_paths, audit_sql_sources, parse_rules


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``pg-rls-audit`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="pg-rls-audit",
        description=(
            "Audit PostgreSQL SQL migrations for missing RLS, FORCE RLS, WITH CHECK clauses, "
            "search_path locks, and BYPASSRLS or SUPERUSER roles."
        ),
    )
    parser.add_argument(
        "--path",
        action="extend",
        nargs="+",
        default=[],
        help="SQL migration file or directory to audit (may be passed multiple times).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in hardened and vulnerable migration examples.",
    )
    parser.add_argument(
        "--rules",
        default="all",
        help="Comma-separated rule subset (rls01,rls02,rls03,rls04,rls05) or 'all' (default: all).",
    )
    parser.add_argument(
        "--ignore-tables",
        default=",".join(DEFAULT_IGNORE_TABLES),
        help=(
            "Comma-separated table names excluded from rls01 and rls02 "
            f"(default: {','.join(DEFAULT_IGNORE_TABLES)})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print structured JSON output to stdout.",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append GitHub Actions step outputs to this file.",
    )
    parser.add_argument(
        "--github-step-summary",
        type=Path,
        default=None,
        help="Append a Markdown audit summary to this file.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="Exit with code 1 when any finding is reported (default for --path).",
    )
    mode_group.add_argument(
        "--warn-only",
        action="store_true",
        help="Exit with code 0 even when findings are reported (default for --demo).",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, out: TextIO | None = None, err: TextIO | None = None) -> int:
    """Run ``pg-rls-audit`` from CLI arguments and return an exit status code."""
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.demo and args.path:
        print("error: pass either --path or --demo, not both", file=stderr)
        return 2
    if not args.demo and not args.path:
        print("error: provide --path <file-or-dir> or --demo", file=stderr)
        return 2

    try:
        rules = parse_rules(args.rules)
    except ValueError as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    ignore_tables = tuple(item.strip() for item in args.ignore_tables.split(",") if item.strip())

    if args.demo:
        secure_report = audit_sql_sources(
            [("demo_hardened.sql", DEMO_SECURE_SQL)],
            rules=rules,
            ignore_tables=ignore_tables,
        )
        vulnerable_report = audit_sql_sources(
            [("demo_vulnerable.sql", DEMO_VULNERABLE_SQL)],
            rules=rules,
            ignore_tables=ignore_tables,
        )
        if args.json_output:
            payload = {
                "rule_titles": {rule: RULE_TITLES[rule] for rule in rules},
                "hardened": secure_report.to_dict(),
                "vulnerable": vulnerable_report.to_dict(),
            }
            print(json.dumps(payload, indent=2), file=stdout)
        else:
            print(format_text_report(secure_report, title="Demo 1: Hardened migration"), file=stdout)
            print("", file=stdout)
            print(format_text_report(vulnerable_report, title="Demo 2: Vulnerable migration"), file=stdout)
        if args.github_output is not None:
            write_github_output(args.github_output, vulnerable_report)
        if args.github_step_summary is not None:
            write_github_step_summary(args.github_step_summary, vulnerable_report)
        if args.fail_on_finding and not vulnerable_report.passed:
            return 1
        return 0

    try:
        report = audit_paths(
            [Path(item) for item in args.path],
            rules=rules,
            ignore_tables=ignore_tables,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    emit_report(
        report,
        json_output=args.json_output,
        github_output=args.github_output,
        github_step_summary=args.github_step_summary,
        out=stdout,
    )
    if args.warn_only:
        return 0
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
