# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Backwards-compatible entrypoint and isolated stdlib runner for ``tenant_guard.rls_audit``."""

from __future__ import annotations

import sys
import types
from pathlib import Path

if not __package__:
    # Isolated execution (`python -I -S src/tenant_guard/rls_migration_audit.py`) runs
    # without third-party site-packages, so register a lightweight parent package entry
    # rather than executing `tenant_guard/__init__.py`.
    _pkg = types.ModuleType("tenant_guard")
    _pkg.__dict__["__path__"] = [str(Path(__file__).resolve().parent)]
    sys.modules.setdefault("tenant_guard", _pkg)

# fmt: off
from tenant_guard.rls_audit import (  # isort: skip
    ALL_RULES, DEFAULT_IGNORE_TABLES, DEMO_SECURE_SQL, DEMO_VULNERABLE_SQL, RULE_TITLES,
    AuditReport, Finding, Statement, audit_paths, audit_sql_sources, build_parser,
    collect_sql_files, format_markdown_summary, format_text_report, main,
    parse_ignore_tables, parse_rules, split_sql_statements, write_github_output,
    write_github_step_summary,
)

__all__ = [
    "ALL_RULES", "DEFAULT_IGNORE_TABLES", "DEMO_SECURE_SQL", "DEMO_VULNERABLE_SQL",
    "RULE_TITLES", "AuditReport", "Finding", "Statement", "audit_paths", "audit_sql_sources",
    "build_parser", "collect_sql_files", "format_markdown_summary", "format_text_report",
    "main", "parse_ignore_tables", "parse_rules", "split_sql_statements",
    "write_github_output", "write_github_step_summary",
]
# fmt: on

if __name__ == "__main__":
    raise SystemExit(main())
