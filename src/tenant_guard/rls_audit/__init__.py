# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Pure-Python PostgreSQL row-level security (RLS) migration auditor subpackage."""

from tenant_guard.rls_audit.cli import build_parser, main
from tenant_guard.rls_audit.models import (
    ALL_RULES,
    DEFAULT_IGNORE_TABLES,
    DEMO_SECURE_SQL,
    DEMO_VULNERABLE_SQL,
    RULE_TITLES,
    AuditReport,
    Finding,
    Statement,
)
from tenant_guard.rls_audit.parser import collect_sql_files, split_sql_statements
from tenant_guard.rls_audit.reporter import (
    format_markdown_summary,
    format_text_report,
    write_github_output,
    write_github_step_summary,
)
from tenant_guard.rls_audit.rules import (
    audit_paths,
    audit_sql_sources,
    parse_ignore_tables,
    parse_rules,
)

__all__ = [
    "ALL_RULES",
    "DEFAULT_IGNORE_TABLES",
    "DEMO_SECURE_SQL",
    "DEMO_VULNERABLE_SQL",
    "RULE_TITLES",
    "AuditReport",
    "Finding",
    "Statement",
    "audit_paths",
    "audit_sql_sources",
    "build_parser",
    "collect_sql_files",
    "format_markdown_summary",
    "format_text_report",
    "main",
    "parse_ignore_tables",
    "parse_rules",
    "split_sql_statements",
    "write_github_output",
    "write_github_step_summary",
]
