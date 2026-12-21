# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Programmatic PostgreSQL RLS migration audit example using ``tenant_guard``."""

from __future__ import annotations

from tenant_guard.rls_audit import ALL_RULES, audit_sql_sources, format_text_report
from tenant_guard.tenancy.rls import enable_rls_ddl


def build_hardened_migration() -> str:
    """Build a hardened tenant-table SQL migration using ``enable_rls_ddl``."""
    ddl_statements = [
        """CREATE TABLE clinical_notes (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    body text NOT NULL
)""",
        *enable_rls_ddl("clinical_notes"),
        """CREATE OR REPLACE FUNCTION current_app_tenant()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '');
$$""",
        "CREATE ROLE tg_runtime LOGIN NOSUPERUSER NOBYPASSRLS",
    ]
    return ";\n\n".join(ddl_statements) + ";\n"


VULNERABLE_MIGRATION = """\
CREATE TABLE billing_ledgers (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    amount_cents bigint NOT NULL
);

CREATE POLICY billing_read_write ON billing_ledgers
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE FUNCTION summarize_ledgers()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
AS $$
    SELECT COALESCE(sum(amount_cents), 0) FROM billing_ledgers;
$$;

CREATE ROLE analytics_etl LOGIN BYPASSRLS;
"""


def main() -> int:
    hardened_sql = build_hardened_migration()
    hardened_report = audit_sql_sources([("001_hardened_clinical_notes.sql", hardened_sql)])
    assert hardened_report.passed, f"Expected hardened migration to pass: {hardened_report.findings}"
    assert hardened_report.finding_count == 0
    assert hardened_report.tables_checked == 1

    vulnerable_report = audit_sql_sources([("002_vulnerable_billing.sql", VULNERABLE_MIGRATION)])
    assert not vulnerable_report.passed, "Expected vulnerable migration to fail"
    triggered_rules = tuple(finding.rule_id for finding in vulnerable_report.findings)
    assert triggered_rules == ALL_RULES, f"Expected all five rules, got {triggered_rules}"

    print(format_text_report(hardened_report, title="Example 1: Hardened migration"))
    print()
    print(format_text_report(vulnerable_report, title="Example 2: Vulnerable migration"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
