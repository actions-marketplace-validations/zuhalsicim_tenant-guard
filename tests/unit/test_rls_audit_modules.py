# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for modular ``tenant_guard.rls_audit`` submodules, CLI, and isolated runtime."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import tenant_guard.rls_migration_audit as legacy_audit
from tenant_guard.rls_audit import cli, models, parser, reporter, rules

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "src" / "tenant_guard" / "rls_migration_audit.py"


def test_modular_subpackage_and_legacy_shim_exports_match() -> None:
    assert legacy_audit.main is cli.main
    assert legacy_audit.build_parser is cli.build_parser
    assert legacy_audit.split_sql_statements is parser.split_sql_statements
    assert legacy_audit.collect_sql_files is parser.collect_sql_files
    assert legacy_audit.audit_sql_sources is rules.audit_sql_sources
    assert legacy_audit.audit_paths is rules.audit_paths
    assert legacy_audit.parse_rules is rules.parse_rules
    assert legacy_audit.parse_ignore_tables is rules.parse_ignore_tables
    assert legacy_audit.format_text_report is reporter.format_text_report
    assert legacy_audit.format_markdown_summary is reporter.format_markdown_summary
    assert legacy_audit.write_github_output is reporter.write_github_output
    assert legacy_audit.write_github_step_summary is reporter.write_github_step_summary
    assert legacy_audit.AuditReport is models.AuditReport
    assert legacy_audit.Finding is models.Finding
    assert legacy_audit.Statement is models.Statement

    assert parser.normalize_routine_arg_types("amount int4, tags varchar(32)[], OUT ok bool") == (
        "integer",
        "character varying[]",
    )
    clean_report = rules.audit_sql_sources([("hardened.sql", models.DEMO_SECURE_SQL)])
    md = reporter.format_markdown_summary(clean_report)
    assert "All checked migrations satisfy the selected RLS rules." in md


def test_cli_flags_json_github_outputs_and_exit_codes(tmp_path: Path) -> None:
    vuln_file = tmp_path / "vuln.sql"
    vuln_file.write_text(models.DEMO_VULNERABLE_SQL, encoding="utf-8")
    gh_out = tmp_path / "gh_output.txt"
    gh_summary = tmp_path / "gh_summary.md"

    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = cli.main(
        [
            "--path",
            str(vuln_file),
            "--json",
            "--warn-only",
            "--github-output",
            str(gh_out),
            "--github-step-summary",
            str(gh_summary),
        ],
        out=stdout,
        err=stderr,
    )
    assert rc == 0
    assert stderr.getvalue() == ""
    parsed = json.loads(stdout.getvalue())
    assert parsed["status"] == "fail"
    assert parsed["passed"] is False
    assert parsed["finding_count"] == 5

    out_lines = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert out_lines["status"] == "fail"
    assert out_lines["passed"] == "false"
    assert out_lines["files_scanned"] == "1"
    assert out_lines["tables_checked"] == "1"
    assert out_lines["finding_count"] == "5"
    assert "5 finding(s)" in out_lines["summary"]

    summary_md = gh_summary.read_text(encoding="utf-8")
    assert "## Postgres RLS Migration Guard" in summary_md
    assert "`rls01`" in summary_md
    assert "`rls05`" in summary_md

    rc_fail = cli.main(["--path", str(vuln_file)], out=io.StringIO(), err=io.StringIO())
    assert rc_fail == 1

    demo_out = io.StringIO()
    assert cli.main(["--demo"], out=demo_out, err=io.StringIO()) == 0
    assert "Demo 1: Hardened migration" in demo_out.getvalue()
    assert "Demo 2: Vulnerable migration" in demo_out.getvalue()

    demo_json = io.StringIO()
    assert cli.main(["--demo", "--json", "--fail-on-finding"], out=demo_json, err=io.StringIO()) == 1
    demo_payload = json.loads(demo_json.getvalue())
    assert demo_payload["hardened"]["passed"] is True
    assert demo_payload["vulnerable"]["finding_count"] == 5


def test_cli_error_paths(tmp_path: Path) -> None:
    err_missing_arg = io.StringIO()
    assert cli.main([], out=io.StringIO(), err=err_missing_arg) == 2
    assert "provide --path" in err_missing_arg.getvalue()

    err_both = io.StringIO()
    assert cli.main(["--demo", "--path", str(tmp_path)], out=io.StringIO(), err=err_both) == 2
    assert "not both" in err_both.getvalue()

    err_rule = io.StringIO()
    assert cli.main(["--demo", "--rules", "rls99"], out=io.StringIO(), err=err_rule) == 2
    assert "unknown rule" in err_rule.getvalue()

    err_not_found = io.StringIO()
    assert cli.main(["--path", str(tmp_path / "missing.sql")], out=io.StringIO(), err=err_not_found) == 2
    assert "does not exist" in err_not_found.getvalue()


def test_isolated_stdlib_only_execution(tmp_path: Path) -> None:
    """Running via ``python -I -S`` proves zero third-party or site-package imports at runtime."""
    clean_sql = tmp_path / "001_clean.sql"
    clean_sql.write_text(models.DEMO_SECURE_SQL, encoding="utf-8")

    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", str(SCRIPT_PATH), "--path", str(clean_sql), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["finding_count"] == 0


def test_unicode_identifiers_dollar_in_ident_and_select_into() -> None:
    sql = """\
SELECT 1 AS net$usd$;
CREATE TABLE órdenes (id int);
SELECT 1 INTO TABLE daily_totals;
SELECT 1 INTO TEMP TABLE scratch_totals;
"""
    report = rules.audit_sql_sources([("unicode.sql", sql)])
    found = {(f.rule_id, f.target) for f in report.findings}
    assert found == {
        ("rls01", "órdenes"),
        ("rls02", "órdenes"),
        ("rls01", "daily_totals"),
        ("rls02", "daily_totals"),
    }


def test_search_path_set_schema_policy_rename_and_routine_identity() -> None:
    sql = """\
SET search_path TO app, public;
CREATE TABLE app.orders (id int);
ALTER TABLE orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY p ON orders FOR UPDATE USING (true);
ALTER POLICY p ON orders RENAME TO p_current;
ALTER POLICY p_current ON app.orders WITH CHECK (true);

RESET search_path;
CREATE TABLE moved_tbl (id int);
ALTER TABLE moved_tbl SET SCHEMA app;
ALTER TABLE app.moved_tbl ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE FUNCTION calc_fee(amount integer) RETURNS integer LANGUAGE sql
SECURITY DEFINER SET search_path = pg_catalog AS $$ SELECT amount; $$;
ALTER FUNCTION calc_fee(int) RESET "search_path";

ALTER TABLE IF EXISTS fresh_tbl ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE fresh_tbl (id int);
"""
    report = rules.audit_sql_sources([("advanced.sql", sql)])
    found = {(f.rule_id, f.target) for f in report.findings}
    assert found == {
        ("rls04", "calc_fee"),
        ("rls01", "fresh_tbl"),
        ("rls02", "fresh_tbl"),
    }


def test_multi_path_lexicographic_order_iterator_rules_empty_dir_and_quoted_ignore(tmp_path: Path) -> None:
    f1 = tmp_path / "001_create.sql"
    f2 = tmp_path / "002_harden.sql"
    f1.write_text(
        "CREATE TABLE items (id int);\nALTER TABLE items DISABLE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )
    f2.write_text(
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )

    report = rules.audit_paths([f2, f1])
    assert report.passed is True

    vuln_iter = rules.audit_sql_sources([("v.sql", models.DEMO_VULNERABLE_SQL)], rules=iter(("rls05",)))
    assert vuln_iter.rules == ("rls05",)
    assert [f.rule_id for f in vuln_iter.findings] == ["rls05"]

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    err_empty = io.StringIO()
    assert cli.main(["--path", str(empty_dir)], out=io.StringIO(), err=err_empty) == 2
    assert "no .sql migration files found" in err_empty.getvalue()

    quoted_sql = tmp_path / "quoted.sql"
    quoted_sql.write_text('CREATE TABLE "AuditLog" (id int);\n', encoding="utf-8")
    assert (
        cli.main(
            ["--path", str(quoted_sql), "--ignore-tables", '"AuditLog"'],
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    assert (
        rules.audit_sql_sources(
            [("q.sql", 'CREATE TABLE "AuditLog" (id int);\n')],
            ignore_tables=frozenset({'"AuditLog"'}),
        ).passed
        is True
    )


def test_set_local_search_path_resets_on_commit_and_quoted_into_alias_ignored() -> None:
    sql = """\
CREATE TABLE public.orders (id int);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE app.orders (id int);
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

BEGIN;
SET LOCAL search_path TO app;
COMMIT;

ALTER TABLE orders DISABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;

SELECT 1 AS "INTO phantom label";
"""
    report = rules.audit_sql_sources([("tx.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [("rls01", "orders")]


def test_rollback_restores_session_search_path_and_quoted_search_path_values() -> None:
    sql = """\
CREATE TABLE public.orders (id int);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE app.orders (id int);
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

BEGIN;
SET search_path TO app;
ROLLBACK;

ALTER TABLE orders DISABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;

SET search_path = '$user', 'app';
CREATE TABLE invoices (id int);
ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
"""
    report = rules.audit_sql_sources([("tx_rollback.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [("rls01", "orders")]
