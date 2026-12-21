# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""DDL replay and rule evaluation (rls01..rls05) for PostgreSQL SQL migrations."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from tenant_guard.rls_audit.models import (
    ALL_RULES,
    DEFAULT_IGNORE_TABLES,
    AuditReport,
    Finding,
    MigrationCatalog,
    Statement,
)
from tenant_guard.rls_audit.parser import (
    IDENT_PART,
    QUALIFIED_IDENT,
    collect_sql_files,
    extract_balanced_parens,
    extract_search_path_schema,
    find_select_into_target,
    format_table_name,
    normalize_ident,
    normalize_routine_arg_types,
    parse_qualified_name,
    split_sql_statements,
    split_top_level_commas,
)

_SET_SESSION_SEARCH_PATH_RE = re.compile(
    r"^SET\s+(?:(?P<scope>LOCAL|SESSION)\s+)?search_path\s*(?:=|TO)\s*(?P<value>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_RESET_SESSION_SEARCH_PATH_RE = re.compile(
    r'^RESET\s+(?:"search_path"(?=\s|$)|(?:search_path|ALL)\b)', re.IGNORECASE
)
_TX_BEGIN_RE = re.compile(r"^(?:BEGIN(?:\s+(?:WORK|TRANSACTION))?|START\s+TRANSACTION)\b", re.IGNORECASE)
_TX_COMMIT_RE = re.compile(
    r"^(?:COMMIT|END)(?:\s+(?:WORK|TRANSACTION))?(?:\s+AND\s+(?:NO\s+)?CHAIN)?$", re.IGNORECASE
)
_TX_ROLLBACK_RE = re.compile(
    r"^(?:ROLLBACK|ABORT)(?:\s+(?:WORK|TRANSACTION))?(?:\s+AND\s+(?:NO\s+)?CHAIN)?$", re.IGNORECASE
)

_CREATE_TABLE_RE = re.compile(
    rf"^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?P<temp>TEMPORARY|TEMP)\s+|UNLOGGED\s+)?"
    rf"TABLE\s+(?P<if_not_exists>IF\s+NOT\s+EXISTS\s+)?(?P<name>{QUALIFIED_IDENT})(?=\s|\(|$)",
    re.IGNORECASE | re.DOTALL,
)
_SELECT_INTO_RE = re.compile(r"^SELECT\b", re.IGNORECASE)
_DROP_TABLE_RE = re.compile(r"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?P<rest>.+)$", re.IGNORECASE | re.DOTALL)
_ALTER_TABLE_RE = re.compile(
    rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<name>{QUALIFIED_IDENT})\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_RENAME_TO_RE = re.compile(rf"^RENAME\s+TO\s+(?P<new_name>{IDENT_PART})(?=\s|$)", re.IGNORECASE | re.DOTALL)
_SET_SCHEMA_RE = re.compile(
    rf"^SET\s+SCHEMA\s+(?P<new_schema>{IDENT_PART})(?=\s|$)", re.IGNORECASE | re.DOTALL
)
_RLS_ACTION_RE = re.compile(
    r"\b(?:(?P<toggle>ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY|"
    r"(?P<force>NO\s+FORCE|FORCE)\s+ROW\s+LEVEL\s+SECURITY)\b",
    re.IGNORECASE,
)

_CREATE_POLICY_RE = re.compile(
    rf"^CREATE\s+POLICY\s+(?P<policy>{IDENT_PART})\s+ON\s+(?P<table>{QUALIFIED_IDENT})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_POLICY_RE = re.compile(
    rf"^ALTER\s+POLICY\s+(?P<policy>{IDENT_PART})\s+ON\s+(?P<table>{QUALIFIED_IDENT})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_DROP_POLICY_RE = re.compile(
    rf"^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?P<policy>{IDENT_PART})\s+"
    rf"ON\s+(?P<table>{QUALIFIED_IDENT})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)
_POLICY_CLAUSE_SPLIT_RE = re.compile(r"\b(?:USING|WITH\s+CHECK)\b", re.IGNORECASE)
_POLICY_FOR_RE = re.compile(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_WITH_CHECK_RE = re.compile(r"\bWITH\s+CHECK\s*\(", re.IGNORECASE)

_CREATE_ROUTINE_RE = re.compile(
    rf"^CREATE\s+(?:OR\s+REPLACE\s+)?(?P<kind>FUNCTION|PROCEDURE)\s+(?P<name>{QUALIFIED_IDENT})\s*\(",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_ROUTINE_RE = re.compile(
    rf"^ALTER\s+(?P<kind>FUNCTION|PROCEDURE)\s+(?P<name>{QUALIFIED_IDENT})\s*\(", re.IGNORECASE | re.DOTALL
)
_DROP_ROUTINE_RE = re.compile(
    rf"^DROP\s+(?P<kind>FUNCTION|PROCEDURE)\s+(?:IF\s+EXISTS\s+)?(?P<name>{QUALIFIED_IDENT})\s*\(",
    re.IGNORECASE | re.DOTALL,
)
_SECURITY_DEFINER_RE = re.compile(r"\bSECURITY\s+DEFINER\b", re.IGNORECASE)
_SECURITY_INVOKER_RE = re.compile(r"\bSECURITY\s+INVOKER\b", re.IGNORECASE)
_SET_SEARCH_PATH_RE = re.compile(
    r'\bSET\s+(?:"search_path"|search_path)\s*(?:=|TO\b|FROM\s+CURRENT\b)', re.IGNORECASE
)
_RESET_SEARCH_PATH_RE = re.compile(
    r'\bRESET\s+(?:"search_path"(?=\s|$)|(?:search_path|ALL)\b)', re.IGNORECASE
)

_ROLE_STMT_RE = re.compile(
    rf"^(?P<verb>CREATE|ALTER)\s+(?P<kind>ROLE|USER)\s+(?P<name>{IDENT_PART})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_ROLE_CONFIG_REST_RE = re.compile(r"^\s*(?:RENAME\b|SET\b|RESET\b|IN\s+DATABASE\b)", re.IGNORECASE)
_BYPASSRLS_RE = re.compile(r"\bBYPASSRLS\b", re.IGNORECASE)
_SUPERUSER_RE = re.compile(r"\bSUPERUSER\b", re.IGNORECASE)


def parse_rules(raw: str) -> tuple[str, ...]:
    """Validate and normalize a comma-separated rule filter or 'all'."""
    cleaned = raw.strip().lower()
    if cleaned == "all":
        return ALL_RULES
    requested = [item.strip().lower() for item in cleaned.split(",") if item.strip()]
    if not requested:
        raise ValueError("rules must be 'all' or a comma-separated list of rule IDs (rls01..rls05)")
    unknown = sorted(set(requested) - set(ALL_RULES))
    if unknown:
        valid = ", ".join(ALL_RULES)
        raise ValueError(f"unknown rule ID(s): {', '.join(unknown)} (valid rules: {valid})")
    return tuple(rule for rule in ALL_RULES if rule in requested)


def parse_ignore_tables(raw: str | Iterable[str]) -> frozenset[str]:
    """Normalize a comma-separated string or iterable of table names to ignore in rls01 and rls02."""
    items = raw.split(",") if isinstance(raw, str) else raw
    entries: set[str] = set()
    for item in items:
        token = item.strip()
        if not token:
            continue
        schema, table = parse_qualified_name(token)
        entries.add(f"{schema}.{table}" if "." in token else table)
    return frozenset(entries)


def _handle_session_ddl(catalog: MigrationCatalog, stmt: Statement, text: str) -> bool:
    stripped = text.strip()
    if _TX_BEGIN_RE.match(stripped) is not None:
        catalog.begin_tx()
        return True
    if _TX_COMMIT_RE.match(stripped) is not None:
        catalog.commit_tx()
        return True
    if _TX_ROLLBACK_RE.match(stripped) is not None:
        catalog.rollback_tx()
        return True
    if _RESET_SESSION_SEARCH_PATH_RE.match(text) is not None:
        catalog.reset_search_path()
        return True
    set_match = _SET_SESSION_SEARCH_PATH_RE.match(text)
    if set_match is None:
        return False
    is_local = (set_match.group("scope") or "").upper() == "LOCAL"
    schema = extract_search_path_schema(set_match.group("value").strip(), stmt.string_literals)
    catalog.set_search_path(schema, is_local=is_local)
    return True


def _handle_alter_table(catalog: MigrationCatalog, key: tuple[str, str], rest: str, stmt: Statement) -> None:
    rename_match = _RENAME_TO_RE.match(rest)
    if rename_match is not None:
        catalog.rekey_table(key, (key[0], normalize_ident(rename_match.group("new_name"))))
        return
    schema_match = _SET_SCHEMA_RE.match(rest)
    if schema_match is not None:
        catalog.rekey_table(key, (normalize_ident(schema_match.group("new_schema")), key[1]))
        return
    actions = list(_RLS_ACTION_RE.finditer(rest))
    if actions:
        catalog.apply_rls_actions(key, actions, stmt)


def _handle_table_ddl(catalog: MigrationCatalog, stmt: Statement, text: str) -> bool:
    create_match = _CREATE_TABLE_RE.match(text)
    if create_match is not None:
        if not create_match.group("temp"):
            key = parse_qualified_name(create_match.group("name"), default_schema=catalog.default_schema)
            catalog.record_table_creation(key, stmt, if_not_exists=bool(create_match.group("if_not_exists")))
        return True
    if _SELECT_INTO_RE.match(text) is not None:
        into_target = find_select_into_target(text)
        if into_target is not None:
            is_temp, raw_name = into_target
            if not is_temp:
                key = parse_qualified_name(raw_name, default_schema=catalog.default_schema)
                catalog.record_table_creation(key, stmt, if_not_exists=False)
            return True
    drop_match = _DROP_TABLE_RE.match(text)
    if drop_match is not None:
        rest = re.sub(r"\s+(?:CASCADE|RESTRICT)\s*$", "", drop_match.group("rest"), flags=re.IGNORECASE)
        for item in split_top_level_commas(rest):
            if item:
                catalog.drop_table(parse_qualified_name(item, default_schema=catalog.default_schema))
        return True
    alter_match = _ALTER_TABLE_RE.match(text)
    if alter_match is not None:
        key = parse_qualified_name(alter_match.group("name"), default_schema=catalog.default_schema)
        _handle_alter_table(catalog, key, alter_match.group("rest"), stmt)
        return True
    return False


def _handle_policy_ddl(catalog: MigrationCatalog, stmt: Statement, text: str) -> bool:
    create_match = _CREATE_POLICY_RE.match(text)
    if create_match is not None:
        rest = create_match.group("rest")
        header = _POLICY_CLAUSE_SPLIT_RE.split(rest, maxsplit=1)[0]
        for_match = _POLICY_FOR_RE.search(header)
        catalog.upsert_policy(
            parse_qualified_name(create_match.group("table"), default_schema=catalog.default_schema),
            normalize_ident(create_match.group("policy")),
            command=for_match.group(1).upper() if for_match is not None else "ALL",
            has_with_check=_WITH_CHECK_RE.search(rest) is not None,
            stmt=stmt,
        )
        return True
    alter_match = _ALTER_POLICY_RE.match(text)
    if alter_match is not None:
        rest = alter_match.group("rest").strip()
        rename_match = _RENAME_TO_RE.match(rest)
        catalog.alter_policy(
            parse_qualified_name(alter_match.group("table"), default_schema=catalog.default_schema),
            normalize_ident(alter_match.group("policy")),
            new_name=normalize_ident(rename_match.group("new_name")) if rename_match else None,
            added_with_check=_WITH_CHECK_RE.search(rest) is not None,
        )
        return True
    drop_match = _DROP_POLICY_RE.match(text)
    if drop_match is not None:
        table_key = parse_qualified_name(drop_match.group("table"), default_schema=catalog.default_schema)
        catalog.policies.pop((table_key, normalize_ident(drop_match.group("policy"))), None)
        return True
    return False


def _parse_routine_sig(
    match: re.Match[str], text: str, default_schema: str
) -> tuple[tuple[str, tuple[str, str], tuple[str, ...]], str]:
    kind = match.group("kind").upper()
    key = parse_qualified_name(match.group("name"), default_schema=default_schema)
    params, remainder = extract_balanced_parens(text, match.end() - 1)
    return (kind, key, normalize_routine_arg_types(params)), remainder


def _handle_routine_ddl(catalog: MigrationCatalog, stmt: Statement, text: str) -> bool:
    create_match = _CREATE_ROUTINE_RE.match(text)
    if create_match is not None:
        sig_key, remainder = _parse_routine_sig(create_match, text, catalog.default_schema)
        catalog.upsert_routine(
            sig_key,
            display_name=format_table_name(sig_key[1]),
            is_security_definer=_SECURITY_DEFINER_RE.search(remainder) is not None,
            has_search_path=_SET_SEARCH_PATH_RE.search(remainder) is not None,
            stmt=stmt,
        )
        return True
    alter_match = _ALTER_ROUTINE_RE.match(text)
    if alter_match is not None:
        sig_key, remainder = _parse_routine_sig(alter_match, text, catalog.default_schema)
        sec_def = (
            True
            if _SECURITY_DEFINER_RE.search(remainder)
            else (False if _SECURITY_INVOKER_RE.search(remainder) else None)
        )
        has_sp = (
            False
            if _RESET_SEARCH_PATH_RE.search(remainder)
            else (True if _SET_SEARCH_PATH_RE.search(remainder) else None)
        )
        catalog.alter_routine(sig_key, security_definer=sec_def, search_path=has_sp)
        return True
    drop_match = _DROP_ROUTINE_RE.match(text)
    if drop_match is not None:
        sig_key, _ = _parse_routine_sig(drop_match, text, catalog.default_schema)
        catalog.routines.pop(sig_key, None)
        return True
    return False


def _handle_role_ddl(catalog: MigrationCatalog, stmt: Statement, text: str) -> None:
    role_match = _ROLE_STMT_RE.match(text)
    if role_match is None or _ROLE_CONFIG_REST_RE.match(role_match.group("rest")) is not None:
        return
    rest = role_match.group("rest")
    grants = [g for g, rx in (("BYPASSRLS", _BYPASSRLS_RE), ("SUPERUSER", _SUPERUSER_RE)) if rx.search(rest)]
    if grants:
        catalog.record_role_grants(
            verb=role_match.group("verb").upper(),
            kind=role_match.group("kind").upper(),
            role_name=normalize_ident(role_match.group("name")),
            grants=grants,
            stmt=stmt,
        )


def process_statement(catalog: MigrationCatalog, stmt: Statement) -> None:
    """Apply a single top-level SQL statement to ``catalog``."""
    text = stmt.text
    if (
        _handle_session_ddl(catalog, stmt, text)
        or _handle_table_ddl(catalog, stmt, text)
        or _handle_policy_ddl(catalog, stmt, text)
        or _handle_routine_ddl(catalog, stmt, text)
    ):
        return
    _handle_role_ddl(catalog, stmt, text)


def evaluate_catalog(catalog: MigrationCatalog, active_rules: frozenset[str]) -> tuple[int, list[Finding]]:
    """Evaluate active security rules against the replayed ``catalog``."""
    findings: list[Finding] = []
    tables_checked = 0

    for key, state in catalog.tables.items():
        if catalog.is_ignored_table(key):
            continue
        tables_checked += 1
        label = format_table_name(key)

        if "rls01" in active_rules:
            if state.disabled_at is not None and not state.rls_enabled:
                msg = (
                    f"Table '{label}' runs DISABLE ROW LEVEL SECURITY without re-enabling row-level security."
                )
                findings.append(Finding("rls01", state.disabled_at[0], state.disabled_at[1], label, msg))
            elif state.created and not state.rls_enabled:
                msg = f"Table '{label}' is created without ENABLE ROW LEVEL SECURITY."
                findings.append(Finding("rls01", state.created_file, state.created_line, label, msg))

        if "rls02" in active_rules:
            if state.no_force_at is not None and not state.rls_forced:
                msg = (
                    f"Table '{label}' runs NO FORCE ROW LEVEL SECURITY, "
                    "which lets the table owner bypass RLS policies."
                )
                findings.append(Finding("rls02", state.no_force_at[0], state.no_force_at[1], label, msg))
            elif (state.created or state.rls_enabled) and not state.rls_forced:
                loc_f, loc_l = (
                    (state.created_file, state.created_line)
                    if state.created
                    else (state.rls_file, state.rls_line)
                )
                msg = (
                    f"Table '{label}' is missing FORCE ROW LEVEL SECURITY, "
                    "which lets the table owner bypass RLS policies."
                )
                findings.append(Finding("rls02", loc_f, loc_l, label, msg))

    if "rls03" in active_rules:
        for pol in catalog.policies.values():
            if pol.command in ("ALL", "INSERT", "UPDATE") and not pol.has_with_check:
                label = format_table_name(pol.table_key)
                msg = (
                    f"Policy '{pol.policy_name}' on table '{label}' covers "
                    f"FOR {pol.command} writes without a WITH CHECK clause."
                )
                findings.append(Finding("rls03", pol.file, pol.line, f"{label}.{pol.policy_name}", msg))

    if "rls04" in active_rules:
        for routine in catalog.routines.values():
            if routine.is_security_definer and not routine.has_search_path:
                msg = (
                    f"SECURITY DEFINER {routine.kind} '{routine.display_name}' "
                    "is missing a SET search_path clause."
                )
                findings.append(Finding("rls04", routine.file, routine.line, routine.display_name, msg))

    if "rls05" in active_rules:
        findings.extend(catalog.role_findings)

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id, f.target))
    return tables_checked, findings


def audit_sql_sources(
    sources: Sequence[tuple[str, str]],
    *,
    rules: Iterable[str] = ALL_RULES,
    ignore_tables: Iterable[str] = DEFAULT_IGNORE_TABLES,
) -> AuditReport:
    """Audit an ordered sequence of ``(label, sql_text)`` migration sources."""
    requested_rules = set(rules)
    active_rules = tuple(rule for rule in ALL_RULES if rule in requested_rules)
    catalog = MigrationCatalog(ignore_tables=parse_ignore_tables(ignore_tables))
    for label, sql_text in sources:
        for stmt in split_sql_statements(sql_text, filename=label):
            process_statement(catalog, stmt)

    tables_checked, findings = evaluate_catalog(catalog, frozenset(active_rules))
    finding_count = len(findings)
    passed = finding_count == 0
    files_scanned = len(sources)
    summary = (
        f"Audited {files_scanned} SQL file(s) and {tables_checked} table(s): {finding_count} finding(s)."
    )
    return AuditReport(
        passed=passed,
        status="pass" if passed else "fail",
        files_scanned=files_scanned,
        tables_checked=tables_checked,
        finding_count=finding_count,
        rules=active_rules,
        findings=tuple(findings),
        summary=summary,
    )


def audit_paths(
    paths: Sequence[Path],
    *,
    rules: Iterable[str] = ALL_RULES,
    ignore_tables: Iterable[str] = DEFAULT_IGNORE_TABLES,
) -> AuditReport:
    """Audit one or more SQL files or directories sorted lexicographically."""
    files = collect_sql_files(paths)
    if not files:
        raise FileNotFoundError("no .sql migration files found in the provided path(s)")
    sources = [(file.as_posix(), file.read_text(encoding="utf-8")) for file in files]
    return audit_sql_sources(sources, rules=rules, ignore_tables=ignore_tables)
