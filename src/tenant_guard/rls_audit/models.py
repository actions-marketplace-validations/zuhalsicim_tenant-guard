# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Data models, rule metadata, and state catalog for PostgreSQL RLS migration auditing."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import re

ALL_RULES: tuple[str, ...] = ("rls01", "rls02", "rls03", "rls04", "rls05")

DEFAULT_IGNORE_TABLES: tuple[str, ...] = (
    "alembic_version",
    "schema_migrations",
    "flyway_schema_history",
    "spatial_ref_sys",
)

RULE_TITLES: dict[str, str] = {
    "rls01": "Enable row-level security on application tables",
    "rls02": "Force row-level security for table owners",
    "rls03": "Require WITH CHECK on write-capable RLS policies",
    "rls04": "Lock search_path on SECURITY DEFINER routines",
    "rls05": "Forbid BYPASSRLS and SUPERUSER role grants",
}

DEMO_SECURE_SQL = """\
CREATE TABLE usage_records (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    tokens integer NOT NULL
);

ALTER TABLE usage_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON usage_records
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE OR REPLACE FUNCTION current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '');
$$;

CREATE ROLE app_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
"""

DEMO_VULNERABLE_SQL = """\
CREATE TABLE tenant_invoices (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    amount_cents integer NOT NULL
);

CREATE POLICY invoices_policy ON tenant_invoices
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE OR REPLACE FUNCTION count_tenant_invoices()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
AS $$
    SELECT count(*) FROM tenant_invoices;
$$;

CREATE ROLE reporting_worker LOGIN BYPASSRLS;
"""


@dataclass(frozen=True)
class Statement:
    """A single top-level SQL statement with comments and string bodies masked."""

    file: str
    line: int
    text: str
    string_literals: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """A single security finding emitted by the migration auditor."""

    rule_id: str
    file: str
    line: int
    target: str
    message: str


@dataclass(frozen=True)
class AuditReport:
    """Structured result of auditing one or more SQL migration sources."""

    passed: bool
    status: str
    files_scanned: int
    tables_checked: int
    finding_count: int
    rules: tuple[str, ...]
    findings: tuple[Finding, ...]
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "passed": self.passed,
            "files_scanned": self.files_scanned,
            "tables_checked": self.tables_checked,
            "finding_count": self.finding_count,
            "rules": list(self.rules),
            "summary": self.summary,
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass
class TableState:
    """Accumulated RLS posture for a single schema-qualified PostgreSQL table."""

    created: bool = False
    created_file: str = ""
    created_line: int = 0
    rls_enabled: bool = False
    rls_forced: bool = False
    rls_file: str = ""
    rls_line: int = 0
    disabled_at: tuple[str, int] | None = None
    no_force_at: tuple[str, int] | None = None


@dataclass
class PolicyState:
    """Accumulated metadata for a PostgreSQL row-level security policy."""

    table_key: tuple[str, str]
    policy_name: str
    command: str
    has_with_check: bool
    file: str
    line: int


@dataclass
class RoutineState:
    """Accumulated security metadata for a PostgreSQL function or procedure."""

    kind: str
    display_name: str
    is_security_definer: bool
    has_search_path: bool
    file: str
    line: int


@dataclass
class MigrationCatalog:
    """Mutable schema state tracked across an ordered sequence of SQL migration statements."""

    ignore_tables: frozenset[str]
    session_schema: str = "public"
    local_schema: str | None = None
    tx_saved_session_schema: str | None = None
    tables: dict[tuple[str, str], TableState] = field(default_factory=dict)
    policies: dict[tuple[tuple[str, str], str], PolicyState] = field(default_factory=dict)
    routines: dict[tuple[str, tuple[str, str], tuple[str, ...]], RoutineState] = field(default_factory=dict)
    role_findings: list[Finding] = field(default_factory=list)

    @property
    def default_schema(self) -> str:
        return self.local_schema if self.local_schema is not None else self.session_schema

    def is_ignored_table(self, key: tuple[str, str]) -> bool:
        schema, table = key
        return table in self.ignore_tables or f"{schema}.{table}" in self.ignore_tables

    def begin_tx(self) -> None:
        if self.tx_saved_session_schema is None:
            self.tx_saved_session_schema = self.session_schema

    def commit_tx(self) -> None:
        self.local_schema = None
        self.tx_saved_session_schema = None

    def rollback_tx(self) -> None:
        if self.tx_saved_session_schema is not None:
            self.session_schema = self.tx_saved_session_schema
        self.local_schema = None
        self.tx_saved_session_schema = None

    def reset_search_path(self) -> None:
        self.session_schema = "public"
        self.local_schema = None

    def set_search_path(self, schema: str, *, is_local: bool) -> None:
        if is_local:
            self.local_schema = schema
        else:
            self.session_schema = schema
            self.local_schema = None

    def rekey_table(self, old_key: tuple[str, str], new_key: tuple[str, str]) -> None:
        if old_key not in self.tables:
            return
        self.tables[new_key] = self.tables.pop(old_key)
        for pol_key in [k for k in self.policies if k[0] == old_key]:
            pol = self.policies.pop(pol_key)
            pol.table_key = new_key
            self.policies[(new_key, pol.policy_name)] = pol

    def record_table_creation(self, key: tuple[str, str], stmt: Statement, *, if_not_exists: bool) -> None:
        if if_not_exists and key in self.tables:
            existing = self.tables[key]
            if not existing.created:
                existing.created = True
                existing.created_file = stmt.file
                existing.created_line = stmt.line
            return
        self.tables[key] = TableState(created=True, created_file=stmt.file, created_line=stmt.line)

    def drop_table(self, key: tuple[str, str]) -> None:
        self.tables.pop(key, None)
        for pol_key in [k for k in self.policies if k[0] == key]:
            self.policies.pop(pol_key, None)

    def apply_rls_actions(
        self, key: tuple[str, str], actions: Iterable[re.Match[str]], stmt: Statement
    ) -> None:
        state = self.tables.setdefault(key, TableState())
        if not state.rls_file:
            state.rls_file = stmt.file
            state.rls_line = stmt.line
        for action in actions:
            toggle = action.group("toggle")
            force = action.group("force")
            if toggle:
                if toggle.upper() == "ENABLE":
                    state.rls_enabled = True
                    state.disabled_at = None
                else:
                    state.rls_enabled = False
                    state.disabled_at = (stmt.file, stmt.line)
            elif force:
                if force.upper().startswith("NO"):
                    state.rls_forced = False
                    state.no_force_at = (stmt.file, stmt.line)
                else:
                    state.rls_forced = True
                    state.no_force_at = None

    def upsert_policy(
        self,
        table_key: tuple[str, str],
        policy_name: str,
        *,
        command: str,
        has_with_check: bool,
        stmt: Statement,
    ) -> None:
        self.policies[(table_key, policy_name)] = PolicyState(
            table_key=table_key,
            policy_name=policy_name,
            command=command,
            has_with_check=has_with_check,
            file=stmt.file,
            line=stmt.line,
        )

    def alter_policy(
        self,
        table_key: tuple[str, str],
        policy_name: str,
        *,
        new_name: str | None = None,
        added_with_check: bool = False,
    ) -> None:
        existing = self.policies.get((table_key, policy_name))
        if existing is None:
            return
        if new_name is not None:
            self.policies.pop((table_key, policy_name), None)
            existing.policy_name = new_name
            self.policies[(table_key, new_name)] = existing
        elif added_with_check:
            existing.has_with_check = True

    def upsert_routine(
        self,
        sig_key: tuple[str, tuple[str, str], tuple[str, ...]],
        *,
        display_name: str,
        is_security_definer: bool,
        has_search_path: bool,
        stmt: Statement,
    ) -> None:
        self.routines[sig_key] = RoutineState(
            kind=sig_key[0],
            display_name=display_name,
            is_security_definer=is_security_definer,
            has_search_path=has_search_path,
            file=stmt.file,
            line=stmt.line,
        )

    def alter_routine(
        self,
        sig_key: tuple[str, tuple[str, str], tuple[str, ...]],
        *,
        security_definer: bool | None,
        search_path: bool | None,
    ) -> None:
        routine = self.routines.get(sig_key)
        if routine is None:
            return
        if security_definer is not None:
            routine.is_security_definer = security_definer
        if search_path is not None:
            routine.has_search_path = search_path

    def record_role_grants(
        self, *, verb: str, kind: str, role_name: str, grants: Sequence[str], stmt: Statement
    ) -> None:
        self.role_findings.append(
            Finding(
                rule_id="rls05",
                file=stmt.file,
                line=stmt.line,
                target=role_name,
                message=(
                    f"{verb} {kind} '{role_name}' grants {', '.join(grants)}, "
                    "which bypasses PostgreSQL row-level security."
                ),
            )
        )
