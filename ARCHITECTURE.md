# Architecture

`tenant-guard` separates reusable multi-tenant authentication and database isolation (`src/tenant_guard/`) from a reference OpenAI-compatible service (`src/inference_gateway/`) and a zero-dependency SQL migration auditor (`src/tenant_guard/rls_audit/`).

## Request and Migration Data Flow

```mermaid
flowchart TD
    Client["Client (Bearer JWT)"] --> Deps["dependencies.py (FastAPI wiring)"]
    Deps --> Auth["auth/ (JWKSCache, TokenValidator, RFC 7662 Introspection)"]
    Auth --> RBAC["rbac.py (RolePermissions -> require permission)"]
    RBAC --> Rate["ratelimit.py (Atomic Redis Lua Token Bucket)"]
    Rate --> Gateway["inference_gateway/ (Chat, Usage, Aggregate /metrics)"]
    Gateway --> ClientCreds["auth/client_credentials.py (OAuth2 Service Token)"]
    ClientCreds --> Upstream["Upstream Inference Server"]
    Deps --> Tenancy["tenancy/ (TenantSession ORM Filter + Flush Guard)"]
    Tenancy --> PG["PostgreSQL (SET LOCAL app.tenant_id + FORCE RLS)"]
    Gateway --> Tenancy

    Migrations["SQL Migrations (*.sql)"] --> AuditCLI["rls_audit/cli.py (pg-rls-audit & GitHub Action)"]
    AuditCLI --> Parser["rls_audit/parser.py (Comment/Quote-Safe SQL Lexer)"]
    Parser --> Rules["rls_audit/rules.py (DDL Replay + rls01..rls05)"]
    Rules --> Reporter["rls_audit/reporter.py (Text, JSON, Step Summary)"]
    Rules -. "Verifies DDL before deploy" .-> PG
```

## Module Boundaries and Enforced Invariants

`import-linter` enforces three structural contracts in `pyproject.toml` on every commit:

1. **Library independence from the application:** `tenant_guard` never imports `inference_gateway`.
2. **Strict internal layering inside `tenant_guard`:**
   - Top layer: `tenant_guard.dependencies` (FastAPI `Depends` helpers and RFC 6750 challenges).
   - Policy layer: `tenant_guard.rbac`, `tenant_guard.ratelimit`, and `tenant_guard.tenancy`.
   - Identity layer: `tenant_guard.auth` (`Principal`, `TokenPolicy`, `TokenValidator`, `JWKSCache`, `TokenIntrospector`, `ClientCredentials`).
   - Foundation layer: `tenant_guard.errors`.
3. **Peer independence:** `rbac`, `ratelimit`, and `tenancy` never import one another, allowing a service to adopt OIDC + RLS without Redis rate limiting or adopt rate limiting without SQLAlchemy.

In addition, `tenant_guard.rls_audit` (re-exported by `tenant_guard.rls_migration_audit`) uses only the Python 3 standard library:

- `models.py`: `Statement`, `Finding`, `AuditReport`, rule metadata, and `MigrationCatalog` state transitions.
- `parser.py`: nested block-comment, escaped-string, double-quoted identifier, and dollar-quoted body lexer (`split_sql_statements`), routine argument-signature normalizer, and deterministic file collector.
- `rules.py`: stateful DDL replay across ordered migration files (`SET LOCAL` / `ROLLBACK` search paths, table/policy renames, routine overloads) and rule checks `rls01` through `rls05`.
- `reporter.py`: console text, JSON, and GitHub Actions output/step-summary writers.
- `cli.py`: `pg-rls-audit` argument parser and exit-code handling.

A unit test runs `python -I -S src/tenant_guard/rls_migration_audit.py` in a subprocess without site-packages so the composite GitHub Action (`action.yml`) works on bare runners without `pip install`.

## Security Boundary Summary

- **Dual database isolation:** `tenancy/orm.py` attaches `do_orm_execute` (`WHERE tenant_id = :tenant`), `before_flush` (stamping new rows and rejecting cross-tenant mutations with `CrossTenantWriteError`), and `after_begin` (`SELECT set_config('app.tenant_id', :tenant, true)`). `tenancy/rls.py` emits `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, `USING`/`WITH CHECK` policies with `NULLIF(current_setting('app.tenant_id', true), '')`, and a `NOSUPERUSER NOBYPASSRLS` runtime role.
- **Connection-pool safety:** Transaction-local `set_config(..., true)` resets automatically at `COMMIT` or `ROLLBACK`, preventing tenant leakage across SQLAlchemy pool checkouts or PgBouncer transaction pooling. During upstream HTTP/SSE inference calls, handlers release database sessions and open a short-lived `tenant_session` only when recording usage.
- **Key rotation and failure posture:** `JWKSCache` serves cached keys within TTL, triggers at most one refresh per cooldown window on an unknown `kid`, refuses symmetric/none JWT algorithms before key lookup, and maps upstream IdP outages without valid cached keys to HTTP `503` (`Retry-After: 5`).

## Extending `tenant-guard`

### 1. Add a new tenant-scoped table

1. Inherit from `TenantScoped` in your SQLAlchemy declarative model so `tenant_id` is indexed and automatically filtered by `TenantSession`.
2. Generate or write migration DDL with `enable_rls_ddl("<table_name>")` and grant DML to the non-owner runtime role from `app_role_ddl(...)`.
3. Run `pg-rls-audit --path <migrations_dir>` to verify `rls01` through `rls05` before running migrations.

### 2. Add a new permission and protected route

1. Register the permission string in `RolePermissions({"role_name": ["resource:action"]})`.
2. Declare `_: Annotated[Principal, Depends(require("resource:action"))]` on the FastAPI route before `rate_limit` and `TenantDB` so unauthorized requests fail with `403` before consuming rate-limit tokens or opening a database transaction.

### 3. Add a new SQL migration audit rule

1. Register the rule ID and title in `ALL_RULES` and `RULE_TITLES` inside `src/tenant_guard/rls_audit/models.py`, and add any tracked DDL fields to `MigrationCatalog`.
2. Parse the relevant SQL statement in `src/tenant_guard/rls_audit/rules.py` (`process_statement`) and emit `Finding` records in `evaluate_catalog` when the rule ID is active.
3. Add positive and negative SQL migration fixtures in `tests/test_rls_migration_audit.py` and `tests/unit/test_rls_audit_modules.py`, verifying multi-file `ALTER`/`DROP` state transitions and comment/string masking.
