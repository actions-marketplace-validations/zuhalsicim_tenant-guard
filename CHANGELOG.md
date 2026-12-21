# Changelog

All notable changes to `tenant-guard` are recorded in this file.

## [1.2.0] - 2026-12-21

### Added

- Modularized the PostgreSQL RLS migration auditor into `src/tenant_guard/rls_audit/` (`models.py`, `parser.py`, `rules.py`, `reporter.py`, `cli.py`) while keeping `tenant_guard.rls_migration_audit`, `pg-rls-audit`, and isolated `python -I -S` execution backwards-compatible.
- Added runnable programmatic audit example (`examples/audit_migration.py`) executed in CI.
- Added `NOTICE` attribution file and `scripts/check_spdx.py` enforcing 2-line Apache-2.0 SPDX headers across all tracked `.py`, `.sql`, and `.sh` files in CI.
- Added `ARCHITECTURE.md`, `CITATION.cff`, `.github/pull_request_template.md`, and `.typos.toml`.
- Added Sigstore build provenance attestation (`actions/attest-build-provenance`) for tagged container releases in `.github/workflows/container.yml`.

### Changed

- Expanded `README.md` with production deployment scenarios, a comparison against single-layer ORM filters, standalone RLS, and generic SQL syntax linters, and 3-line integration snippets while preserving attested empirical results.
- Split RLS migration auditor tests across `tests/test_rls_migration_audit.py` and `tests/unit/test_rls_audit_modules.py`.

## [1.1.1] - 2026-12-19

### Changed

- Updated pinned pre-commit hooks, CodeQL workflow actions, and OpenTelemetry span typing compatibility.
- Aligned Apache-2.0 license metadata and cross-linked related verification repositories.

## [1.1.0] - 2026-12-08

### Added

- Added pure-Python PostgreSQL RLS migration auditor (`pg-rls-audit`) checking `rls01` through `rls05` across ordered migration directories, plus composite GitHub Action (`action.yml`) and CI dogfood job.

## [1.0.0] - 2026-11-29

### Added

- Initial release of `tenant_guard` (OIDC JWKS caching and key-rotation validation, RFC 7662 token introspection, OAuth2 client credentials, role-to-permission RBAC, dual SQLAlchemy ORM + PostgreSQL `FORCE ROW LEVEL SECURITY` isolation, atomic Redis Lua token-bucket rate limiting, and in-process OIDC test issuer).
- Reference `inference_gateway` service with Helm chart, Argo CD manifest, `kind` cluster smoke test, and Sigstore-attested isolation, token-rejection, and latency benchmarks in `results/`.
