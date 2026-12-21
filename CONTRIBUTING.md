# Working on this repository

How to set it up, run the checks, and make a change. Architectural boundaries live in [ARCHITECTURE.md](ARCHITECTURE.md), and the rationale behind each tool and setting lives in [DECISIONS.md](DECISIONS.md).

## Set up, test, lint

```bash
python -m venv .venv && . .venv/bin/activate     # Python 3.12+
pip install -e ".[dev]"                          # includes mypy, ruff, vulture, import-linter, pre-commit
pre-commit install                               # hooks run before every commit
pytest -q                                        # unit tests; integration tests: see below
coverage run -m pytest -q && coverage report     # branch coverage check, as in CI
python -m scripts.check_spdx                     # verify NOTICE and 2-line Apache-2.0 SPDX headers
python examples/audit_migration.py               # verify programmatic RLS migration audit example
python -m scripts.results_report --check-readme  # verify README figures match results/
pre-commit run --all-files                       # every hook, as CI runs them (venv active)
```

The integration tests need PostgreSQL, Redis, and Keycloak: `pytest -m integration`, set up as in `README.md`. The `mypy`, `vulture`, and `import-linter` hooks run from the active virtual environment, so activate `.venv` before committing.

## Layout

- `src/tenant_guard/`: the reusable library: token checks (`auth/`), permissions (`rbac.py`), dual-layer SQLAlchemy + PostgreSQL row-level security isolation (`tenancy/`), Redis token-bucket rate limits (`ratelimit.py`), and the stdlib-only PostgreSQL migration auditor (`rls_audit/` and `rls_migration_audit.py`).
- `src/inference_gateway/`: the reference OpenAI-compatible gateway, with fake upstream, migrations, aggregate Prometheus metrics, and OpenTelemetry tracing.
- `examples/`: runnable standalone scripts verified in CI (`examples/audit_migration.py`).
- `scripts/`: the empirical experiments that write `results/`, `results_report.py` (which verifies `README.md` against `results/`), and `check_spdx.py`.
- `deploy/` and `keycloak/`: the Helm chart, `kind` cluster smoke test, Argo CD application, and Keycloak test realm generator.
- `tests/unit/`, `tests/integration/`, and `tests/test_rls_migration_audit.py`. `EXPLAINER.md` gives a plain-language tour of the system.

## Rules for every change

- Every tracked `.py`, `.sql`, and `.sh` file must carry the 2-line Apache-2.0 copyright and `SPDX-License-Identifier: Apache-2.0` header at the top (after any shebang), verified by `python -m scripts.check_spdx`.
- Every number in the `README.md` results section comes from `results/*.json`, generated in CI and verified by `python -m scripts.results_report --check-readme`. Never edit `results/*.json` by hand.
- Keep modules focused and under 450 lines where practical, with zero duplicated logic blocks.
- `mypy --strict`, `vulture`, and `lint-imports` must stay clean. Any `# type: ignore` requires an explicit error code and reason.
- Comments explain why the code does something, not what the next line already says.
- Record any new dependency, linter, limit, or threshold in `DECISIONS.md` with the reason and rejected alternative.
