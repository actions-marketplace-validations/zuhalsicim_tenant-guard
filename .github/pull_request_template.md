## Summary

- What mechanism or failure mode does this change address:
- Which modules or migrations are touched:

## Verification

- [ ] `pre-commit run --all-files` passes locally (`ruff`, `mypy --strict`, `vulture`, `lint-imports`, `typos`, `actionlint`, `zizmor`, `hadolint`, `shellcheck`, `gitleaks`).
- [ ] `pytest -q` passes with branch coverage at or above floor.
- [ ] `python -m scripts.check_spdx` and `python examples/audit_migration.py` pass.
- [ ] `python -m scripts.results_report --check-readme` passes without hand-editing `results/*.json`.
- [ ] New dependencies, thresholds, or architectural trade-offs are recorded in `DECISIONS.md`.
