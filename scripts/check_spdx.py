# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Verify that NOTICE and all tracked source files carry 2-line Apache-2.0 SPDX headers."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "results",
        "dist",
        "build",
        ".tox",
        ".nox",
    }
)

COMMENT_PREFIX_BY_SUFFIX: dict[str, str] = {
    ".py": "#",
    ".sh": "#",
    ".sql": "--",
}


def _should_skip(rel_parts: tuple[str, ...]) -> bool:
    for part in rel_parts[:-1]:
        if part in SKIP_DIRS or part.endswith(".egg-info") or part.startswith(".tmp"):
            return True
    return False


def _has_valid_spdx_header(path: Path, prefix: str) -> bool:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = 1 if lines and lines[0].startswith("#!") else 0
    header = [line.strip() for line in lines[start : start + 2]]
    if len(header) < 2:
        return False
    expected_spdx = f"{prefix} SPDX-License-Identifier: Apache-2.0"
    valid_copyrights = {
        f"{prefix} Copyright 2026 Zuhal Karadavut",
        f"{prefix} Copyright (c) 2026 Zuhal Karadavut",
    }
    return expected_spdx in header and any(item in valid_copyrights for item in header)


def check_repository(root: Path = REPO_ROOT) -> list[str]:
    """Return a list of SPDX or NOTICE compliance violations under ``root``."""
    errors: list[str] = []
    notice_path = root / "NOTICE"
    if not notice_path.is_file():
        errors.append("NOTICE: missing file at repository root")
    else:
        notice_text = notice_path.read_text(encoding="utf-8")
        if (
            "Copyright 2026 Zuhal Karadavut" not in notice_text
            or "Apache License, Version 2.0" not in notice_text
        ):
            errors.append("NOTICE: missing required copyright or Apache-2.0 attribution lines")

    candidates = sorted(
        (
            path
            for path in root.rglob("*")
            if path.is_file()
            and path.suffix in COMMENT_PREFIX_BY_SUFFIX
            and not _should_skip(path.relative_to(root).parts)
        ),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for file_path in candidates:
        prefix = COMMENT_PREFIX_BY_SUFFIX[file_path.suffix]
        if not _has_valid_spdx_header(file_path, prefix):
            rel = file_path.relative_to(root).as_posix()
            errors.append(f"{rel}: missing 2-line Copyright + SPDX-License-Identifier: Apache-2.0 header")
    return errors


def main() -> int:
    errors = check_repository(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"SPDX check failed: {err}", file=sys.stderr)
        return 1
    print("SPDX check passed: NOTICE and all tracked source files carry Apache-2.0 headers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
