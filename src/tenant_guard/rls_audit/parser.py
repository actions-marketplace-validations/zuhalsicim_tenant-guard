# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""PostgreSQL SQL lexer, identifier normalization, and migration file discovery."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from tenant_guard.rls_audit.models import Statement

IDENT_PART = r'(?:"(?:""|[^"])+"|[^\W\d][\w$]*)'
QUALIFIED_IDENT = rf"(?:{IDENT_PART}\s*\.\s*)?{IDENT_PART}"
IDENT_PART_RE = re.compile(IDENT_PART)
_DOLLAR_TAG_RE = re.compile(r"\$(?:[^\W\d]\w*)?\$")

_SELECT_INTO_AFTER_RE = re.compile(
    rf"^\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?P<temp>TEMPORARY|TEMP)\s+|UNLOGGED\s+)?"
    rf"(?:TABLE\s+)?(?P<name>{QUALIFIED_IDENT})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)

_TYPE_ALIASES: dict[str, str] = {
    "int": "integer",
    "int4": "integer",
    "int2": "smallint",
    "int8": "bigint",
    "bool": "boolean",
    "float4": "real",
    "float8": "double precision",
    "varchar": "character varying",
    "char": "character",
    "decimal": "numeric",
    "timestamptz": "timestamp with time zone",
    "timetz": "time with time zone",
}

_MULTIWORD_TYPE_STARTS: frozenset[str] = frozenset(
    {"double", "character", "bit", "time", "timestamp", "interval", "unsigned"}
)


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _consume_block_comment(sql: str, start: int) -> tuple[int, int]:
    """Consume a possibly nested /* ... */ block comment; return (new_index, newlines)."""
    n = len(sql)
    i = start + 2
    depth = 1
    newlines = 0
    while i < n and depth > 0:
        pair = sql[i : i + 2]
        if pair == "/*":
            depth += 1
            i += 2
        elif pair == "*/":
            depth -= 1
            i += 2
        else:
            if sql[i] == "\n":
                newlines += 1
            i += 1
    return i, newlines


def _consume_single_quoted(sql: str, quote_pos: int, escape_mode: bool) -> tuple[str, int, int]:
    """Consume a single-quoted string starting at the opening quote; return (value, new_index, newlines)."""
    n = len(sql)
    i = quote_pos + 1
    newlines = 0
    chars: list[str] = []
    while i < n:
        ch = sql[i]
        if escape_mode and ch == "\\" and i + 1 < n:
            nxt = sql[i + 1]
            if nxt == "\n":
                newlines += 1
            chars.append(nxt)
            i += 2
            continue
        if ch == "'":
            if i + 1 < n and sql[i + 1] == "'":
                chars.append("'")
                i += 2
                continue
            return "".join(chars), i + 1, newlines
        if ch == "\n":
            newlines += 1
        chars.append(ch)
        i += 1
    return "".join(chars), n, newlines


def _consume_double_quoted(sql: str, start: int) -> tuple[str, int, int]:
    """Consume a double-quoted identifier; return (verbatim_text, new_index, newlines)."""
    n = len(sql)
    i = start + 1
    newlines = 0
    while i < n:
        ch = sql[i]
        if ch == '"':
            if i + 1 < n and sql[i + 1] == '"':
                i += 2
                continue
            return sql[start : i + 1], i + 1, newlines
        if ch == "\n":
            newlines += 1
        i += 1
    return sql[start:n], n, newlines


def _consume_dollar_quoted(sql: str, start: int, tag: str) -> tuple[int, int]:
    """Consume a PostgreSQL $tag$...$tag$ literal; return (new_index, newlines)."""
    body_start = start + len(tag)
    end = sql.find(tag, body_start)
    if end == -1:
        return len(sql), sql[body_start:].count("\n")
    newlines = sql[body_start:end].count("\n")
    return end + len(tag), newlines


def _consume_quoted_or_comment(sql: str, i: int) -> tuple[str, int, int, bool, str | None] | None:
    """Match comment or quoted token at index ``i``."""
    n = len(sql)
    ch = sql[i]
    two = sql[i : i + 2]

    if two == "--":
        nl = sql.find("\n", i + 2)
        return " ", n if nl == -1 else nl, 0, False, None

    if two == "/*":
        next_i, nl_count = _consume_block_comment(sql, i)
        return " " + "\n" * nl_count, next_i, nl_count, False, None

    is_escape_str = (
        ch in ("e", "E") and i + 1 < n and sql[i + 1] == "'" and (i == 0 or not _is_ident_char(sql[i - 1]))
    )
    if is_escape_str:
        str_val, next_i, nl_count = _consume_single_quoted(sql, i + 1, escape_mode=True)
        return "''" + "\n" * nl_count, next_i, nl_count, True, str_val

    if ch == "'":
        str_val, next_i, nl_count = _consume_single_quoted(sql, i, escape_mode=False)
        return "''" + "\n" * nl_count, next_i, nl_count, True, str_val

    if ch == '"':
        ident_text, next_i, nl_count = _consume_double_quoted(sql, i)
        return ident_text, next_i, nl_count, True, None

    if ch == "$" and (i == 0 or not _is_ident_char(sql[i - 1])):
        tag_match = _DOLLAR_TAG_RE.match(sql, i)
        if tag_match is not None:
            next_i, nl_count = _consume_dollar_quoted(sql, i, tag_match.group(0))
            return "$$$$" + "\n" * nl_count, next_i, nl_count, True, None

    return None


def split_sql_statements(sql: str, filename: str = "<sql>") -> list[Statement]:
    """Lex PostgreSQL SQL and split into top-level statements on semicolons.

    Strips ``--`` line comments and nested ``/* ... */`` block comments, and
    masks single-quoted strings and dollar-quoted blocks while preserving
    double-quoted identifiers and exact 1-based starting line numbers.
    """
    statements: list[Statement] = []
    buf: list[str] = []
    literals: list[str] = []
    stmt_line: int | None = None
    line = 1
    i = 0
    n = len(sql)

    def flush() -> None:
        nonlocal stmt_line
        text = "".join(buf).strip()
        if text:
            statements.append(
                Statement(
                    file=filename,
                    line=stmt_line or line,
                    text=text,
                    string_literals=tuple(literals),
                )
            )
        buf.clear()
        literals.clear()
        stmt_line = None

    while i < n:
        token = _consume_quoted_or_comment(sql, i)
        if token is not None:
            emitted, i, nl_count, starts_stmt, str_val = token
            if starts_stmt and stmt_line is None:
                stmt_line = line
            if str_val is not None:
                literals.append(str_val)
            buf.append(emitted)
            line += nl_count
            continue

        ch = sql[i]
        if ch == ";":
            flush()
        elif ch == "\n":
            buf.append("\n")
            line += 1
        else:
            if not ch.isspace() and stmt_line is None:
                stmt_line = line
            buf.append(ch)
        i += 1

    flush()
    return statements


def normalize_ident(raw: str) -> str:
    """Unquote double-quoted SQL identifiers or fold unquoted identifiers to lower case."""
    token = raw.strip()
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token[1:-1].replace('""', '"')
    return token.lower()


def parse_qualified_name(raw: str, *, default_schema: str = "public") -> tuple[str, str]:
    """Parse an optional ``schema.name`` SQL identifier into ``(schema, name)``."""
    parts = [normalize_ident(part) for part in IDENT_PART_RE.findall(raw)]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return default_schema, parts[0]


def format_table_name(key: tuple[str, str]) -> str:
    """Format ``(schema, table)`` omitting the implicit ``public`` schema prefix."""
    schema, table = key
    return table if schema == "public" else f"{schema}.{table}"


def extract_balanced_parens(text: str, open_idx: int) -> tuple[str, str]:
    """Return ``(inside_parens, remainder_after_close)`` starting at ``open_idx``."""
    depth = 0
    in_double = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if in_double and i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            in_double = not in_double
        elif not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], text[i + 1 :]
        i += 1
    return text[open_idx + 1 :], ""


def split_top_level_commas(text: str) -> list[str]:
    """Split comma-separated items ignoring commas inside parentheses or double quotes."""
    parts: list[str] = []
    start = 0
    depth = 0
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if in_double and i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            in_double = not in_double
        elif not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def normalize_routine_arg_types(params: str) -> tuple[str, ...]:
    """Extract canonical PostgreSQL input-argument type signature for routine identity."""
    sig: list[str] = []
    for raw_param in split_top_level_commas(params):
        item = raw_param.strip()
        if not item:
            continue
        item = re.split(r"\bDEFAULT\b|=", item, maxsplit=1, flags=re.IGNORECASE)[0].strip()
        mode_match = re.match(r"^(INOUT|IN|OUT|VARIADIC)\s+", item, re.IGNORECASE)
        if mode_match is not None:
            mode = mode_match.group(1).upper()
            if mode == "OUT":
                continue
            item = item[mode_match.end() :].strip()
        tokens = item.split()
        if (
            len(tokens) >= 2
            and tokens[0].lower() not in _MULTIWORD_TYPE_STARTS
            and "." not in tokens[0]
            and not tokens[1].startswith("(")
        ):
            tokens = tokens[1:]
        type_str = re.sub(r"\([^)]*\)", "", " ".join(tokens).lower()).strip()
        is_array = type_str.endswith("[]")
        base = type_str[:-2].strip() if is_array else type_str
        base = _TYPE_ALIASES.get(base, base)
        sig.append(f"{base}[]" if is_array else base)
    return tuple(sig)


def find_select_into_target(text: str) -> tuple[bool, str] | None:
    """Locate a top-level ``INTO [TEMP|UNLOGGED] [TABLE] target`` outside parens and double quotes."""
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            _, i, _ = _consume_double_quoted(text, i)
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if (
            depth == 0
            and (i == 0 or not _is_ident_char(text[i - 1]))
            and text[i : i + 4].upper() == "INTO"
            and (i + 4 == n or not _is_ident_char(text[i + 4]))
        ):
            match = _SELECT_INTO_AFTER_RE.match(text[i + 4 :])
            if match is not None:
                return bool(match.group("temp")), match.group("name")
        i += 1
    return None


def extract_search_path_schema(raw_value: str, literals: tuple[str, ...]) -> str:
    """Resolve the active default schema from a PostgreSQL ``SET search_path`` RHS."""
    if raw_value.upper() == "DEFAULT":
        return "public"
    lit_idx = 0
    for entry in split_top_level_commas(raw_value):
        trimmed = entry.strip()
        if trimmed == "''" and lit_idx < len(literals):
            schema = literals[lit_idx].strip()
            lit_idx += 1
            if schema and schema != "$user":
                return schema
            continue
        ident_match = IDENT_PART_RE.search(trimmed)
        if ident_match is None:
            continue
        schema = normalize_ident(ident_match.group(0))
        if schema != "$user":
            return schema
    return "public"


def collect_sql_files(paths: Sequence[Path]) -> list[Path]:
    """Resolve file and directory paths into a deterministic lexicographically sorted list of SQL files."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        if not path.exists():
            raise FileNotFoundError(f"path does not exist: {path}")
        if path.is_file():
            key = path.resolve()
            if key not in seen:
                seen.add(key)
                resolved.append(path)
        elif path.is_dir():
            children = sorted(
                (child for child in path.rglob("*.sql") if child.is_file()),
                key=lambda p: p.relative_to(path).as_posix(),
            )
            for child in children:
                key = child.resolve()
                if key not in seen:
                    seen.add(key)
                    resolved.append(child)
    return sorted(resolved, key=lambda p: p.as_posix())
