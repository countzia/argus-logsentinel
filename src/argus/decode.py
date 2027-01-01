"""Normalize request payloads before rule matching."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_WHITESPACE = re.compile(r"\s+")
_BACKSLASH_RUN = re.compile(r"\\+")


def url_decode(value: str, rounds: int = 3) -> str:
    """Decode percent-encoding and '+' up to ``rounds`` times or until stable."""
    current = value
    for _ in range(max(rounds, 0)):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def normalize_path_separators(value: str) -> str:
    """Treat Windows separators as slashes so traversal checks see one form."""
    return _BACKSLASH_RUN.sub("/", value)


def strip_sql_comments(value: str) -> str:
    return _SQL_COMMENT.sub("", value)


def collapse_whitespace(value: str) -> str:
    return _WHITESPACE.sub(" ", value).strip()


def normalize_for_matching(value: str, rounds: int = 3) -> str:
    """Decode, unify separators, drop SQL comments, and collapse whitespace."""
    decoded = url_decode(value, rounds=rounds)
    unified = normalize_path_separators(decoded)
    without_comments = strip_sql_comments(unified)
    return collapse_whitespace(without_comments)
