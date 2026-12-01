"""Generic masking for text that may carry a secret (design note section 4).

Used on settings rule text, command text and server arguments before any
of them is hashed, stored or returned. Paths and ordinary words are left
alone. Fail-closed: any error returns the empty string, never the input.

Known limit: a secret passed as a bare positional word under 20
characters, or under a name that does not look like a secret, is not
recognised.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

logger = logging.getLogger(__name__)

MARK = "[masked]"

_SECRET_NAME = r"[A-Za-z0-9_.-]*(?:token|key|secret|password|passwd|pwd|auth|credential)[A-Za-z0-9_.-]*"
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s\"'&;|)]+)"

_FLAG_RE = re.compile(rf"(--?{_SECRET_NAME})(=|\s+)({_VALUE})", re.IGNORECASE)
_ASSIGN_RE = re.compile(rf"\b({_SECRET_NAME})=({_VALUE})", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(r"(Authorization\s*:\s*)(?:(Bearer|Basic|Token)\s+)?([^\s\"']+)", re.IGNORECASE)
_BEARER_RE = re.compile(r"\b(Bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
_URL_USERINFO_RE = re.compile(r"(://)([^/\s:@]+):([^/\s@]+)@")
_URL_QUERY_RE = re.compile(rf"([?&]{_SECRET_NAME})=([^&\s\"']+)", re.IGNORECASE)
_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}"
    r"|xox[abposr]-[A-Za-z0-9-]{6,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})"
)
_LONG_TOKEN_RE = re.compile(r"(?<![\w/.~-])(?=[A-Za-z0-9+_=-]*\d)(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+_=-]{40,})(?![\w/.-])")


def _flags(text: str) -> str:
    return _FLAG_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", text)


def _assignments(text: str) -> str:
    return _ASSIGN_RE.sub(lambda m: f"{m.group(1)}={MARK}", text)


def _auth_headers(text: str) -> str:
    text = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{(m.group(2) + ' ') if m.group(2) else ''}{MARK}", text)
    return _BEARER_RE.sub(lambda m: f"{m.group(1)} {MARK}", text)


def _urls(text: str) -> str:
    text = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}:{MARK}@", text)
    return _URL_QUERY_RE.sub(lambda m: f"{m.group(1)}={MARK}", text)


def _token_shapes(text: str) -> str:
    return _LONG_TOKEN_RE.sub(MARK, _PREFIX_RE.sub(MARK, text))


_PASSES: list[Callable[[str], str]] = [_auth_headers, _urls, _flags, _assignments, _token_shapes]


def mask_text(text: object) -> str:
    """Return ``text`` with secret-like values replaced by ``MARK``. Empty string on any error."""
    if not isinstance(text, str):
        return ""
    try:
        for step in _PASSES:
            text = step(text)
    except Exception as exc:  # fail closed: never return the raw input
        logger.warning("masking failed: %s", type(exc).__name__)
        return ""
    return text
