"""Generic masking for text that may carry a secret (design note section 4).

Used on settings rule text, command text and server arguments before any
of them is hashed, stored or returned. Paths and ordinary words are left
alone. Fail-closed: any error returns the empty string, never the input.

Over-masking is accepted; under-masking is not. A word that follows a name
ending in ``token``, ``key``, ``secret``, ``password`` and the like is
masked even when it is harmless.

Known limit: a secret passed as a bare positional word that has no
recognisable shape, or under a name that does not look like a secret, is
not recognised.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

logger = logging.getLogger(__name__)

MARK = "[masked]"

_SECRET_WORD = r"(?:token|key|secret|password|passwd|pwd|auth|credential)"
_SECRET_NAME = rf"[A-Za-z0-9_.-]*{_SECRET_WORD}[A-Za-z0-9_.-]*"
_SECRET_NAME_END = rf"[A-Za-z0-9_.-]*{_SECRET_WORD}s?"
"""A name that ends with a secret word. Used where only whitespace separates name and value."""
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s\"'&;|)]+)"

_FLAG_RE = re.compile(rf"(?<![\w-])(--?{_SECRET_NAME})(=|\s+)({_VALUE})", re.IGNORECASE)
_ASSIGN_RE = re.compile(rf"([\"']?\b{_SECRET_NAME}[\"']?)(\s*[:=]\s*)({_VALUE})", re.IGNORECASE)
_SPACED_RE = re.compile(rf"(?<![\w.-])({_SECRET_NAME_END})([ \t]+)(?![=:])({_VALUE})", re.IGNORECASE)
_ENV_SPACED_RE = re.compile(
    rf"(?<![\w.-])([A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL)[A-Z0-9_]*)([ \t]+)(?![=:])({_VALUE})"
)
"""An upper-case variable name containing a secret word, then whitespace, then a value."""
_AUTH_HEADER_RE = re.compile(r"(Authorization\s*:\s*)(?:(Bearer|Basic|Token)\s+)?([^\s\"']+)", re.IGNORECASE)
_BEARER_RE = re.compile(r"\b(Bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
_URL_USERINFO_RE = re.compile(r"(://)([^/\s:@]+):([^/\s@]+)@")
_URL_QUERY_RE = re.compile(rf"([?&]{_SECRET_NAME})=([^&\s\"']+)", re.IGNORECASE)
_USER_PASS_RE = re.compile(r"((?:-u|--user|--proxy-user)(?:=|\s+)[\"']?[^\s:\"']+:)(\"[^\"]*\"|'[^']*'|[^\s\"']+)")
_SHORT_P_SPACED_RE = re.compile(r"(\bsshpass\s+-p\s+)(\S+)")
_MYSQL_RE = re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b")
_MYSQL_P_RE = re.compile(r"(?<=\s)(-p)(\S+)")
_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}"
    r"|xox[abposr]-[A-Za-z0-9-]{6,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})"
)
_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_LONG_TOKEN_RE = re.compile(r"(?<![\w/.~-])(?=[A-Za-z0-9+_=-]*\d)(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+_=-]{40,})(?![\w/.-])")
_B64_40_RE = re.compile(r"(?<![A-Za-z0-9/+~.])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")
"""An AWS secret access key: a run of exactly 40 base64 characters, which may include and
start with ``/`` or ``+``, and may follow ``=``. A path made only of these characters, exactly
40 long, with upper case, lower case and a digit, is masked too: over-masking is accepted."""
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.DOTALL)
"""A PEM private key, from its BEGIN line to its END line, or to the end of the text."""
_B64_NEAR_KEY_ID_RE = re.compile(r"(?<![A-Za-z0-9/+=~.])[A-Za-z0-9+][A-Za-z0-9/+=]{29,}(?![A-Za-z0-9/+=])")


def _mixed(token: str) -> bool:
    """True for a token with upper case, lower case and a digit: the shape of a key, not of a path."""
    return any(c.isupper() for c in token) and any(c.islower() for c in token) and any(c.isdigit() for c in token)


def _pem(text: str) -> str:
    """A private key block is replaced whole, before any other pass can split it."""
    return _PEM_RE.sub(MARK, text)


def _flags(text: str) -> str:
    return _FLAG_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", text)


def _assignments(text: str) -> str:
    """``NAME=value``, ``name: value`` and ``"name": "value"`` (shell, YAML, JSON)."""
    return _ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", text)


def _spaced(text: str) -> str:
    """A name ending in a secret word, then whitespace, then a value: ``set aws_secret_access_key <v>``."""

    def swap(m: re.Match[str]) -> str:
        """Mask the value unless it is already the mark."""
        return m.group(0) if m.group(3) == MARK else f"{m.group(1)}{m.group(2)}{MARK}"

    return _ENV_SPACED_RE.sub(swap, _SPACED_RE.sub(swap, text))


def _user_pass(text: str) -> str:
    """``curl -u user:pass``, ``sshpass -p pass`` and ``mysql -ppass``."""
    text = _USER_PASS_RE.sub(lambda m: f"{m.group(1)}{MARK}", text)
    text = _SHORT_P_SPACED_RE.sub(lambda m: f"{m.group(1)}{MARK}", text)
    if _MYSQL_RE.search(text):
        text = _MYSQL_P_RE.sub(lambda m: f"{m.group(1)}{MARK}", text)
    return text


def _auth_headers(text: str) -> str:
    text = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{(m.group(2) + ' ') if m.group(2) else ''}{MARK}", text)
    return _BEARER_RE.sub(lambda m: f"{m.group(1)} {MARK}", text)


def _urls(text: str) -> str:
    text = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}:{MARK}@", text)
    return _URL_QUERY_RE.sub(lambda m: f"{m.group(1)}={MARK}", text)


def _token_shapes(text: str) -> str:
    near_key_id = bool(_KEY_ID_RE.search(text))
    text = _LONG_TOKEN_RE.sub(MARK, _PREFIX_RE.sub(MARK, text))
    text = _B64_40_RE.sub(lambda m: MARK if _mixed(m.group(0)) else m.group(0), text)
    if near_key_id:  # anything key-shaped beside an access key id is treated as its secret
        text = _B64_NEAR_KEY_ID_RE.sub(lambda m: MARK if _mixed(m.group(0)) else m.group(0), text)
    return text


_PASSES: list[Callable[[str], str]] = [
    _pem,
    _auth_headers,
    _urls,
    _user_pass,
    _flags,
    _assignments,
    _spaced,
    _token_shapes,
]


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
