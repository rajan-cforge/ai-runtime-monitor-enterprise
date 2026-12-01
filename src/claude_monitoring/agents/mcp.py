"""MCP servers as shared nodes (design note section 1, revision 5 ruling).

A name is not an identity: two servers called ``filesystem`` with
different commands are different programs. The node id is
``mcp:<name>#<fingerprint>``.

For a command server the fingerprint covers the command and all its
arguments, including paths and hostnames, because those define its reach.
A value is replaced by a marker, before hashing and before display, only
when it is secret-like: it follows a flag whose name looks like a secret
(``--token x`` or ``--token=x``), or it has the shape of a token. For a
URL server the fingerprint covers transport, scheme, host, port and path;
userinfo and query values are redacted, and headers contribute their names
only. Environment values and header values are never read.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from claude_monitoring.agents.findings import ReadContext
from claude_monitoring.agents.masking import MARK, mask_text
from claude_monitoring.agents.model import Agent, tilde

logger = logging.getLogger(__name__)

MAX_PROJECTS = 10
_SECRET_FLAG_RE = re.compile(r"(token|key|secret|password|passwd|auth|credential)", re.IGNORECASE)
_KNOWN_PREFIX_RE = re.compile(r"^(gh[pousr]_|github_pat_|sk-|xox[abposr]-|AKIA|ASIA)")
_HEX_RE = re.compile(r"^[A-Fa-f0-9]{32,}$")
_BASE64ISH_RE = re.compile(r"^[A-Za-z0-9+_=-]{20,}$")
_UNPARSEABLE_URL = "[unparseable url]"


@dataclass(frozen=True)
class McpDefinition:
    """One configured MCP server, as one agent defines it in one place."""

    name: str
    agent_id: str
    scope: str
    source: str
    transport: str
    fingerprint: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    env_var_names: list[str] = field(default_factory=list)
    header_names: list[str] = field(default_factory=list)

    @property
    def masked_parts(self) -> int:
        """How many parts of the command, arguments or URL were masked.

        Masked parts are left out of the fingerprint, so servers that differ
        only in them share this node.
        """
        return sum(part.count(MARK) for part in [self.command or "", self.url or "", *self.args])

    @property
    def id(self) -> str:
        """The node id: name plus fingerprint."""
        return f"mcp:{self.name}#{self.fingerprint}"

    def to_dict(self) -> dict[str, Any]:
        """Serialise for the API. Arguments are already redacted; env and header values were never read."""
        return {
            "id": self.id,
            "name": self.name,
            "fingerprint": self.fingerprint,
            "agent_id": self.agent_id,
            "scope": self.scope,
            "source": self.source,
            "transport": self.transport,
            "command": self.command,
            "args": list(self.args),
            "url": self.url,
            "env_var_names": list(self.env_var_names),
            "header_names": list(self.header_names),
            "masked_parts": self.masked_parts,
        }


@dataclass
class ScanResult:
    """What a scan of one agent's MCP configuration found."""

    applies: bool
    definitions: list[McpDefinition] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    """Shown paths of config files that exist but could not be read or parsed."""
    projects_not_read: int = 0


def runtime_only_id(name: str) -> str:
    """The node id of a server seen at runtime that no configuration accounts for."""
    return f"mcp:{name}#unknown"


def _token_shaped(value: str) -> bool:
    """A positional value that looks like a token: a known prefix, long hex, or mixed base64 of 20+."""
    if "/" in value or value.startswith(("-", "~", ".")):
        return False
    if _KNOWN_PREFIX_RE.match(value) or _HEX_RE.match(value):
        return True
    return (
        bool(_BASE64ISH_RE.match(value))
        and any(c.isupper() for c in value)
        and any(c.islower() for c in value)
        and any(c.isdigit() for c in value)
    )


_LONG_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~+-]{20,}$")


def _path_segment(segment: str) -> str:
    """One URL path segment, masked when it could be a credential.

    Over-masking is accepted: a long segment with a digit (a token, a JWT, a
    UUID, a long id) is masked, and so is anything after ``=`` or ``;``.
    """
    for separator in ("=", ";"):
        if separator in segment:
            return segment.split(separator, 1)[0] + separator + MARK
    if _token_shaped(segment) or (_LONG_SEGMENT_RE.match(segment) and any(c.isdigit() for c in segment)):
        return MARK
    return segment


def _query_part(pair: str) -> str:
    """One query parameter as shown: ``name=[masked]``. A part with no ``=`` is a bare value, and a
    name that is itself secret-like is not a name: both are masked whole."""
    if "=" not in pair:
        return MARK
    name = pair.split("=", 1)[0]
    if _token_shaped(name) or mask_text(name) != name:
        return f"{MARK}={MARK}"
    return f"{name}={MARK}"


def _redact_url(raw: str) -> tuple[str, str]:
    """Return (identity, shown) for a URL: scheme, host, port and path; never userinfo or query values."""
    try:
        parts = urlsplit(raw)
        port = parts.port
        host = parts.hostname
    except ValueError:
        return _UNPARSEABLE_URL, _UNPARSEABLE_URL
    if not parts.scheme or not host:
        return _UNPARSEABLE_URL, _UNPARSEABLE_URL
    netloc = host + (f":{port}" if port else "")
    # A path segment can itself be a token (https://host/sse/<token>): mask it, so it is
    # neither shown nor part of the identity.
    path = "/".join(_path_segment(segment) for segment in parts.path.split("/"))
    identity = f"{parts.scheme}://{netloc}{path}"
    shown = identity + (
        "?" + "&".join(_query_part(pair) for pair in parts.query.split("&") if pair) if parts.query else ""
    )
    return identity, shown


def _header(value: str) -> str:
    """A header argument reduced to its name: ``X-Api-Key: [masked]``."""
    name = value.split(":", 1)[0].strip()
    return f"{name}: {MARK}" if ":" in value and name else MARK


def _user(value: str) -> str:
    """``user:password`` reduced to ``user:[masked]``. Without a colon the whole value is masked."""
    return value.split(":", 1)[0] + ":" + MARK if ":" in value else MARK


def _env(value: str) -> str:
    """``NAME=value`` reduced to ``NAME=[masked]``. A bare ``NAME`` passes a variable through and is kept."""
    return value.split("=", 1)[0] + "=" + MARK if "=" in value else mask_text(value)


_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_FOLLOWING = {
    "-H": _header,
    "--header": _header,
    "-u": _user,
    "--user": _user,
    "--proxy-user": _user,
    "-e": _env,
    "--env": _env,
}
"""Flags whose next argument (or ``=value``) carries a secret in a known position."""
_ATTACHED = (("-H", _header), ("-u", _user), ("-e", _env), ("-p", lambda value: MARK))
"""Short flags that can carry their value attached: ``-uuser:pass``, ``-pSECRET``."""


def _one_arg(arg: str) -> str:
    """Redact one argument that is not the value of a preceding flag."""
    if arg.startswith("-") and not arg.startswith("--"):
        for flag, reduce in _ATTACHED:
            if arg.startswith(flag) and len(arg) > len(flag):
                rest = arg[len(flag) :]
                return flag + "=" + reduce(rest[1:]) if rest.startswith("=") else flag + reduce(rest)
    if arg.startswith("-") and "=" in arg:
        name, value = arg.split("=", 1)
        if name in _FOLLOWING:
            return f"{name}={_FOLLOWING[name](value)}"
        if _SECRET_FLAG_RE.search(name) or _token_shaped(value):
            return f"{name}={MARK}"
        return f"{name}={_positional(value)}"
    if arg.startswith("-"):
        return arg
    return _positional(arg)


def redact_args(args: list[str], home: Path) -> list[str]:
    """Arguments safe to hash and to show: secret-like values replaced, everything else kept.

    A value in a known secret position is reduced by position, not by
    guessing at its shape: after a secret-named flag it is replaced outright;
    after a header flag only the header name is kept; after a user flag only
    the user name; after an env flag only the variable name. A positional
    value with a token shape is replaced, and every other positional value
    passes through the generic ``mask_text``.
    """
    out: list[str] = []
    reduce: Any = None
    for raw in args:
        arg = raw.replace(str(home), "~")
        if reduce is not None:
            out.append(reduce(arg))
            reduce = None
            continue
        out.append(_one_arg(arg))
        if arg.startswith("-") and "=" not in arg:
            if arg in _FOLLOWING:
                reduce = _FOLLOWING[arg]
            elif _SECRET_FLAG_RE.search(arg):
                reduce = _mark
    return out


def _mark(value: str) -> str:
    """Replace a value outright."""
    del value
    return MARK


def _positional(value: str) -> str:
    if "://" in value:
        return _redact_url(value)[1]
    if _token_shaped(value):
        return MARK
    masked = mask_text(value)
    if masked != value and _ASSIGNMENT_RE.match(value):
        # One NAME=value argument the masker found a secret in: the whole value goes,
        # because the masker stops at a space and a quoted value can contain one.
        return _env(value)
    return masked


def _digest(parts: list[Any]) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()[:8]


def _redact_command(command: str, home: Path) -> str:
    """A command string safe to hash and to show.

    A command string can carry its own arguments (``env TOKEN=x npx ...``), so
    it is parsed the way a shell would and each argument goes through
    ``redact_args``: a quoted header is one argument and keeps only its name.
    When the string cannot be parsed (an unbalanced quote) only the executable
    is kept and the rest is replaced, because the position of a value in it
    cannot be known.
    """
    try:
        return " ".join(redact_args(shlex.split(command), home))
    except ValueError:
        words = command.split()
        executable = words[0] if words else ""
        if not executable or "'" in executable or '"' in executable:
            return MARK
        return f"{redact_args([executable], home)[0]} {MARK}"


def _definition(
    name: str, entry: dict[str, Any], agent_id: str, scope: str, source: str, home: Path
) -> McpDefinition | None:
    """Build one definition. Environment and header values are not read: only their names."""
    env = entry.get("env")
    env_names = sorted(str(k) for k in env) if isinstance(env, dict) else []
    url = entry.get("url")
    if isinstance(url, str) and url:
        transport = str(entry.get("type") or entry.get("transport") or "http")
        identity, shown = _redact_url(url)
        headers = entry.get("headers")
        header_names = sorted(str(k) for k in headers) if isinstance(headers, dict) else []
        return McpDefinition(
            name, agent_id, scope, source, transport, _digest(["url", transport, identity]),
            url=shown, env_var_names=env_names, header_names=header_names,
        )  # fmt: skip
    command = entry.get("command")
    if not isinstance(command, str) or not command:
        return None
    raw_args = entry.get("args")
    args = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []
    shown_command = _redact_command(command, home)
    shown_args = redact_args(args, home)
    return McpDefinition(
        name, agent_id, scope, source, "stdio", _digest(["stdio", shown_command, shown_args]),
        command=shown_command, args=shown_args, env_var_names=env_names,
    )  # fmt: skip


def _load(path: Path, shown: str, result: ScanResult) -> dict[str, Any] | None:
    """Parse one config file. A missing file is not a gap; an unreadable or malformed one is."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        logger.warning("MCP config could not be read: %s", type(exc).__name__)
        result.unreadable.append(shown)
        return None
    if not isinstance(data, dict):
        result.unreadable.append(shown)
        return None
    return data


def _collect(servers: object, agent_id: str, scope: str, source: str, home: Path, result: ScanResult) -> None:
    if not isinstance(servers, dict):
        return
    for name in sorted(str(k) for k in servers):
        entry = servers.get(name)
        if isinstance(entry, dict):
            definition = _definition(name, entry, agent_id, scope, source, home)
            if definition is not None:
                result.definitions.append(definition)


def _scan_claude_code(agent: Agent, ctx: ReadContext, result: ScanResult) -> None:
    home = ctx.home
    path = home / ".claude.json"
    shown = tilde(str(path), home) or str(path)
    data = _load(path, shown, result)
    wanted = list(ctx.projects[:MAX_PROJECTS])
    result.projects_not_read = max(0, len(ctx.projects) - MAX_PROJECTS)
    if data is not None:
        _collect(data.get("mcpServers"), agent.id, "user", shown, home, result)
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project in wanted:
                entry = projects.get(project)
                if isinstance(entry, dict):
                    scope = f"project:{tilde(project, home) or project}"
                    _collect(entry.get("mcpServers"), agent.id, scope, shown, home, result)
    for project in wanted:
        file_path = Path(project) / ".mcp.json"
        file_shown = tilde(str(file_path), home) or str(file_path)
        file_data = _load(file_path, file_shown, result)
        if file_data is not None:
            scope = f"project:{tilde(project, home) or project}"
            _collect(file_data.get("mcpServers"), agent.id, scope, file_shown, home, result)


_SINGLE_FILE = {
    "claude-desktop": "Library/Application Support/Claude/claude_desktop_config.json",
    "cursor": ".cursor/mcp.json",
}


def scan_definitions(agent: Agent, ctx: ReadContext) -> ScanResult:
    """Every MCP server one agent configures, at user and project scope."""
    if agent.id == "claude-code":
        result = ScanResult(applies=True)
        _scan_claude_code(agent, ctx, result)
        return result
    relative = _SINGLE_FILE.get(agent.id)
    if relative is None:
        return ScanResult(applies=False)
    result = ScanResult(applies=True)
    path = ctx.home / relative
    shown = tilde(str(path), ctx.home) or str(path)
    data = _load(path, shown, result)
    if data is not None:
        _collect(data.get("mcpServers"), agent.id, "user", shown, ctx.home, result)
    return result


def attach_runtime(name: str, definitions: list[McpDefinition], session_cwd: str | None) -> tuple[str, str, str | None]:
    """Decide which node a runtime call belongs to. Returns (node id, join, reason).

    A runtime call carries only the server's name. ``definitions`` are the
    calling agent's own. One distinct candidate is an exact join. Several
    candidates are resolved only by the session's project, and that join is
    heuristic. Anything else goes to the ``#unknown`` node with the reason.
    A candidate is never picked silently.
    """
    candidates = [d for d in definitions if d.name == name]
    ids = sorted({d.id for d in candidates})
    if len(ids) == 1:
        return ids[0], "exact", None
    if not ids:
        return runtime_only_id(name), "exact", "this agent has no configuration for a server of this name"
    if session_cwd:
        in_project = sorted({d.id for d in candidates if d.scope == f"project:{session_cwd}"})
        if len(in_project) == 1:
            return in_project[0], "heuristic", None
    reason = f"{len(ids)} different servers are configured under this name and the session does not settle which"
    return runtime_only_id(name), "exact", reason
