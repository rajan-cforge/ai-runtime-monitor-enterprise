"""Credentials in reach (design note section 6).

Two things are computed here:

- ``scan_credentials``: the credentials on this machine, as nodes with a
  stable id (``cred:<kind>:<label>@<location>``). Names and locations only.
- ``READER``: for one agent, whether each node is in reach, by the rule of
  section 6. Reach says what the OS allows, not what happened.

No credential value is read into a variable that outlives a single line of
a parser. ``~/.aws/credentials`` is read for section headers only. Private
key files, token databases and auth files are never opened: they are
listed by name.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from claude_monitoring.agents.findings import Finding, ReadContext
from claude_monitoring.agents.model import Agent, Tri, tilde

logger = logging.getLogger(__name__)

NAME = "credentials_in_reach"
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_IDENTITY_KEYS = ("role_arn", "sso_account_id", "sso_role_name")
_IDENTITY_LINE_RE = re.compile(r"^\s*(role_arn|sso_account_id|sso_role_name)\s*=\s*(\S+)\s*$")
_SSH_NOT_KEYS = frozenset({"known_hosts", "known_hosts.old", "config", "authorized_keys", "environment"})
_PRIVATE_KEY_MARKER = b"PRIVATE KEY"
_GCLOUD_DBS = ("credentials.db", "access_tokens.db")
_AGENT_AUTH = (
    ("codex auth.json", ".codex/auth.json"),
    ("openclaw credentials", ".openclaw/credentials"),
    ("claude .credentials.json", ".claude/.credentials.json"),
)

BASIS_UNSANDBOXED = "unsandboxed, same user"
BASIS_CLI = "CLI runs as user; the agent's own command sandbox is not evaluated"


@dataclass(frozen=True)
class Credential:
    """One credential on this machine: what kind, what it is called, where it lives."""

    kind: str
    label: str
    location: str
    identity: dict[str, str | None] = field(default_factory=dict)
    """Non-secret identifiers (``role_arn``, ``sso_account_id``, ``sso_role_name``), from ``~/.aws/config`` only."""

    @property
    def id(self) -> str:
        """The stable id: kind, label and location. Never a value."""
        return f"cred:{self.kind}:{self.label}@{self.location}"

    def to_dict(self) -> dict[str, Any]:
        """Serialise for the API."""
        return {"id": self.id, "kind": self.kind, "label": self.label, "location": self.location,
                "identity": dict(self.identity)}  # fmt: skip


def _section_headers(path: Path) -> list[str]:
    """The ``[section]`` names of an INI-style file. Every other line is discarded as it is read."""
    names: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            match = _SECTION_RE.match(line)
            if match:
                names.append(match.group(1).strip())
    return names


def _aws_config(path: Path, shown: str) -> list[Credential]:
    """Profiles and SSO sessions from ``~/.aws/config``, with the three identity keys."""
    out: list[Credential] = []
    current: tuple[str, str] | None = None
    identity: dict[str, str | None] = {}

    def flush() -> None:
        """Emit the section collected so far."""
        if current is not None:
            kind, label = current
            ident = {k: identity.get(k) for k in _IDENTITY_KEYS} if kind == "aws_profile" else {}
            out.append(Credential(kind, label, shown, ident))

    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            header = _SECTION_RE.match(line)
            if header:
                flush()
                identity = {}
                name = header.group(1).strip()
                if name.startswith("sso-session "):
                    current = ("aws_sso_session", name[len("sso-session ") :].strip())
                elif name.startswith("profile "):
                    current = ("aws_profile", name[len("profile ") :].strip())
                elif name == "default":
                    current = ("aws_profile", "default")
                else:
                    current = None
                continue
            keyed = _IDENTITY_LINE_RE.match(line)
            if keyed and current is not None:
                identity[keyed.group(1)] = keyed.group(2)
    flush()
    return out


def _is_private_key(path: Path) -> bool:
    """True when the file's first line is a private-key header. Only that line is read."""
    if path.suffix == ".pub" or path.name in _SSH_NOT_KEYS or not path.is_file():
        return False
    with open(path, "rb") as fh:
        return _PRIVATE_KEY_MARKER in fh.readline(120)


def _scan(ctx: ReadContext) -> tuple[list[Credential], list[str]]:
    """Return (credentials, shown paths of sources that could not be read)."""
    home = ctx.home
    found: list[Credential] = []
    failed: list[str] = []

    def shown(path: Path) -> str:
        """The path as shown to the user, home-relative."""
        return tilde(str(path), home) or str(path)

    def attempt(path: Path, reader: Any) -> None:
        """Run one source; an unreadable source is recorded, not fatal."""
        try:
            if path.exists():
                found.extend(reader(path))
        except OSError as exc:
            logger.warning("credential source unreadable: %s", type(exc).__name__)
            failed.append(shown(path))

    aws = home / ".aws"
    attempt(aws / "config", lambda p: _aws_config(p, shown(p)))
    attempt(aws / "credentials",
            lambda p: [Credential("aws_credentials_profile", n, shown(p)) for n in _section_headers(p)])  # fmt: skip
    ssh = home / ".ssh"
    attempt(ssh, lambda d: [Credential("ssh_key", p.name, shown(d)) for p in sorted(d.iterdir()) if _is_private_key(p)])
    gcloud = home / ".config" / "gcloud"
    attempt(
        gcloud, lambda d: [Credential("gcloud_credential_db", n, shown(d)) for n in _GCLOUD_DBS if (d / n).exists()]
    )
    attempt(gcloud / "configurations",
            lambda d: [Credential("gcloud_configuration", p.name[len("config_") :], shown(d))
                       for p in sorted(d.iterdir()) if p.name.startswith("config_")])  # fmt: skip
    for label, relative in _AGENT_AUTH:
        attempt(home / relative, lambda p, label=label: [Credential("agent_auth_file", label, shown(p))])
    return found, failed


def scan_credentials(ctx: ReadContext) -> list[Credential]:
    """Every credential found under the home directory, as nodes. Names and locations only."""
    return _scan(ctx)[0]


def scan_credentials_with_gaps(ctx: ReadContext) -> tuple[list[Credential], list[str]]:
    """The credential nodes, and the shown paths of sources that exist but could not be read."""
    return _scan(ctx)


def _reach(agent: Agent, ctx: ReadContext) -> tuple[Tri, str | None, str | None]:
    """Return (state, basis, reason) for this agent by the rule of section 6."""
    if agent.kind == "cli":
        return Tri.YES, BASIS_CLI, None
    if agent.kind == "extension":
        return Tri.UNKNOWN, None, "an extension has no direct file access; a native messaging host was not evaluated"
    if agent.kind == "web":
        return (
            Tri.UNKNOWN,
            None,
            "a web page has no direct file access; uploads and browser features were not evaluated",
        )
    sandboxed = ctx.sandboxed.get(agent.id)
    if sandboxed is Tri.NO:
        return Tri.YES, BASIS_UNSANDBOXED, None
    if sandboxed is Tri.YES:
        return Tri.UNKNOWN, None, "sandboxed; file exceptions and user-granted access not evaluated"
    return Tri.UNKNOWN, None, "sandbox status of this app was not determined"


class CredentialsInReachReader:
    """For one agent: which of the machine's credentials the OS lets it open."""

    name = NAME

    def applies_to(self, agent: Agent) -> bool:
        """Every agent gets an answer, even if the answer is unknown."""
        del agent
        return True

    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]:
        """One finding per credential, plus one unknown finding per unreadable source."""
        credentials, failed = _scan(ctx)
        state, basis, reason = _reach(agent, ctx)
        out = [
            Finding(NAME, "credential", c.kind, "user", state, reason, c.label, c.location, c.location, basis=basis)
            for c in credentials
        ]
        out += [
            Finding(
                NAME,
                "credential",
                "credential_source",
                "user",
                Tri.UNKNOWN,
                "source could not be read",
                "credential source",
                path,
                path,
            )
            for path in failed
        ]
        return out


READER = CredentialsInReachReader()
