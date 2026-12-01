"""Shared value types for the agent surface (design note sections 1 to 3).

Every type here is plain data: names, labels and paths. Names and labels
are copied verbatim from plists and the database, so they are untrusted
text. A consumer must render them as text, never as markup.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path

JOIN_EXACT = "exact"
JOIN_HEURISTIC = "heuristic"


class Tri(str, enum.Enum):
    """The three states every permission, integration and coverage cell can take."""

    YES = "known-yes"
    NO = "known-no"
    UNKNOWN = "unknown"


def tilde(path: str | None, home: Path) -> str | None:
    """Rewrite a path under ``home`` to start with ``~`` so output carries no username."""
    if path is None:
        return None
    home_str = str(home)
    if path == home_str:
        return "~"
    if path.startswith(home_str + "/"):
        return "~" + path[len(home_str) :]
    return path


@dataclass(frozen=True)
class TriValue:
    """A tri-state with the reason that is mandatory when the state is unknown."""

    state: Tri
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.state is Tri.UNKNOWN and not self.reason:
            raise ValueError("an unknown state must say why")
        if self.state is not Tri.UNKNOWN and self.reason:
            raise ValueError("a reason is only allowed on an unknown state")

    def to_dict(self) -> dict:
        """Serialise for the API."""
        return {"state": self.state.value, "reason": self.reason}


@dataclass(frozen=True)
class Component:
    """One installed part of exactly one agent (app, CLI, helper, LaunchAgent, ...)."""

    kind: str
    name: str
    path: str | None
    join: str
    source: str

    def to_dict(self) -> dict:
        """Serialise for the API."""
        return {"kind": self.kind, "name": self.name, "path": self.path, "join": self.join, "source": self.source}


@dataclass
class Agent:
    """A product that can act on the user's behalf with a model in the loop."""

    id: str
    name: str
    kind: str
    known: bool
    installed: TriValue
    aliases: tuple[str, ...] = ()
    version: str | None = None
    components: list[Component] = field(default_factory=list)
    anchors: tuple[str, ...] = ()
    """Absolute paths that identify this agent's processes. Not serialised."""
    session_agent_types: tuple[str, ...] = ()
    launchd_programs: dict[str, str] = field(default_factory=dict)
    """Label -> resolved program path, for LaunchAgents claimed by label. Not serialised."""
    interpreter_hosted: bool = False
    """True when the agent runs as a script under a generic interpreter such as node."""
    no_process_reason: str | None = None
    """Why this agent can never be matched to a process, when it cannot."""

    def to_dict(self) -> dict:
        """Serialise for the API. Anchors stay internal."""
        return {
            "id": self.id,
            "aliases": list(self.aliases),
            "name": self.name,
            "kind": self.kind,
            "known": self.known,
            "installed": self.installed.to_dict(),
            "version": self.version,
            "components": [c.to_dict() for c in self.components],
        }
