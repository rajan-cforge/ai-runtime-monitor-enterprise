"""The permission-reader interface (design note section 3).

A reader takes an agent and returns findings. Each finding is a tri-state
with its source. Readers live one per module in ``agents/readers/`` and
export ``READER``; adding a reader is adding one file.

``Finding`` has no free-form field. ``label`` is a name, ``location`` is a
path, env-var name or config key, and ``basis`` is a fixed phrase chosen by
code. None of them may ever hold a credential value.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from claude_monitoring.agents.model import Agent, Tri

logger = logging.getLogger(__name__)

CATEGORIES = frozenset({"permission", "integration", "credential"})
_SCOPE_RE = re.compile(r"^(user|managed|project:.+|process:\d+|session:.+)$")


@dataclass(frozen=True)
class Finding:
    """One fact about what an agent may do, with its tri-state and where it came from."""

    reader: str
    category: str
    key: str
    scope: str
    state: Tri
    reason: str | None
    label: str
    location: str | None
    source: str
    heuristic: bool = False
    basis: str | None = None

    def __post_init__(self) -> None:
        if self.state is Tri.UNKNOWN and not self.reason:
            raise ValueError("an unknown finding must carry a reason")
        if self.state is not Tri.UNKNOWN and self.reason:
            raise ValueError("a reason is only allowed on an unknown finding")
        if not _SCOPE_RE.match(self.scope):
            raise ValueError("scope must be user, managed, project:<path>, process:<pid> or session:<id>")
        if self.category not in CATEGORIES:
            raise ValueError("category must be permission, integration or credential")

    def to_dict(self) -> dict[str, Any]:
        """Serialise for the API."""
        return {
            "reader": self.reader,
            "category": self.category,
            "key": self.key,
            "scope": self.scope,
            "state": self.state.value,
            "reason": self.reason,
            "label": self.label,
            "location": self.location,
            "source": self.source,
            "heuristic": self.heuristic,
            "basis": self.basis,
        }


@dataclass(frozen=True)
class ReadContext:
    """Everything a reader may look at. Injectable so tests run against a planted home."""

    home: Path
    managed_dir: Path = Path("/Library/Application Support/ClaudeCode")
    projects: tuple[str, ...] = ()
    """Project directories seen in the agent's sessions."""
    process_args: dict[int, tuple[str, ...]] | None = None
    """pid -> argument list of the agent's own live processes. ``None`` = not available."""
    sandboxed: dict[str, Tri] = field(default_factory=dict)
    """agent id -> whether its app carries the macOS app-sandbox entitlement."""
    disabled: frozenset[str] = frozenset()
    """Names of readers switched off."""


class PermissionReader(Protocol):
    """What every module in ``agents/readers/`` exports as ``READER``."""

    name: str

    def applies_to(self, agent: Agent) -> bool:
        """Whether this reader has anything to say about the agent."""

    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]:
        """Return the findings for one agent."""


def unknown(reader: str, category: str, key: str, reason: str, label: str = "", source: str = "") -> Finding:
    """Build an unknown finding at user scope."""
    return Finding(reader, category, key, "user", Tri.UNKNOWN, reason, label or key, None, source or reader)


def load_readers() -> list[PermissionReader]:
    """Import every module in ``agents/readers/`` and collect its ``READER``."""
    from claude_monitoring.agents import readers as package

    found: list[PermissionReader] = []
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda m: m.name):
        try:
            module = importlib.import_module(f"{package.__name__}.{info.name}")
        except Exception as exc:  # one broken reader must not remove the others
            logger.warning("reader %s failed to import: %s", info.name, type(exc).__name__)
            continue
        reader = getattr(module, "READER", None)
        if reader is not None:
            found.append(reader)
    return found


def _checked(produced: object) -> list[Finding]:
    """Reject anything a reader returns that is not a list of findings."""
    if not isinstance(produced, list) or not all(isinstance(f, Finding) for f in produced):
        raise TypeError("reader returned something that is not a list of findings")
    return produced


def run_readers(agent: Agent, ctx: ReadContext, readers: list[PermissionReader] | None = None) -> list[Finding]:
    """Run every applicable reader. A failure or a disabled reader yields one unknown finding."""
    out: list[Finding] = []
    for reader in load_readers() if readers is None else readers:
        try:
            if not reader.applies_to(agent):
                continue
            if reader.name in ctx.disabled:
                out.append(unknown(reader.name, "permission", "reader", "reader_disabled"))
                continue
            out.extend(_checked(reader.read(agent, ctx)))
        except Exception as exc:  # never the exception text: it can carry paths or values
            logger.warning("reader %s failed: %s", getattr(reader, "name", "?"), type(exc).__name__)
            name = str(getattr(reader, "name", "unknown_reader"))
            out.append(unknown(name, "permission", "reader", f"reader_error: {type(exc).__name__}"))
    return out
