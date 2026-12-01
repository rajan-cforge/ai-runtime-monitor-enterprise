"""Run-state per agent, read live from the process table (design note section 2).

The only exact join from a process to an agent is a path: the
executable lies at or under one of the agent's anchors, or the
executable is a generic interpreter whose script argument does. A
process name is never used: Claude Code's process name is its version
string, and "Cursor" is a substring of an Apple system service.

Vigil's own process tree is dropped before matching (INV-E).
"""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from claude_monitoring.agents.model import JOIN_EXACT, Agent, Tri, tilde
from claude_monitoring.agents.registry import DiscoveryContext

logger = logging.getLogger(__name__)

RUNNING = "running"
NOT_RUNNING = "not-running"
UNKNOWN = "unknown"

_INTERPRETERS = frozenset({"node", "bun", "deno", "python", "python3", "ruby"})
_MAX_PARENT_HOPS = 64


@dataclass(frozen=True)
class ProcessInfo:
    """The fields of one live process that matching needs."""

    pid: int
    ppid: int
    name: str
    exe: str
    cmdline: tuple[str, ...] = ()


@dataclass(frozen=True)
class MatchedProcess:
    """A process attributed to an agent, and how: ``exe``, ``script``, ``launchd`` or ``parent``."""

    pid: int
    exe: str
    via: str


@dataclass
class RunState:
    """Whether an agent is running, with the processes that prove it."""

    state: str
    reason: str | None = None
    join: str | None = None
    processes: list[MatchedProcess] = field(default_factory=list)

    @property
    def tri(self) -> Tri:
        """The tri-state equivalent of ``state``."""
        return {RUNNING: Tri.YES, NOT_RUNNING: Tri.NO}.get(self.state, Tri.UNKNOWN)

    def to_dict(self, home: Path | None = None) -> dict:
        """Serialise for the API. The argument list is never included."""
        procs = [
            {"pid": p.pid, "exe": tilde(p.exe, home) if home is not None else p.exe, "via": p.via}
            for p in self.processes
        ]
        return {
            "state": self.state,
            "reason": self.reason,
            "join": self.join,
            "process_count": len(procs),
            "processes": procs,
        }


def snapshot_processes() -> list[ProcessInfo] | None:
    """Read the live process table. Returns ``None`` when the sweep itself fails."""
    try:
        import psutil

        out: list[ProcessInfo] = []
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
            info = proc.info
            out.append(
                ProcessInfo(
                    pid=int(info.get("pid") or 0),
                    ppid=int(info.get("ppid") or 0),
                    name=info.get("name") or "",
                    exe=info.get("exe") or "",
                    cmdline=tuple(info.get("cmdline") or ()),
                )
            )
        return out
    except Exception as exc:  # the sweep is best-effort; the caller reports unknown
        logger.warning("process sweep failed: %s", type(exc).__name__)
        return None


def parse_launchctl_list(text: str) -> dict[str, int]:
    """Parse ``launchctl list`` output into label -> pid, for jobs that have a pid."""
    pids: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0].isdigit():
            pids[parts[2]] = int(parts[0])
    return pids


def snapshot_launchd_pids() -> dict[str, int] | None:
    """Ask launchd which pid each of the user's jobs has. ``None`` when it cannot be asked."""
    try:
        done = subprocess.run(["/bin/launchctl", "list"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("launchctl list failed: %s", type(exc).__name__)
        return None
    return parse_launchctl_list(done.stdout) if done.returncode == 0 else None


def _under(path: str, anchor: str) -> bool:
    return path == anchor or path.startswith(anchor + "/")


def _owner_of(path: str, anchors: list[tuple[str, str]]) -> str | None:
    """Return the agent id whose longest anchor contains ``path``."""
    for anchor, agent_id in anchors:  # sorted longest first
        if _under(path, anchor):
            return agent_id
    return None


def _descendants(root: int, children: dict[int, list[int]]) -> set[int]:
    seen: set[int] = set()
    stack = [root]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        stack.extend(children.get(pid, ()))
    return seen


def _direct_matches(
    procs: list[ProcessInfo], anchors: list[tuple[str, str]], excluded: set[int]
) -> dict[int, tuple[str, str]]:
    """Map pid to (agent id, via) for processes matched by their own path."""
    matched: dict[int, tuple[str, str]] = {}
    for proc in procs:
        if proc.pid in excluded or not proc.exe:
            continue
        owner = _owner_of(proc.exe, anchors)
        if owner is not None:
            matched[proc.pid] = (owner, "exe")
            continue
        if Path(proc.exe).name in _INTERPRETERS:
            for arg in proc.cmdline[1:]:
                if arg.startswith("/") and (owner := _owner_of(arg, anchors)) is not None:
                    matched[proc.pid] = (owner, "script")
                    break
    return matched


def compute_run_states(
    agents: list[Agent],
    procs: list[ProcessInfo] | None,
    ctx: DiscoveryContext,
    self_pid: int | None = None,
    launchd_pids: dict[str, int] | None = None,
) -> dict[str, RunState]:
    """Return a run-state for every agent. No agent is ever left without one.

    ``launchd_pids`` (label -> pid, from launchd itself) adds an exact join
    for a service whose process hides its script path. Only labels that an
    agent claims through an exact ``launch_agent`` component are used.
    """
    if procs is None:
        return {a.id: RunState(UNKNOWN, reason="process sweep failed") for a in agents}

    own = os.getpid() if self_pid is None else self_pid
    children: dict[int, list[int]] = {}
    by_pid: dict[int, ProcessInfo] = {}
    for proc in procs:
        by_pid[proc.pid] = proc
        children.setdefault(proc.ppid, []).append(proc.pid)
    excluded = _descendants(own, children)

    anchors = sorted(((anc, a.id) for a in agents for anc in a.anchors), key=lambda t: len(t[0]), reverse=True)
    matched = _direct_matches(procs, anchors, excluded)
    for agent in agents:
        for comp in agent.components:
            pid = (
                (launchd_pids or {}).get(comp.name) if comp.kind == "launch_agent" and comp.join == JOIN_EXACT else None
            )
            if pid is not None and pid in by_pid and pid not in excluded and pid not in matched:
                matched[pid] = (agent.id, "launchd")

    found: dict[str, list[MatchedProcess]] = {a.id: [] for a in agents}
    for pid, (agent_id, via) in matched.items():
        found[agent_id].append(MatchedProcess(pid, by_pid[pid].exe, via))
    for proc in procs:
        if proc.pid in matched or proc.pid in excluded:
            continue
        cursor, hops = proc.ppid, 0
        while cursor in by_pid and cursor not in excluded and hops < _MAX_PARENT_HOPS:
            if cursor in matched:
                found[matched[cursor][0]].append(MatchedProcess(proc.pid, proc.exe, "parent"))
                break
            cursor, hops = by_pid[cursor].ppid, hops + 1

    states: dict[str, RunState] = {}
    for agent in agents:
        if found[agent.id]:
            ordered = sorted(found[agent.id], key=lambda p: p.pid)
            states[agent.id] = RunState(RUNNING, join=JOIN_EXACT, processes=ordered)
        elif not agent.anchors:
            reason = agent.no_process_reason or "no process anchor for this agent"
            states[agent.id] = RunState(UNKNOWN, reason=reason)
        else:
            states[agent.id] = RunState(NOT_RUNNING)
    return states
