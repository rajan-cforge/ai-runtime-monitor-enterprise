"""Run-state per agent, read live from the process table (design note section 2).

Joins from a process to an agent, strongest first:

- ``exe``: the executable lies at or under one of the agent's anchors.
- ``script``: the executable is a generic interpreter and the argument
  directly after it is an absolute path under an anchor (symlinks
  resolved). No other argument is ever interpreted.
- ``launchd``: launchd reports this pid for a label the agent claims, and
  the pid is running that job's program.
- ``argv0``: the executable path is unreadable and ``argv[0]`` is an
  absolute path under an anchor. Labelled heuristic.
- ``parent``: a descendant of a process matched by one of the above.

A process name is never used, and an argument list is never parsed:
arguments are written by the process, so parsing them does not converge.

"Not running" is reported only when nothing contradicts it (INV-C). It
becomes ``unknown`` with the reason when the sweep is empty, when a process
of this user has no readable executable and its direct parent is not a
real application that would account for it, when launchd cannot settle a service agent, when the agent has no
install to match against, and, for an agent that runs under node, when at
least one node process could not be classified.

Vigil's own processes are dropped before matching (INV-E): this process
and its descendants, plus the pids Vigil recorded in its pid files. A
recorded pid is accepted only if its process belongs to this user, runs
the same executable as this process, started before the file was written,
and is not itself a descendant of an agent. Nothing a process puts in its
arguments can exclude it, and a pid file can never hide an agent's own
executable.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from claude_monitoring.agents.model import JOIN_EXACT, JOIN_HEURISTIC, Agent, Tri, tilde
from claude_monitoring.agents.registry import DiscoveryContext

logger = logging.getLogger(__name__)

RUNNING = "running"
NOT_RUNNING = "not-running"
UNKNOWN = "unknown"

_INTERPRETER_RE = re.compile(r"^(node|bun|deno|ruby|python)[\d.]*$", re.IGNORECASE)
_NODE_FAMILY_RE = re.compile(r"^(node|bun|deno)[\d.]*$", re.IGNORECASE)
"""Every interpreter-hosted agent in the registry is a node package, so only an
unclassified process of this family can be one of them."""
_PID_FILE_SLACK_SECONDS = 2.0
_APP_BUNDLE_MARK = ".app/Contents/"
_SHELLS = frozenset({"sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "login", "tmux", "screen", "env"})
_STATES = frozenset({RUNNING, NOT_RUNNING, UNKNOWN})
_MAX_PARENT_HOPS = 64
_HEURISTIC_VIAS = frozenset({"argv0"})


@dataclass(frozen=True)
class ProcessInfo:
    """The fields of one live process that matching needs."""

    pid: int
    ppid: int
    name: str
    exe: str
    cmdline: tuple[str, ...] = field(default=(), repr=False)
    """Kept out of ``repr``: an argument list can contain secrets."""
    same_user: bool = True
    started: float = 0.0
    """Process start time, seconds since the epoch. 0.0 when unknown."""


@dataclass(frozen=True)
class RecordedPid:
    """A pid Vigil wrote to one of its pid files, and when the file was written."""

    pid: int
    written_at: float


def read_recorded_pids(pid_files: list[Path]) -> list[RecordedPid]:
    """Read Vigil's pid files. A missing or malformed file contributes nothing."""
    recorded: list[RecordedPid] = []
    for path in pid_files:
        try:
            if path.is_symlink():
                continue
            recorded.append(RecordedPid(int(path.read_text().strip()), path.stat().st_mtime))
        except (OSError, ValueError):
            continue
    return recorded


def default_recorded_pids() -> list[RecordedPid]:
    """The pids recorded by this install's monitor and proxy."""
    try:
        from claude_monitoring.lifecycle import get_monitor_pid_file, get_proxy_pid_file

        return read_recorded_pids([get_monitor_pid_file(), get_proxy_pid_file()])
    except Exception as exc:  # no pid files is the normal case when the monitor is stopped
        logger.warning("could not read pid files: %s", type(exc).__name__)
        return []


@dataclass(frozen=True)
class MatchedProcess:
    """A process attributed to an agent, and how (see the module docstring)."""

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

    def __post_init__(self) -> None:
        if self.state not in _STATES:
            raise ValueError("state must be running, not-running or unknown")
        if self.state == UNKNOWN and not self.reason:
            raise ValueError("an unknown run-state must carry a reason")
        if self.state != UNKNOWN and self.reason:
            raise ValueError("a reason is only allowed on an unknown run-state")

    @property
    def tri(self) -> Tri:
        """The tri-state equivalent of ``state``."""
        return {RUNNING: Tri.YES, NOT_RUNNING: Tri.NO}.get(self.state, Tri.UNKNOWN)

    def to_dict(self, home: Path) -> dict:
        """Serialise for the API. Paths are home-relative; the argument list is never included."""
        procs = [{"pid": p.pid, "exe": tilde(p.exe, home), "via": p.via} for p in self.processes]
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

        me = psutil.Process().username()
        out: list[ProcessInfo] = []
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
            info = proc.info
            out.append(
                ProcessInfo(
                    pid=int(info.get("pid") or 0),
                    ppid=int(info.get("ppid") or 0),
                    name=info.get("name") or "",
                    exe=info.get("exe") or "",
                    cmdline=tuple(info.get("cmdline") or ()),
                    same_user=same_user_or_unknown(info.get("username"), me),
                    started=float(info.get("create_time") or 0.0),
                )
            )
        return out
    except Exception as exc:  # the sweep is best-effort; the caller reports unknown
        logger.warning("process sweep failed: %s", type(exc).__name__)
        return None


def same_user_or_unknown(username: str | None, me: str) -> bool:
    """Whether a process is treated as this user's. An owner that cannot be read counts as this user's."""
    return username is None or username == me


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


def script_argument(cmdline: tuple[str, ...]) -> str | None:
    """The script an interpreter runs, when it can be read without interpretation.

    Only the argument directly after the interpreter counts, and only when
    it is an absolute path. Anything else (flags first, a rewritten title,
    a relative path, no arguments) returns ``None``: unclassified.
    """
    if len(cmdline) >= 2 and cmdline[1].startswith("/"):
        return os.path.realpath(cmdline[1])
    return None


def is_interpreter(path: str) -> bool:
    """True when ``path`` names a generic interpreter such as ``node`` or ``python3.12``."""
    return bool(_INTERPRETER_RE.match(Path(path).name))


def _vigil_pids(recorded: list[RecordedPid], by_pid: dict[int, ProcessInfo], own_exe: str) -> set[int]:
    """Recorded pids that verifiably belong to this Vigil install.

    A pid file is writable by anything running as this user, and a pid is
    reused after its process exits. A recorded pid counts only if the
    process holding it now belongs to this user, runs the same executable
    as this process (the install's interpreter), and started before the pid
    file was written.
    """
    if not own_exe:
        return set()
    out: set[int] = set()
    for r in recorded:
        proc = by_pid.get(r.pid)
        if proc is None or not proc.same_user or proc.exe != own_exe:
            continue
        if 0.0 < proc.started <= r.written_at + _PID_FILE_SLACK_SECONDS:
            out.add(r.pid)
    return out


def _subtree(roots: set[int], children: dict[int, list[int]]) -> set[int]:
    seen: set[int] = set()
    stack = list(roots)
    while stack:
        pid = stack.pop()
        if pid not in seen:
            seen.add(pid)
            stack.extend(children.get(pid, ()))
    return seen


def _match_by_path(proc: ProcessInfo, anchors: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Match one process by its own paths. Returns (agent id, via) or ``None``."""
    if proc.exe:
        owner = _owner_of(proc.exe, anchors)
        if owner is not None:
            return owner, "exe"
        if is_interpreter(proc.exe) and (script := script_argument(proc.cmdline)):
            owner = _owner_of(script, anchors)
            if owner is not None:
                return owner, "script"
        return None
    if proc.cmdline and proc.cmdline[0].startswith("/"):
        owner = _owner_of(proc.cmdline[0], anchors)
        if owner is not None:
            return owner, "argv0"
    return None


def _classified_by_parent(proc: ProcessInfo, by_pid: dict[int, ProcessInfo]) -> bool:
    """True when the direct parent is a real application, so the child is part of it.

    The parent must have a readable executable inside an app bundle and must
    not be a shell or an interpreter. A shell, a terminal's shell, launchd
    or a plain daemon proves nothing: those are how agents get launched.
    Only the direct parent is considered.
    """
    parent = by_pid.get(proc.ppid)
    if parent is None or not parent.exe or _APP_BUNDLE_MARK not in parent.exe:
        return False
    name = Path(parent.exe).name
    return not (is_interpreter(name) or name.lstrip("-") in _SHELLS)


def _match_launchd(
    agents: list[Agent],
    launchd_pids: dict[str, int] | None,
    by_pid: dict[int, ProcessInfo],
    excluded: set[int],
    matched: dict[int, tuple[str, str]],
) -> dict[str, str]:
    """Add launchd-reported pids to ``matched``. Returns agent id -> reason it is unknown."""
    doubts: dict[str, str] = {}
    for agent in agents:
        for label, program in agent.launchd_programs.items():
            if launchd_pids is None:
                doubts[agent.id] = "launchd could not be asked about this agent's service"
                continue
            pid = launchd_pids.get(label)
            if pid is None or pid in excluded:
                continue
            proc = by_pid.get(pid)
            if proc is None:
                doubts[agent.id] = "launchd reports a pid that is not in the process snapshot"
            elif proc.exe != program:
                doubts[agent.id] = "the pid launchd reports is not running this service's program"
            else:
                matched.setdefault(pid, (agent.id, "launchd"))
    return doubts


def _count_unclassified(
    procs: list[ProcessInfo], by_pid: dict[int, ProcessInfo], settled: set[int], attributed: set[int]
) -> tuple[int, int]:
    """Count this user's processes that could not be read, and node processes that could not be classified.

    ``settled`` are pids already matched to an agent or excluded as Vigil.
    ``attributed`` are pids attributed to an agent through a parent.

    A process with no readable executable (rulings 2026-12-01):
    (a) ``argv[0]`` names a node-family interpreter: an unclassified node process.
    (b) it descends from an agent, or its direct parent is a real application
        (inside an app bundle, not a shell or interpreter): it is accounted for.
    (c) anything else with a non-interpreter ``argv[0]``: unreadable.
    """
    unreadable = opaque = 0
    for proc in procs:
        if proc.pid in settled or not proc.same_user:
            continue
        if proc.exe:
            if _NODE_FAMILY_RE.match(Path(proc.exe).name) and script_argument(proc.cmdline) is None:
                opaque += 1
            continue
        argv0 = Path(proc.cmdline[0]).name if proc.cmdline else ""
        if _NODE_FAMILY_RE.match(argv0):
            opaque += 1
        elif not is_interpreter(argv0) and proc.pid not in attributed and not _classified_by_parent(proc, by_pid):
            unreadable += 1
    return unreadable, opaque


def compute_run_states(
    agents: list[Agent],
    procs: list[ProcessInfo] | None,
    ctx: DiscoveryContext,
    self_pid: int | None = None,
    launchd_pids: dict[str, int] | None = None,
    vigil_pids: list[RecordedPid] | None = None,
) -> dict[str, RunState]:
    """Return a run-state for every agent. No agent is ever left without one.

    ``launchd_pids`` is label -> pid as reported by launchd, or ``None`` when
    launchd could not be asked. ``vigil_pids`` are the pids Vigil recorded
    in its pid files; by default they are read from this install. ``ctx`` is
    accepted so callers pass one context to discovery and run-state alike.
    """
    del ctx
    if procs is None:
        return {a.id: RunState(UNKNOWN, reason="process sweep failed") for a in agents}
    if not procs:
        return {a.id: RunState(UNKNOWN, reason="process sweep returned no processes") for a in agents}

    own = os.getpid() if self_pid is None else self_pid
    children: dict[int, list[int]] = {}
    by_pid: dict[int, ProcessInfo] = {}
    for proc in procs:
        by_pid[proc.pid] = proc
        children.setdefault(proc.ppid, []).append(proc.pid)
    anchors = sorted(((anc, a.id) for a in agents for anc in a.anchors), key=lambda t: len(t[0]), reverse=True)
    recorded = default_recorded_pids() if vigil_pids is None else vigil_pids
    own_exe = by_pid[own].exe if own in by_pid else ""
    agent_roots = {p.pid for p in procs if _match_by_path(p, anchors) is not None}
    under_agents = _subtree(agent_roots, children)
    vigil = _vigil_pids(recorded, by_pid, own_exe) - under_agents
    # This process's own descendants are excluded outright. A pid-file pid is weaker
    # evidence, so an agent executable beneath one stays visible.
    excluded = _subtree({own}, children) | (_subtree(vigil, children) - agent_roots)

    matched: dict[int, tuple[str, str]] = {}
    for proc in procs:
        if proc.pid not in excluded and (hit := _match_by_path(proc, anchors)) is not None:
            matched[proc.pid] = hit
    doubts = _match_launchd(agents, launchd_pids, by_pid, excluded, matched)

    found: dict[str, list[MatchedProcess]] = {a.id: [] for a in agents}
    for pid, (agent_id, via) in matched.items():
        found[agent_id].append(MatchedProcess(pid, by_pid[pid].exe or by_pid[pid].cmdline[0], via))
    attributed: set[int] = set()
    for proc in procs:
        if proc.pid in matched or proc.pid in excluded:
            continue
        cursor, hops = proc.ppid, 0
        while cursor in by_pid and cursor not in excluded and hops < _MAX_PARENT_HOPS:
            if cursor in matched:
                found[matched[cursor][0]].append(MatchedProcess(proc.pid, proc.exe, "parent"))
                attributed.add(proc.pid)
                break
            cursor, hops = by_pid[cursor].ppid, hops + 1

    unreadable, opaque = _count_unclassified(procs, by_pid, set(matched) | excluded, attributed)

    states: dict[str, RunState] = {}
    for agent in agents:
        direct = [p for p in found[agent.id] if p.via != "parent"]
        if direct:
            join = JOIN_HEURISTIC if all(p.via in _HEURISTIC_VIAS for p in direct) else JOIN_EXACT
            states[agent.id] = RunState(RUNNING, join=join, processes=sorted(found[agent.id], key=lambda p: p.pid))
        elif not agent.anchors:
            reason = agent.no_process_reason or "no install was found, so there is nothing to match processes against"
            states[agent.id] = RunState(UNKNOWN, reason=reason)
        elif agent.id in doubts:
            states[agent.id] = RunState(UNKNOWN, reason=doubts[agent.id])
        elif unreadable:
            noun = "process" if unreadable == 1 else "processes"
            reason = f"{unreadable} {noun} could not be read (Docker Desktop is a common cause)"
            states[agent.id] = RunState(UNKNOWN, reason=reason)
        elif opaque > 0 and agent.interpreter_hosted:
            noun = "process" if opaque == 1 else "processes"
            reason = f"{opaque} node {noun} could not be classified"
            states[agent.id] = RunState(UNKNOWN, reason=reason)
        else:
            states[agent.id] = RunState(NOT_RUNNING)
    return states
