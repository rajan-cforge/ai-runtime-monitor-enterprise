"""Run-state per agent, read live from the process table (design note section 2).

Joins from a process to an agent, strongest first:

- ``exe``: the executable lies at or under one of the agent's anchors.
- ``script``: the executable is a generic interpreter and its script,
  the argument directly after the interpreter (symlinks resolved), lies
  under an anchor.
- ``script-after-flags``: as above, but interpreter flags come first. A
  flag can take a value (``--require <file>``), so the path may be a flag
  value and not the script. Labelled heuristic.
- ``launchd``: launchd reports this pid for a label the agent claims, and
  the pid is running that job's program.
- ``argv0``: the executable path is unreadable and ``argv[0]`` is an
  absolute path under an anchor. Labelled heuristic: ``argv[0]`` can be set
  by the process.
- ``parent``: a descendant of a process matched by one of the above.

A process name is never used: Claude Code's process name is its version
string, and "Cursor" is a substring of an Apple system service.

Vigil's own processes, and everything they start, are dropped before
matching (INV-E). A process counts as Vigil only on facts it cannot fake
by choosing its arguments: it is this process, or it runs this very
interpreter with ``-m claude_monitoring`` or with this install's own
console script as the script. Vigil-looking text anywhere else in an
argument list excludes nothing, so a process cannot hide by naming itself. When the evidence cannot support "not running", the
state is ``unknown`` with the reason (INV-C).
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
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
opaque process of this family can be one of them in disguise."""
_PYTHON_VALUE_FLAGS = frozenset({"-X", "-W"})
_VIGIL_SCRIPT_NAMES = ("ai-monitor", "claude-watch")
_VIGIL_MODULE = "claude_monitoring"
_MAX_PARENT_HOPS = 64
_HEURISTIC_VIAS = frozenset({"argv0", "script-after-flags"})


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


@dataclass(frozen=True)
class VigilIdentity:
    """The facts that identify this Vigil install's own processes."""

    interpreter: str
    """Resolved path of the Python interpreter this install runs under."""
    scripts: frozenset[str]
    """Resolved paths of this install's console scripts."""


def default_vigil_identity() -> VigilIdentity:
    """The identity of the running install: its interpreter and the console scripts beside it.

    The interpreter is taken from the process table's view of this very
    process, because that is what other processes are compared against. On
    a macOS framework Python it differs from ``realpath(sys.executable)``.
    """
    interpreter = os.path.realpath(sys.executable)
    try:
        import psutil

        interpreter = psutil.Process().exe() or interpreter
    except Exception as exc:  # fall back to the resolved sys.executable
        logger.warning("could not read own executable: %s", type(exc).__name__)
    bin_dir = Path(sys.executable).parent
    scripts = frozenset(os.path.realpath(bin_dir / name) for name in _VIGIL_SCRIPT_NAMES)
    return VigilIdentity(interpreter=interpreter, scripts=scripts)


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
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
            info = proc.info
            out.append(
                ProcessInfo(
                    pid=int(info.get("pid") or 0),
                    ppid=int(info.get("ppid") or 0),
                    name=info.get("name") or "",
                    exe=info.get("exe") or "",
                    cmdline=tuple(info.get("cmdline") or ()),
                    same_user=info.get("username") == me,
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


def script_argument(cmdline: tuple[str, ...]) -> tuple[str, bool] | None:
    """The script an interpreter was started with, symlinks resolved, and whether that is certain.

    Certain means the path is the argument directly after the interpreter.
    When flags come first, the first path-shaped argument is returned as
    uncertain: it may be a flag's value. ``None`` means the script cannot
    be determined (no arguments, a rewritten title, or a relative path).
    """
    if len(cmdline) < 2:
        return None
    if not cmdline[1].startswith("-"):
        return (os.path.realpath(cmdline[1]), True) if cmdline[1].startswith("/") else None
    for arg in cmdline[2:]:
        if arg.startswith("/"):
            return os.path.realpath(arg), False
    return None


def is_interpreter(path: str) -> bool:
    """True when ``path`` names a generic interpreter such as ``node`` or ``python3.12``."""
    return bool(_INTERPRETER_RE.match(Path(path).name))


def _python_module(cmdline: tuple[str, ...]) -> str | None:
    """The module of ``python [options] -m <module>``, or ``None``."""
    index = 1
    while index < len(cmdline):
        arg = cmdline[index]
        if arg == "-m":
            return cmdline[index + 1] if index + 1 < len(cmdline) else None
        if not arg.startswith("-"):
            return None
        index += 2 if arg in _PYTHON_VALUE_FLAGS else 1
    return None


def _is_vigil(proc: ProcessInfo, vigil: VigilIdentity) -> bool:
    """True only for this install's own entry points, run by this install's interpreter."""
    if not proc.same_user or not proc.exe or proc.exe != vigil.interpreter:
        return False
    module = _python_module(proc.cmdline)
    if module is not None:
        return module.split(".")[0] == _VIGIL_MODULE
    script = script_argument(proc.cmdline)
    return script is not None and script[1] and script[0] in vigil.scripts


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
            owner = _owner_of(script[0], anchors)
            if owner is not None:
                return owner, "script" if script[1] else "script-after-flags"
        return None
    if proc.cmdline and proc.cmdline[0].startswith("/"):
        owner = _owner_of(proc.cmdline[0], anchors)
        if owner is not None:
            return owner, "argv0"
    return None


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


def compute_run_states(
    agents: list[Agent],
    procs: list[ProcessInfo] | None,
    ctx: DiscoveryContext,
    self_pid: int | None = None,
    launchd_pids: dict[str, int] | None = None,
    vigil: VigilIdentity | None = None,
) -> dict[str, RunState]:
    """Return a run-state for every agent. No agent is ever left without one.

    ``launchd_pids`` is label -> pid as reported by launchd, or ``None`` when
    launchd could not be asked. ``ctx`` is accepted so callers pass one
    context to discovery and run-state alike.
    """
    del ctx
    if procs is None:
        return {a.id: RunState(UNKNOWN, reason="process sweep failed") for a in agents}

    own = os.getpid() if self_pid is None else self_pid
    children: dict[int, list[int]] = {}
    by_pid: dict[int, ProcessInfo] = {}
    for proc in procs:
        by_pid[proc.pid] = proc
        children.setdefault(proc.ppid, []).append(proc.pid)
    anchors = sorted(((anc, a.id) for a in agents for anc in a.anchors), key=lambda t: len(t[0]), reverse=True)
    identity = vigil or default_vigil_identity()
    vigil_pids = {p.pid for p in procs if _is_vigil(p, identity) and _match_by_path(p, anchors) is None}
    excluded = _subtree({own} | vigil_pids, children)

    matched: dict[int, tuple[str, str]] = {}
    unreadable = opaque = 0
    for proc in procs:
        if proc.pid in excluded:
            continue
        hit = _match_by_path(proc, anchors)
        if hit is not None:
            matched[proc.pid] = hit
        elif not proc.same_user:
            continue
        elif not proc.exe and not (proc.cmdline and proc.cmdline[0].startswith("/")):
            unreadable += 1
        elif _NODE_FAMILY_RE.match(Path(proc.exe).name) and script_argument(proc.cmdline) is None:
            opaque += 1
    doubts = _match_launchd(agents, launchd_pids, by_pid, excluded, matched)
    opaque -= sum(
        1
        for pid, (_, via) in matched.items()
        if via == "launchd"
        and _NODE_FAMILY_RE.match(Path(by_pid[pid].exe).name)
        and script_argument(by_pid[pid].cmdline) is None
    )

    found: dict[str, list[MatchedProcess]] = {a.id: [] for a in agents}
    for pid, (agent_id, via) in matched.items():
        found[agent_id].append(MatchedProcess(pid, by_pid[pid].exe or by_pid[pid].cmdline[0], via))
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
        direct = [p for p in found[agent.id] if p.via != "parent"]
        if direct:
            join = JOIN_HEURISTIC if all(p.via in _HEURISTIC_VIAS for p in direct) else JOIN_EXACT
            states[agent.id] = RunState(RUNNING, join=join, processes=sorted(found[agent.id], key=lambda p: p.pid))
        elif not agent.anchors and not agent.launchd_programs:
            states[agent.id] = RunState(UNKNOWN, reason=agent.no_process_reason or "no process anchor for this agent")
        elif agent.id in doubts:
            states[agent.id] = RunState(UNKNOWN, reason=doubts[agent.id])
        elif unreadable:
            states[agent.id] = RunState(UNKNOWN, reason=f"{unreadable} of this user's processes could not be read")
        elif opaque > 0 and agent.interpreter_hosted:
            reason = f"{opaque} node processes do not show which script they run"
            states[agent.id] = RunState(UNKNOWN, reason=reason)
        else:
            states[agent.id] = RunState(NOT_RUNNING)
    return states
