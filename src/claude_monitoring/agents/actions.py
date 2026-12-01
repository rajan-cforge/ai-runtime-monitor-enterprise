"""What an agent did, from existing tables only (design note sections 2 and 4, Day 3 item 3).

Everything here is attributed through ``session_id``: a tool event, an API
call or an install belongs to an agent because its session does. Nothing
is attributed by host list or by guess (INV-D). Filesystem-watcher rows
carry no session id and are only counted as unattributed.

``touched`` is evidence that an agent referred to a credential: a file
tool on its path, or a command that names its path or its AWS profile.
Evidence is a pointer (type, session, event id, time), never the text. A
reference is not proof of a read, and no reference is not proof of no
access, so ``touched`` is ``known-yes`` or ``unknown``, never ``known-no``.

Command text is masked only for the commands returned, never for the
whole table.
"""

from __future__ import annotations

import datetime
import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from claude_monitoring.agents.masking import mask_text
from claude_monitoring.agents.model import JOIN_EXACT, JOIN_HEURISTIC, Agent, Tri, tilde
from claude_monitoring.agents.readers.credentials_in_reach import Credential

logger = logging.getLogger(__name__)

WINDOW_DAYS = 7
MAX_EVIDENCE = 20
MAX_RECENT_COMMANDS = 20
MAX_HOSTS = 20
_MAX_COMMAND_CHARS = 300
_FILE_TOOLS = {"Read": "read", "Edit": "edited", "MultiEdit": "edited", "NotebookEdit": "edited", "Write": "written"}
_SYNTHETIC_SESSION_PREFIX = "desktop_"
REASON_NO_REFERENCE = "no reference recorded in 7d; indirect and default-credential use not observable"
REASON_NO_TELEMETRY = "no tool telemetry for this agent"


@dataclass
class AgentActions:
    """One agent's activity inside the window."""

    has_sessions: bool = False
    has_tool_telemetry: bool = False
    join: str = JOIN_EXACT
    commands_total: int = 0
    installs_total: int = 0
    files: dict[str, int] = field(default_factory=lambda: {"read": 0, "edited": 0, "written": 0})
    hosts: list[dict[str, Any]] = field(default_factory=list)
    recent_commands: list[dict[str, Any]] = field(default_factory=list)
    touched: dict[str, dict[str, Any]] = field(default_factory=dict)
    """credential id -> {count, last_seen, evidence}. Only credentials with evidence appear."""
    mcp_calls: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise for the API."""
        return {
            "has_sessions": self.has_sessions,
            "has_tool_telemetry": self.has_tool_telemetry,
            "join": self.join,
            "commands_total": self.commands_total,
            "installs_total": self.installs_total,
            "files": dict(self.files),
            "hosts": list(self.hosts),
            "recent_commands": list(self.recent_commands),
            "mcp_calls": list(self.mcp_calls),
        }


def _since(now: datetime.datetime | None) -> str:
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    return (moment - datetime.timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")


@dataclass(frozen=True)
class _Target:
    """How one credential can be referred to."""

    credential_id: str
    paths: tuple[str, ...]
    profile_re: re.Pattern[str] | None


def _targets(credentials: list[Credential], home: Path) -> list[_Target]:
    """For each credential, the paths (home-relative and absolute) and profile pattern that name it."""
    out: list[_Target] = []
    for cred in credentials:
        location = cred.location
        if cred.kind in ("ssh_key", "gcloud_credential_db"):
            location = f"{cred.location}/{cred.label}"
        elif cred.kind == "gcloud_configuration":
            location = f"{cred.location}/config_{cred.label}"
        absolute = str(home) + location[1:] if location.startswith("~") else location
        profile_re = None
        if cred.kind in ("aws_profile", "aws_credentials_profile") and cred.label:
            name = re.escape(cred.label)
            profile_re = re.compile(rf"(?:--profile[=\s]+|AWS_PROFILE=)[\"']?{name}[\"']?(?![\w.-])")
        out.append(_Target(cred.id, (location, absolute), profile_re))
    return out


def _path_matches(file_path: str, target: _Target) -> bool:
    return file_path in target.paths


def _command_matches(command: str, target: _Target) -> bool:
    if target.profile_re is not None and target.profile_re.search(command):
        return True
    for path in target.paths:
        index = command.find(path)
        while index != -1:
            end = index + len(path)
            if end == len(command) or not (command[end].isalnum() or command[end] in "_-."):
                return True
            index = command.find(path, index + 1)
    return False


def _note(actions: AgentActions, credential_id: str, kind: str, session_id: str, event_id: int, ts: str) -> None:
    edge = actions.touched.setdefault(credential_id, {"count": 0, "last_seen": ts, "evidence": []})
    edge["count"] += 1
    edge["last_seen"] = max(edge["last_seen"], ts)
    if len(edge["evidence"]) < MAX_EVIDENCE:  # rows arrive newest first
        edge["evidence"].append({"type": kind, "session_id": session_id, "event_id": event_id, "ts": ts})


def _scan_events(conn: sqlite3.Connection, agent: Agent, actions: AgentActions, targets: list[_Target],
                 cwds: dict[str, str | None], home: Path, since: str) -> None:  # fmt: skip
    """One pass, newest first, over the agent's tool and MCP events inside the window."""
    mcp: dict[tuple[str, str | None], int] = {}
    for agent_type in agent.session_agent_types:
        rows = conn.execute(
            "SELECT e.id, e.timestamp, e.session_id, e.event_type, e.data_json FROM events e "
            "JOIN sessions s ON s.session_id = e.session_id "
            "WHERE s.agent_type = ? AND e.timestamp >= ? AND e.event_type IN ('tool_use', 'mcp_call') "
            "ORDER BY e.id DESC",
            (agent_type, since),
        )
        for event_id, ts, session_id, event_type, raw in rows:
            try:
                data = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            if event_type == "mcp_call":
                server = data.get("server")
                if isinstance(server, str) and server:
                    key = (server, cwds.get(session_id))
                    mcp[key] = mcp.get(key, 0) + 1
                continue
            actions.has_tool_telemetry = True
            name = data.get("name")
            inp = data.get("input") if isinstance(data.get("input"), dict) else {}
            if name == "Bash":
                actions.commands_total += 1
                command = inp.get("command")
                if not isinstance(command, str):
                    continue  # counted as a command; there is no text to show or match
                if len(actions.recent_commands) < MAX_RECENT_COMMANDS:
                    text = mask_text(command.replace(str(home), "~"))[:_MAX_COMMAND_CHARS]
                    actions.recent_commands.append(
                        {"ts": ts, "session_id": session_id, "event_id": event_id, "text": text, "join": actions.join}
                    )
                for target in targets:
                    if _command_matches(command, target):
                        _note(actions, target.credential_id, "command_reference", session_id, event_id, ts)
            elif name in _FILE_TOOLS:
                actions.files[_FILE_TOOLS[name]] += 1
                file_path = inp.get("file_path")
                if isinstance(file_path, str):
                    for target in targets:
                        if _path_matches(file_path, target):
                            _note(actions, target.credential_id, "tool_event", session_id, event_id, ts)
    actions.mcp_calls = [
        {"server": server, "cwd": cwd, "calls": calls}
        for (server, cwd), calls in sorted(mcp.items(), key=lambda item: (item[0][0], item[0][1] or ""))
    ]
    actions.recent_commands.sort(key=lambda c: c["event_id"], reverse=True)
    del actions.recent_commands[MAX_RECENT_COMMANDS:]


def collect_actions(conn: sqlite3.Connection, agent: Agent, credentials: list[Credential], home: Path,
                    now: datetime.datetime | None = None) -> AgentActions:  # fmt: skip
    """Everything one agent did inside the window, attributed through its sessions."""
    actions = AgentActions()
    since = _since(now)
    try:
        cwds: dict[str, str | None] = {}
        synthetic = jsonl = 0
        for agent_type in agent.session_agent_types:
            for session_id, cwd in conn.execute(
                "SELECT session_id, cwd FROM sessions WHERE agent_type = ?", (agent_type,)
            ):
                cwds[str(session_id)] = tilde(str(cwd), home) if cwd else None
                if str(session_id).startswith(_SYNTHETIC_SESSION_PREFIX):
                    synthetic += 1
                else:
                    jsonl += 1
        actions.has_sessions = bool(cwds)
        # A synthetic desktop_* session was created from a process-name match, not from a transcript.
        actions.join = JOIN_HEURISTIC if synthetic and not jsonl else JOIN_EXACT
        if not cwds:
            return actions
        _scan_events(conn, agent, actions, _targets(credentials, home), cwds, home, since)
        hosts: dict[str, int] = {}
        for agent_type in agent.session_agent_types:
            actions.installs_total += conn.execute(
                "SELECT COUNT(*) FROM agent_dependencies WHERE agent_type = ? AND timestamp >= ?", (agent_type, since)
            ).fetchone()[0]
            for host, calls in conn.execute(
                "SELECT a.destination_host, COUNT(*) FROM api_calls a JOIN sessions s ON s.session_id = a.session_id "
                "WHERE s.agent_type = ? AND a.timestamp >= ? AND a.destination_host IS NOT NULL GROUP BY a.destination_host",
                (agent_type, since),
            ):
                hosts[str(host)] = hosts.get(str(host), 0) + int(calls)
        ranked = sorted(hosts.items(), key=lambda item: (-item[1], item[0]))[:MAX_HOSTS]
        actions.hosts = [{"host": host, "calls": calls} for host, calls in ranked]
    except sqlite3.Error as exc:
        logger.warning("agent actions unavailable: %s", type(exc).__name__)
        actions.error = "the activity tables could not be read"
    return actions


def unattributed_file_events(conn: sqlite3.Connection, now: datetime.datetime | None = None) -> int | None:
    """Filesystem-watcher rows inside the window. They carry no session id, so they belong to no agent."""
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM file_events WHERE session_id IS NULL AND timestamp >= ?", (_since(now),)
        )
        return int(row.fetchone()[0])
    except sqlite3.Error as exc:
        logger.warning("file events unavailable: %s", type(exc).__name__)
        return None


def touched_state(actions: AgentActions | None, credential_id: str) -> dict[str, Any]:
    """The ``touched`` cell for one credential and one agent. Never ``known-no``."""
    if actions is not None and actions.error:
        return {"state": Tri.UNKNOWN.value, "reason": actions.error}  # a partial read is not evidence
    if actions is not None and credential_id in actions.touched:
        return {"state": Tri.YES.value, **actions.touched[credential_id]}
    reason = REASON_NO_REFERENCE if actions is not None and actions.has_tool_telemetry else REASON_NO_TELEMETRY
    return {"state": Tri.UNKNOWN.value, "reason": reason}
