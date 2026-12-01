"""The two agent endpoints and the page that reads them (design note sections 4 and 5).

``dispatch`` is the only entry point ``DashboardHandler`` calls. Both API
routes go through the handler's ``_check_auth`` (which calls
``security.verify_token``) before any data is collected. The page and its
two static assets carry no data and are served without a token, like ``/``.

Nothing is cached or persisted here.
"""

from __future__ import annotations

import datetime
import json
import logging
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any
from urllib.parse import unquote

from claude_monitoring.agents import actions as actions_mod
from claude_monitoring.agents import entitlements, mcp, registry, runstate, summary
from claude_monitoring.agents.findings import Finding, ReadContext, run_readers
from claude_monitoring.agents.model import Agent, Tri, tilde
from claude_monitoring.agents.readers.credentials_in_reach import (
    Credential,
    scan_credentials,
    scan_credentials_with_gaps,
)
from claude_monitoring.agents.registry import DiscoveryContext
from claude_monitoring.agents.runstate import RunState

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
WINDOW = "7d"

_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_COMMON_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}
_STATIC = {
    "/agents": ("agents.html", "text/html; charset=utf-8"),
    "/agents.js": ("agents.js", "text/javascript; charset=utf-8"),
    "/agents.css": ("agents.css", "text/css; charset=utf-8"),
}
_NOT_BUILT = {
    "mcp_runtime": "which MCP servers were called at runtime was not read",
    "actions": "per-agent actions were not read",
}
_NO_MCP_LOCATION = "this agent's MCP configuration location is not known to Vigil"
_MCP_SCAN_FAILED = "the MCP configuration scan failed"
_NO_PERMISSION_MODEL = "this agent's own permission model is not read"
_READERS_DID_NOT_RUN = "the permission readers did not run"
_ACTIONS_NOT_READ = "the activity tables were not read"
_NO_SESSIONS = "no session telemetry for this agent"
_NO_HOSTS = "no API traffic recorded for this agent in 7d"
_UNATTRIBUTED_REASON = "filesystem-watcher rows carry no session id"
_MAX_PROJECTS = 50
_MAX_REASONS = 6


@dataclass
class Collected:
    """Everything one response is built from."""

    agents: list[Agent]
    states: dict[str, RunState]
    ctx: DiscoveryContext
    findings: dict[str, list[Finding]] = field(default_factory=dict)
    credentials: list[Credential] = field(default_factory=list)
    readers_ran: bool = False
    project_last: dict[str, dict[str, str]] = field(default_factory=dict)
    """agent id -> shown project path -> time of its last session."""
    mcp: dict[str, mcp.ScanResult] = field(default_factory=dict)
    """agent id -> the MCP servers it configures."""
    actions: dict[str, actions_mod.AgentActions] | None = None
    """agent id -> what it did in the window. ``None`` when the activity tables were not read."""
    unattributed_file_events: int | None = None
    credential_gaps: list[str] = field(default_factory=list)
    """Shown paths of credential sources that could not be read."""
    credential_scan_failed: bool = False
    mcp_failed: set[str] = field(default_factory=set)
    """Agent ids whose MCP configuration scan raised."""


def _session_projects(conn: Any, agent_types: tuple[str, ...]) -> dict[str, str]:
    """Working directories recorded for an agent's sessions -> time of the last session there."""
    if conn is None:
        return {}
    seen: dict[str, str] = {}
    try:
        for agent_type in agent_types:
            rows = conn.execute(
                "SELECT cwd, MAX(last_activity) FROM sessions WHERE cwd IS NOT NULL AND cwd != '' "
                "AND agent_type = ? GROUP BY cwd ORDER BY 2 DESC LIMIT ?",
                (agent_type, _MAX_PROJECTS),
            ).fetchall()
            for cwd, last in rows:
                seen[str(cwd)] = max(seen.get(str(cwd), ""), str(last or ""))
    except Exception as exc:  # the sessions table is optional for this view
        logger.warning("agent view: session projects unavailable: %s", type(exc).__name__)
        return {}
    newest = sorted(seen, key=lambda k: seen[k], reverse=True)[:_MAX_PROJECTS]
    return {path: seen[path] for path in newest}


def assemble(
    agents: list[Agent],
    states: dict[str, RunState],
    ctx: DiscoveryContext,
    read_ctx: ReadContext,
    projects: dict[str, tuple[str, ...]] | None = None,
    process_args: dict[str, dict[int, tuple[str, ...]]] | None = None,
    project_last: dict[str, dict[str, str]] | None = None,
) -> Collected:
    """Run the readers for every agent and gather the shared credential nodes."""
    found: dict[str, list[Finding]] = {}
    servers: dict[str, mcp.ScanResult] = {}
    mcp_failed: set[str] = set()
    for agent in agents:
        per_agent = replace(
            read_ctx,
            projects=(projects or {}).get(agent.id, ()),
            process_args=(process_args or {}).get(agent.id) if process_args is not None else None,
        )
        found[agent.id] = run_readers(agent, per_agent)
        try:
            servers[agent.id] = mcp.scan_definitions(agent, per_agent)
        except Exception as exc:  # reported in status as a failed scan, never as "no servers"
            logger.warning("MCP scan failed: %s", type(exc).__name__)
            mcp_failed.add(agent.id)
    gaps: list[str] = []
    scan_failed = False
    try:
        credentials, gaps = scan_credentials_with_gaps(read_ctx)
    except Exception as exc:  # reported in status: an empty list must not read as "no credentials"
        logger.warning("credential scan failed: %s", type(exc).__name__)
        credentials, scan_failed = [], True
    return Collected(
        agents, states, ctx, found, credentials, readers_ran=True, project_last=project_last or {}, mcp=servers,
        credential_gaps=gaps, credential_scan_failed=scan_failed, mcp_failed=mcp_failed,
    )  # fmt: skip


def collect() -> Collected:
    """Discover agents, read their run-state, and run the readers against the live machine."""
    from claude_monitoring.db import get_thread_db

    ctx = registry.default_context()
    conn = None
    try:
        conn = get_thread_db()
        conn.row_factory = None
    except Exception as exc:  # the database is optional for discovery
        logger.warning("agent view: database unavailable: %s", type(exc).__name__)
    try:
        agents = registry.discover_agents(ctx, conn)
        last_seen = {a.id: _session_projects(conn, a.session_agent_types) for a in agents}
        read_only = ReadContext(home=ctx.home)
        acts: dict[str, actions_mod.AgentActions] | None = None
        unattributed: int | None = None
        if conn is not None:
            credentials = scan_credentials(read_only)
            acts = {a.id: actions_mod.collect_actions(conn, a, credentials, ctx.home) for a in agents}
            unattributed = actions_mod.unattributed_file_events(conn)
    finally:
        if conn is not None:
            conn.close()
    procs = runstate.snapshot_processes()
    states = runstate.compute_run_states(agents, procs, ctx, launchd_pids=runstate.snapshot_launchd_pids())
    by_pid = {p.pid: p for p in procs or ()}
    process_args: dict[str, dict[int, tuple[str, ...]]] | None = None
    if procs is not None:
        process_args = {
            a.id: {m.pid: by_pid[m.pid].cmdline for m in states[a.id].processes if m.via == "exe" and m.pid in by_pid}
            for a in agents
        }
    sandboxed = {a.id: entitlements.agent_sandbox_status(a, ctx.home) for a in agents if a.kind == "app"}
    read_ctx = ReadContext(home=ctx.home, sandboxed=sandboxed)
    projects = {agent_id: tuple(paths) for agent_id, paths in last_seen.items()}
    shown_last = {
        agent_id: {tilde(path, ctx.home) or path: when for path, when in paths.items()}
        for agent_id, paths in last_seen.items()
    }
    collected = assemble(agents, states, ctx, read_ctx, projects, process_args, shown_last)
    collected.actions = acts
    collected.unattributed_file_events = unattributed
    return collected


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unknown(reason: str) -> dict[str, Any]:
    return {"state": Tri.UNKNOWN.value, "reason": reason}


def _status(c: Collected, agent: Agent | None = None) -> dict[str, dict[str, Any]]:
    """Every section whose data is not available or not complete, and why.

    An empty list in the response means "none found" only when this has no entry for that section.
    """
    status = {name: _unknown(reason) for name, reason in _NOT_BUILT.items()}
    if not c.readers_ran:
        status["mcp_servers"] = _unknown(_READERS_DID_NOT_RUN)
    elif agent is not None and agent.id in c.mcp_failed:
        status["mcp_servers"] = _unknown(_MCP_SCAN_FAILED)
    elif agent is not None and not (c.mcp.get(agent.id) and c.mcp[agent.id].applies):
        status["mcp_servers"] = _unknown(_NO_MCP_LOCATION)
    elif agent is None and c.mcp_failed:
        status["mcp_servers"] = _unknown(_MCP_SCAN_FAILED + " for: " + ", ".join(sorted(c.mcp_failed)))
    if c.credential_scan_failed:
        status["credentials"] = _unknown("the credential scan failed")
    elif c.credential_gaps:
        status["credentials"] = _unknown("could not be read: " + ", ".join(c.credential_gaps))
    if agent is not None:
        unread = _settings_unread(c.findings.get(agent.id, []))
        if unread:
            status["plugins"] = _unknown(unread)
    if not c.readers_ran:
        status["permissions"] = _unknown(_READERS_DID_NOT_RUN)
        status["credentials"] = _unknown(_READERS_DID_NOT_RUN)
    if c.actions is None:
        status["touched"] = _unknown(_ACTIONS_NOT_READ)
    else:
        status.pop("actions", None)
        status.pop("mcp_runtime", None)
    gaps = registry.discovery_gaps(c.ctx)
    if gaps:
        status["discovery"] = _unknown("; ".join(gaps) + ": an agent missing from this list may still be installed")
    return status


def _version(agent: Agent) -> dict[str, Any]:
    if agent.version:
        return {"state": Tri.YES.value, "value": agent.version, "reason": None}
    return {"state": Tri.UNKNOWN.value, "value": None, "reason": "no version found for this agent"}


def _level(states: list[Tri], reasons: list[str], empty_reason: str) -> dict[str, Any]:
    """Coverage rule: full = zero unknown cells, partial = some, none = all (or no cells)."""
    if not states:
        return {"level": "none", "reason": empty_reason, "cells": 0, "unknown": 0}
    unknown = sum(1 for s in states if s is Tri.UNKNOWN)
    if unknown == 0:
        return {"level": "full", "reason": None, "cells": len(states), "unknown": 0}
    distinct = list(dict.fromkeys(r for r in reasons if r))
    shown = "; ".join(distinct[:_MAX_REASONS])
    if len(distinct) > _MAX_REASONS:
        shown += f"; and {len(distinct) - _MAX_REASONS} more reasons"
    level = "none" if unknown == len(states) else "partial"
    return {"level": level, "reason": shown or "unknown cells", "cells": len(states), "unknown": unknown}


def _acts(agent: Agent, c: Collected) -> actions_mod.AgentActions | None:
    return c.actions.get(agent.id) if c.actions is not None else None


def _actions_coverage(agent: Agent, c: Collected) -> dict[str, Any]:
    """Four facts: commands, files, installs, hosts. No sessions means none of them is known."""
    acts = _acts(agent, c)
    if c.actions is None:
        return _level([], [], _NOT_BUILT["actions"])
    if acts is None or not acts.has_sessions:
        return _level([], [], _NO_SESSIONS)
    if acts.error:
        return _level([Tri.UNKNOWN] * 4, [acts.error] * 4, acts.error)
    tools = Tri.YES if acts.has_tool_telemetry else Tri.UNKNOWN
    hosts = Tri.YES if acts.hosts else Tri.UNKNOWN
    reasons = ["" if tools is Tri.YES else actions_mod.REASON_NO_TELEMETRY] * 3 + ["" if acts.hosts else _NO_HOSTS]
    return _level([tools, tools, tools, hosts], reasons, _NO_SESSIONS)


def _settings_unread(found: list[Finding]) -> str | None:
    """Why the user-level settings file could not be read, if it could not. Plugins and hooks live there."""
    for f in found:
        if (
            f.reader == "claude_code_settings"
            and f.key == "settings_file"
            and f.scope == "user"
            and f.state is Tri.UNKNOWN
        ):
            return f.reason
    return None


def _is_credential_edge(f: Finding) -> bool:
    return f.category == "credential" and f.key != "credential_source"


def _coverage(agent: Agent, state: RunState, c: Collected) -> dict[str, dict[str, Any]]:
    inv_states = [agent.installed.state, Tri.YES if agent.version else Tri.UNKNOWN, state.tri]
    inv_reasons = [agent.installed.reason or "", "" if agent.version else "version unknown", state.reason or ""]
    out = {"inventory": _level(inv_states, inv_reasons, "nothing was read")}
    found = c.findings.get(agent.id, [])
    if c.readers_ran:
        out["permissions"] = summary.permission_coverage(found)
    else:
        out["permissions"] = _level([], [], _READERS_DID_NOT_RUN)
    integ = [f for f in found if f.category == "integration"]
    scan = c.mcp.get(agent.id)
    acts = _acts(agent, c)
    runtime_state = Tri.UNKNOWN
    if not (scan and scan.applies):
        gap = _NO_MCP_LOCATION
    elif c.actions is None:
        gap = _NOT_BUILT["mcp_runtime"]
    elif acts is not None and acts.mcp_calls:
        gap, runtime_state = "", Tri.YES
    elif acts is not None and acts.has_tool_telemetry:
        gap = "no MCP call recorded in 7d"
    else:
        gap = "no MCP telemetry for this agent"
    # Facts, not rows: plugins, hooks, configured MCP servers, and the runtime side.
    kinds: dict[str, Tri] = {}
    reasons: list[str] = []
    for f in integ:
        kind = {"plugin": "plugins", "hooks_configured": "hooks"}.get(f.key, "mcp_configured")
        if f.state is Tri.UNKNOWN:
            kinds[kind] = Tri.UNKNOWN
            reasons.append(f.reason or "")
        else:
            kinds.setdefault(kind, Tri.YES)
    unread = _settings_unread(found)
    if unread:  # plugins and hooks are declared in the settings file that could not be read
        kinds["plugins"] = kinds["hooks"] = Tri.UNKNOWN
        reasons.append(unread)
    if agent.id in c.mcp_failed:
        kinds["mcp_configured"] = Tri.UNKNOWN
        reasons.append(_MCP_SCAN_FAILED)
    out["integrations"] = _level([*kinds.values(), runtime_state], [*reasons, gap], gap or "nothing was read")
    out["actions"] = _actions_coverage(agent, c)
    return out


def _edge(f: Finding, acts: actions_mod.AgentActions | None, known: bool) -> dict[str, Any]:
    credential_id = f"cred:{f.key}:{f.label}@{f.location}"
    touched = actions_mod.touched_state(acts, credential_id) if known else _unknown(_ACTIONS_NOT_READ)
    return {
        "credential_id": credential_id,
        "reach": {"state": f.state.value, "basis": f.basis, "reason": f.reason},
        "touched": touched,
    }


def _bypass_cell(found: list[Finding]) -> dict[str, Any]:
    """The list row's "bypass flag" cell across the agent's live processes."""
    flags = [f for f in found if f.key == "bypass_flag" and f.scope.startswith("process:")]
    if not flags:
        unknown = next((f for f in found if f.key == "bypass_flag" and f.state is Tri.UNKNOWN), None)
        reason = unknown.reason if unknown else "no live process of this agent to read a flag from"
        return {"state": Tri.UNKNOWN.value, "label": None, "reason": reason, "beside": None}
    on = sum(1 for f in flags if f.state is Tri.YES)
    noun = "process" if len(flags) == 1 else "processes"
    if on:
        return {"state": Tri.YES.value, "label": f"{on} of {len(flags)} {noun}", "reason": None, "beside": None}
    # No flag on any process. The mode can still be switched inside a running session.
    return {
        "state": Tri.NO.value,
        "label": f"none of {len(flags)} {noun}",
        "reason": None,
        "beside": "unknown: mode can change in-session",
    }


def _summary_cells(agent: Agent, c: Collected) -> dict[str, Any]:
    """The handful of permission facts shown on the list row. Unknown, with the reason, when no settings reader applies."""
    found = c.findings.get(agent.id, [])
    if not any(f.reader == "claude_code_settings" for f in found):
        reason = _NO_PERMISSION_MODEL if c.readers_ran else _READERS_DID_NOT_RUN
        cell = {"state": Tri.UNKNOWN.value, "label": None, "reason": reason, "beside": None}
        return {"permission_mode": cell, "bypass_flag": cell}
    user = [f for f in found if f.scope == "user"]
    grouped = summary.group_permissions(found, c.project_last.get(agent.id, {}))
    return {
        "permission_mode": (grouped["user"] or {}).get("mode"),
        "bypass_flag": _bypass_cell(found),
        "sandbox": (grouped["user"] or {}).get("sandbox"),
        "skip_dangerous_mode_prompt": (grouped["user"] or {}).get("skip_dangerous_mode_prompt"),
        "user_rules": (grouped["user"] or {}).get("counts") if user else None,
    }


def _notable_count(found: list[Finding]) -> int:
    grouped: dict[str, list[Finding]] = {}
    for f in found:
        if f.category == "permission":
            grouped.setdefault(f.scope, []).append(f)
    return sum(
        len(summary.notable(scoped, scope.split(":", 1)[1] if scope.startswith("project:") else None))
        for scope, scoped in grouped.items()
    )


def _summary(agent: Agent, state: RunState, c: Collected) -> dict[str, Any]:
    run = state.to_dict(c.ctx.home)
    found = c.findings.get(agent.id, [])
    edges = [f for f in found if _is_credential_edge(f)]
    has_settings = any(f.reader == "claude_code_settings" for f in found)
    acts = _acts(agent, c)
    scan = c.mcp.get(agent.id)
    return {
        "id": agent.id,
        "aliases": list(agent.aliases),
        "name": agent.name,
        "kind": agent.kind,
        "known": agent.known,
        "installed": agent.installed.to_dict(),
        "version": _version(agent),
        "run_state": {k: run[k] for k in ("state", "reason", "join", "process_count")},
        "coverage": _coverage(agent, state, c),
        "summary": _summary_cells(agent, c),
        "counts": {
            "components": len(agent.components),
            "credentials_in_reach": sum(1 for f in edges if f.state is Tri.YES) if c.readers_ran else None,
            "credentials_reach_unknown": sum(1 for f in edges if f.state is Tri.UNKNOWN) if c.readers_ran else None,
            # Unknown, not zero, for an agent whose tool events Vigil does not see.
            "credentials_touched": len(acts.touched)
            if acts is not None and acts.has_tool_telemetry and not acts.error
            else None,
            "projects": len({f.scope for f in found if f.scope.startswith("project:")}) if has_settings else None,
            "notable": _notable_count(found) if has_settings else None,
            "plugins": sum(1 for f in found if f.key == "plugin" and f.state is Tri.YES),
            "mcp_servers": len({d.id for d in scan.definitions})
            if scan and scan.applies and agent.id not in c.mcp_failed
            else None,
        },
    }


def _mcp_nodes(c: Collected) -> list[dict[str, Any]]:
    """Shared MCP server nodes: one per (name, fingerprint), with the agents that configure it."""
    nodes: dict[str, dict[str, Any]] = {}
    for agent in c.agents:
        scan = c.mcp.get(agent.id)
        for d in scan.definitions if scan else []:
            node = nodes.setdefault(
                d.id,
                {k: v for k, v in d.to_dict().items() if k not in ("agent_id", "scope", "source")} | {"agents": []},
            )
            if agent.id not in node["agents"]:
                node["agents"].append(agent.id)
    for agent in c.agents:
        for node_id, seen in _runtime(agent, c).items():
            if node_id not in nodes:  # called at runtime, accounted for by no configuration
                nodes[node_id] = {
                    "id": node_id, "name": seen["name"], "fingerprint": "unknown", "transport": None, "command": None,
                    "args": [], "url": None, "env_var_names": [], "header_names": [], "masked_parts": 0, "agents": [],
                }  # fmt: skip
            if agent.id not in nodes[node_id]["agents"]:
                nodes[node_id]["agents"].append(agent.id)
    names: dict[str, int] = {}
    for node in nodes.values():
        names[node["name"]] = names.get(node["name"], 0) + 1
    for node in nodes.values():
        node["name_collision"] = names[node["name"]] > 1
    return sorted(nodes.values(), key=lambda n: (n["name"], n["id"]))


def _brief(row: dict[str, Any]) -> dict[str, Any]:
    """A list row: each coverage cell keeps its first reason and a count of the others.

    The full ordered list of reasons is in the agent's detail response.
    """
    cells = {}
    for column, cell in row["coverage"].items():
        reasons = cell.get("reasons")
        reason = cell.get("reason")
        if reasons:
            reason = reasons[0] + (f" (and {len(reasons) - 1} more)" if len(reasons) > 1 else "")
        cells[column] = {
            "level": cell["level"],
            "reason": reason,
            "cells": cell.get("cells"),
            "unknown": cell.get("unknown"),
        }
    return {**row, "coverage": cells}


def _credential_nodes(c: Collected) -> list[dict[str, Any]]:
    """Shared credential nodes with counts. Edges are in each agent's detail response."""
    reach: dict[str, list[Tri]] = {}
    for agent in c.agents:
        for f in c.findings.get(agent.id, []):
            if _is_credential_edge(f):
                reach.setdefault(f"cred:{f.key}:{f.label}@{f.location}", []).append(f.state)
    nodes = []
    for cred in c.credentials:
        touched: dict[str, Any]
        if c.actions is None:
            touched = _unknown(_ACTIONS_NOT_READ)
        else:
            who = [
                a.id
                for a in c.agents
                if a.id in c.actions and not c.actions[a.id].error and cred.id in c.actions[a.id].touched
            ]
            errors = sorted({c.actions[a.id].error for a in c.agents if a.id in c.actions and c.actions[a.id].error})
            if who:
                count = sum(c.actions[a].touched[cred.id]["count"] for a in who)
                touched = {"state": Tri.YES.value, "agents": who, "count": count}
            elif errors:
                touched = _unknown(errors[0])
            else:
                touched = _unknown(actions_mod.REASON_NO_REFERENCE)
        nodes.append(
            {
                **cred.to_dict(),
                "agents_in_reach": sum(1 for s in reach.get(cred.id, []) if s is Tri.YES),
                "agents_reach_unknown": sum(1 for s in reach.get(cred.id, []) if s is Tri.UNKNOWN),
                "touched": touched,
            }
        )
    nodes.sort(key=lambda n: (n["touched"]["state"] != Tri.YES.value, n["kind"], n["label"]))
    return nodes


def _runtime(agent: Agent, c: Collected) -> dict[str, dict[str, Any]]:
    """node id -> {calls, join, reason} for the MCP servers this agent called in the window."""
    acts = _acts(agent, c)
    scan = c.mcp.get(agent.id)
    definitions = scan.definitions if scan else []
    out: dict[str, dict[str, Any]] = {}
    for call in acts.mcp_calls if acts else []:
        node_id, join, reason = mcp.attach_runtime(call["server"], definitions, call["cwd"])
        entry = out.setdefault(node_id, {"name": call["server"], "calls": 0, "join": join, "reason": reason})
        entry["calls"] += call["calls"]
        if join != "exact":
            entry["join"] = join
    return out


def _unattributed(c: Collected) -> dict[str, Any]:
    if c.unattributed_file_events is None:
        return _unknown(_ACTIONS_NOT_READ)
    return {"file_events": c.unattributed_file_events, "reason": _UNATTRIBUTED_REASON}


def build_list(c: Collected) -> dict[str, Any]:
    """The ``GET /api/agents`` response."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "window": WINDOW,
        "agents": [_brief(_summary(a, c.states[a.id], c)) for a in c.agents],
        "credentials": _credential_nodes(c),
        "mcp_servers": _mcp_nodes(c),
        "unattributed": _unattributed(c),
        "status": _status(c),
    }


def _actions_detail(agent: Agent, c: Collected) -> dict[str, Any]:
    """The ``actions`` block of the detail response."""
    acts = _acts(agent, c)
    if c.actions is None:
        return _unknown(_NOT_BUILT["actions"])
    if acts is None or not acts.has_sessions:
        return _unknown(_NO_SESSIONS)
    if acts.error:
        return _unknown(acts.error)
    no_tools = None if acts.has_tool_telemetry else actions_mod.REASON_NO_TELEMETRY
    tool_state = Tri.YES.value if acts.has_tool_telemetry else Tri.UNKNOWN.value
    files: dict[str, Any] = {"state": tool_state, **acts.files, "join": acts.join,
                             "source": "Read, Edit and Write tool events"}  # fmt: skip
    if no_tools:
        files["reason"] = no_tools
    return {
        "window": WINDOW,
        "join": acts.join,
        "commands": {
            "state": tool_state,
            "reason": no_tools,
            "total": acts.commands_total,
            "recent": acts.recent_commands,
        },
        "installs": {"state": tool_state, "reason": no_tools, "total": acts.installs_total},
        "hosts": {"state": Tri.YES.value, "items": acts.hosts} if acts.hosts else _unknown(_NO_HOSTS),
        "files": files,
    }


def build_detail(agent_id: str, c: Collected) -> dict[str, Any] | None:
    """The ``GET /api/agents/<id>`` response, or ``None`` when the id is unknown."""
    canonical = registry.resolve_agent_id(agent_id, c.agents)
    if canonical is None:
        return None
    agent = next(a for a in c.agents if a.id == canonical)
    found = c.findings.get(agent.id, [])
    acts = _acts(agent, c)
    edges = [_edge(f, acts, c.actions is not None) for f in found if _is_credential_edge(f)]
    edges.sort(key=lambda e: e["touched"]["state"] != Tri.YES.value)  # touched first
    mine = {e["credential_id"] for e in edges}
    reach_yes: dict[str, list[str]] = {}
    for other in c.agents:
        for f in c.findings.get(other.id, []):
            if _is_credential_edge(f) and f.state is Tri.YES and other.id != agent.id:
                reach_yes.setdefault(f"cred:{f.key}:{f.label}@{f.location}", []).append(other.id)
    entities = {
        cred.id: {**{k: v for k, v in cred.to_dict().items() if k != "id"}, "shared_with": reach_yes.get(cred.id, [])}
        for cred in c.credentials
        if cred.id in mine
    }
    scan = c.mcp.get(agent.id)
    runtime = _runtime(agent, c)
    has_mcp_telemetry = bool(acts and (acts.mcp_calls or acts.has_tool_telemetry))
    if c.actions is None:
        not_seen = _unknown(_NOT_BUILT["mcp_runtime"])
    else:
        not_seen = _unknown("no call recorded in 7d" if has_mcp_telemetry else "no MCP telemetry for this agent")
    mcp_edges: dict[str, dict[str, Any]] = {}
    for d in scan.definitions if scan else []:
        seen = runtime.get(d.id)
        mcp_edges.setdefault(
            d.id,
            {
                "mcp_server_id": d.id,
                "configured": {"state": Tri.YES.value, "scope": d.scope, "source": d.source},
                "seen_at_runtime": {"state": Tri.YES.value, "calls": seen["calls"], "join": seen["join"]}
                if seen
                else not_seen,
            },
        )
    for node_id, seen in runtime.items():
        if node_id not in mcp_edges:
            mcp_edges[node_id] = {
                "mcp_server_id": node_id,
                "configured": _unknown(seen["reason"] or "not found in this agent's configuration"),
                "seen_at_runtime": {"state": Tri.YES.value, "calls": seen["calls"], "join": seen["join"]},
            }
    mcp_entities = {
        node["id"]: {
            **{k: v for k, v in node.items() if k not in ("id", "agents")},
            "shared_with": [a for a in node["agents"] if a != agent.id],
        }
        for node in _mcp_nodes(c)
        if node["id"] in mcp_edges
    }
    detail = _summary(agent, c.states[agent.id], c)
    detail.update(
        {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _now(),
            "window": WINDOW,
            "run_state": c.states[agent.id].to_dict(c.ctx.home),
            "components": [comp.to_dict() for comp in agent.components],
            "permissions": summary.group_permissions(found, c.project_last.get(agent.id, {})),
            "credentials": edges,
            "credential_sources_unread": [f.to_dict() for f in found if f.key == "credential_source"],
            "mcp_servers": list(mcp_edges.values()),
            "plugins": [f.to_dict() for f in found if f.category == "integration" and f.key == "plugin"],
            "hooks": [f.to_dict() for f in found if f.category == "integration" and f.key == "hooks_configured"],
            "entities": {"credentials": entities, "mcp_servers": mcp_entities},
            "actions": _actions_detail(agent, c),
            "status": _status(c, agent),
        }
    )
    return detail


def build_scope(agent_id: str, scope: str, c: Collected) -> dict[str, Any] | None:
    """Every finding of one scope of one agent: ``GET /api/agents/<id>?scope=<scope>``.

    ``None`` when the agent or the scope is unknown. The scope is only ever
    compared against the scopes the readers produced.
    """
    canonical = registry.resolve_agent_id(agent_id, c.agents)
    if canonical is None:
        return None
    found = [f for f in c.findings.get(canonical, []) if f.scope == scope]
    if not found:
        return None
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "id": canonical,
        "scope": scope,
        "findings": [f.to_dict() for f in found],
    }


def _send(handler: Any, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    for key, value in {**_COMMON_HEADERS, **(extra or {})}.items():
        handler.send_header(key, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _send_json(handler: Any, status: int, payload: dict[str, Any]) -> None:
    _send(handler, status, json.dumps(payload).encode("utf-8"), "application/json")


def dispatch(handler: Any, path: str, params: dict[str, list[str]]) -> None:
    """Serve ``/agents``, its static assets, ``/api/agents`` and ``/api/agents/<id>``."""
    try:
        # One auth decision for every path this function serves, made by the handler.
        # API paths are always checked under the fixed route name: the request path
        # is never passed, so nothing in it can match an open path. The page and its
        # two assets are open only as exact members of the handler's OPEN_PATHS.
        auth_path = "/api/agents" if path.startswith("/api/agents") else path
        if not handler._check_auth(auth_path, params):
            _send_json(handler, 401, {"error": "unauthorized"})
            return
        if path in _STATIC:
            name, content_type = _STATIC[path]
            body = resources.files("claude_monitoring").joinpath("web", name).read_bytes()
            _send(handler, 200, body, content_type, {"Content-Security-Policy": _CSP})
            return
        if path != "/api/agents" and not path.startswith("/api/agents/"):
            _send_json(handler, 404, {"error": "not found"})
            return
        collected = collect()
        if path == "/api/agents":
            _send_json(handler, 200, build_list(collected))
            return
        agent_id = unquote(path[len("/api/agents/") :])
        scope = (params.get("scope") or [None])[0]
        detail = build_scope(agent_id, scope, collected) if scope else build_detail(agent_id, collected)
        if detail is None:
            _send_json(handler, 404, {"error": "unknown agent"})
        else:
            _send_json(handler, 200, detail)
    except BrokenPipeError:
        return
    except Exception:  # never return exception text: it can carry paths
        logger.exception("agent view failed")
        try:
            _send_json(handler, 500, {"error": "internal error"})
        except BrokenPipeError:
            return
