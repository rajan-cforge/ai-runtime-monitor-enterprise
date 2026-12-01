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

from claude_monitoring.agents import entitlements, mcp, registry, runstate, summary
from claude_monitoring.agents.findings import Finding, ReadContext, run_readers
from claude_monitoring.agents.model import Agent, Tri, tilde
from claude_monitoring.agents.readers.credentials_in_reach import Credential, scan_credentials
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
    "mcp_runtime": "which MCP servers were called at runtime is not built yet (track T3)",
    "actions": "per-agent actions are not built yet (track T3)",
}
_NO_MCP_LOCATION = "this agent's MCP configuration location is not known to Vigil"
_READERS_DID_NOT_RUN = "the permission readers did not run"
_TOUCHED_NOT_BUILT = "touched evidence is not built yet (track T3)"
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
    for agent in agents:
        per_agent = replace(
            read_ctx,
            projects=(projects or {}).get(agent.id, ()),
            process_args=(process_args or {}).get(agent.id) if process_args is not None else None,
        )
        found[agent.id] = run_readers(agent, per_agent)
        try:
            servers[agent.id] = mcp.scan_definitions(agent, per_agent)
        except Exception as exc:  # the reader's own finding already says the scan failed
            logger.warning("MCP scan failed: %s", type(exc).__name__)
    try:
        credentials = scan_credentials(read_ctx)
    except Exception as exc:  # the edges still say what each reader found
        logger.warning("credential scan failed: %s", type(exc).__name__)
        credentials = []
    return Collected(
        agents, states, ctx, found, credentials, readers_ran=True, project_last=project_last or {}, mcp=servers
    )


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
    return assemble(agents, states, ctx, read_ctx, projects, process_args, shown_last)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unknown(reason: str) -> dict[str, Any]:
    return {"state": Tri.UNKNOWN.value, "reason": reason}


def _status(c: Collected, agent: Agent | None = None) -> dict[str, dict[str, Any]]:
    """Every section whose data is not available, and why. An empty list elsewhere means "none found"."""
    status = {name: _unknown(reason) for name, reason in _NOT_BUILT.items()}
    if not c.readers_ran:
        status["mcp_servers"] = _unknown(_READERS_DID_NOT_RUN)
    elif agent is not None and not (c.mcp.get(agent.id) and c.mcp[agent.id].applies):
        status["mcp_servers"] = _unknown(_NO_MCP_LOCATION)
    if not c.readers_ran:
        status["permissions"] = _unknown(_READERS_DID_NOT_RUN)
        status["credentials"] = _unknown(_READERS_DID_NOT_RUN)
    status["touched"] = _unknown(_TOUCHED_NOT_BUILT)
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
    gap = _NOT_BUILT["mcp_runtime"] if scan and scan.applies else _NO_MCP_LOCATION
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
    out["integrations"] = _level([*kinds.values(), Tri.UNKNOWN], [*reasons, gap], gap)
    out["actions"] = {"level": "none", "reason": _NOT_BUILT["actions"], "cells": 0, "unknown": 0}
    return out


def _edge(f: Finding) -> dict[str, Any]:
    return {
        "credential_id": f"cred:{f.key}:{f.label}@{f.location}",
        "reach": {"state": f.state.value, "basis": f.basis, "reason": f.reason},
        "touched": _unknown(_TOUCHED_NOT_BUILT),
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


def _summary_cells(agent: Agent, c: Collected) -> dict[str, Any] | None:
    """The handful of permission facts shown on the list row. ``None`` when no settings reader applies."""
    found = c.findings.get(agent.id, [])
    if not any(f.reader == "claude_code_settings" for f in found):
        return None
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
            "projects": len({f.scope for f in found if f.scope.startswith("project:")}),
            "notable": _notable_count(found),
            "plugins": sum(1 for f in found if f.key == "plugin" and f.state is Tri.YES),
            "mcp_servers": len({d.id for d in c.mcp[agent.id].definitions})
            if c.mcp.get(agent.id) and c.mcp[agent.id].applies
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
    return [
        {
            **cred.to_dict(),
            "agents_in_reach": sum(1 for s in reach.get(cred.id, []) if s is Tri.YES),
            "agents_reach_unknown": sum(1 for s in reach.get(cred.id, []) if s is Tri.UNKNOWN),
            "touched": _unknown(_TOUCHED_NOT_BUILT),
        }
        for cred in c.credentials
    ]


def build_list(c: Collected) -> dict[str, Any]:
    """The ``GET /api/agents`` response."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "window": WINDOW,
        "agents": [_brief(_summary(a, c.states[a.id], c)) for a in c.agents],
        "credentials": _credential_nodes(c),
        "mcp_servers": _mcp_nodes(c),
        "unattributed": _unknown(_NOT_BUILT["actions"]),
        "status": _status(c),
    }


def build_detail(agent_id: str, c: Collected) -> dict[str, Any] | None:
    """The ``GET /api/agents/<id>`` response, or ``None`` when the id is unknown."""
    canonical = registry.resolve_agent_id(agent_id, c.agents)
    if canonical is None:
        return None
    agent = next(a for a in c.agents if a.id == canonical)
    found = c.findings.get(agent.id, [])
    edges = [_edge(f) for f in found if _is_credential_edge(f)]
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
    mcp_edges: dict[str, dict[str, Any]] = {}
    for d in scan.definitions if scan else []:
        mcp_edges.setdefault(
            d.id,
            {
                "mcp_server_id": d.id,
                "configured": {"state": Tri.YES.value, "scope": d.scope, "source": d.source},
                "seen_at_runtime": _unknown(_NOT_BUILT["mcp_runtime"]),
            },
        )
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
            "actions": _unknown(_NOT_BUILT["actions"]),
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
