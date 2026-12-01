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

from claude_monitoring.agents import entitlements, registry, runstate
from claude_monitoring.agents.findings import Finding, ReadContext, run_readers
from claude_monitoring.agents.model import Agent, Tri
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
    "mcp_servers": "integration mapping is not built yet (track T3)",
    "actions": "per-agent actions are not built yet (track T3)",
}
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


def _session_projects(conn: Any, agent_types: tuple[str, ...]) -> tuple[str, ...]:
    """Working directories recorded for an agent's sessions, most recent first."""
    if conn is None:
        return ()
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
        return ()
    return tuple(sorted(seen, key=lambda k: seen[k], reverse=True)[:_MAX_PROJECTS])


def assemble(
    agents: list[Agent],
    states: dict[str, RunState],
    ctx: DiscoveryContext,
    read_ctx: ReadContext,
    projects: dict[str, tuple[str, ...]] | None = None,
    process_args: dict[str, dict[int, tuple[str, ...]]] | None = None,
) -> Collected:
    """Run the readers for every agent and gather the shared credential nodes."""
    found: dict[str, list[Finding]] = {}
    for agent in agents:
        per_agent = replace(
            read_ctx,
            projects=(projects or {}).get(agent.id, ()),
            process_args=(process_args or {}).get(agent.id) if process_args is not None else None,
        )
        found[agent.id] = run_readers(agent, per_agent)
    try:
        credentials = scan_credentials(read_ctx)
    except Exception as exc:  # the edges still say what each reader found
        logger.warning("credential scan failed: %s", type(exc).__name__)
        credentials = []
    return Collected(agents, states, ctx, found, credentials, readers_ran=True)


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
        projects = {a.id: _session_projects(conn, a.session_agent_types) for a in agents}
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
    return assemble(agents, states, ctx, read_ctx, projects, process_args)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unknown(reason: str) -> dict[str, Any]:
    return {"state": Tri.UNKNOWN.value, "reason": reason}


def _status(c: Collected) -> dict[str, dict[str, Any]]:
    """Every section whose data is not available, and why. An empty list elsewhere means "none found"."""
    status = {name: _unknown(reason) for name, reason in _NOT_BUILT.items()}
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
    perms = [f for f in found if f.category in ("permission", "credential")]
    empty = _READERS_DID_NOT_RUN if not c.readers_ran else "no reader applies to this agent"
    out["permissions"] = _level([f.state for f in perms], [f.reason or "" for f in perms], empty)
    integ = [f for f in found if f.category == "integration"]
    out["integrations"] = _level(
        [f.state for f in integ] + [Tri.UNKNOWN],
        [f.reason or "" for f in integ] + [_NOT_BUILT["mcp_servers"]],
        _NOT_BUILT["mcp_servers"],
    )
    out["actions"] = {"level": "none", "reason": _NOT_BUILT["actions"], "cells": 0, "unknown": 0}
    return out


def _edge(f: Finding) -> dict[str, Any]:
    return {
        "credential_id": f"cred:{f.key}:{f.label}@{f.location}",
        "reach": {"state": f.state.value, "basis": f.basis, "reason": f.reason},
        "touched": _unknown(_TOUCHED_NOT_BUILT),
    }


def _summary(agent: Agent, state: RunState, c: Collected) -> dict[str, Any]:
    run = state.to_dict(c.ctx.home)
    found = c.findings.get(agent.id, [])
    in_reach = sum(1 for f in found if _is_credential_edge(f) and f.state is Tri.YES)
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
        "counts": {
            "components": len(agent.components),
            "credentials_in_reach": in_reach if c.readers_ran else None,
            "permission_findings": sum(1 for f in found if f.category == "permission"),
        },
    }


def _credential_nodes(c: Collected) -> list[dict[str, Any]]:
    """Shared credential nodes, each with one edge per agent that has a finding for it."""
    edges: dict[str, list[dict[str, Any]]] = {}
    for agent in c.agents:
        for f in c.findings.get(agent.id, []):
            if _is_credential_edge(f):
                edge = _edge(f)
                edges.setdefault(edge.pop("credential_id"), []).append({"agent_id": agent.id, **edge})
    return [{**cred.to_dict(), "edges": edges.get(cred.id, [])} for cred in c.credentials]


def build_list(c: Collected) -> dict[str, Any]:
    """The ``GET /api/agents`` response."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "window": WINDOW,
        "agents": [_summary(a, c.states[a.id], c) for a in c.agents],
        "credentials": _credential_nodes(c),
        "mcp_servers": [],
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
    detail = _summary(agent, c.states[agent.id], c)
    detail.update(
        {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _now(),
            "window": WINDOW,
            "run_state": c.states[agent.id].to_dict(c.ctx.home),
            "components": [comp.to_dict() for comp in agent.components],
            "permissions": [f.to_dict() for f in found if f.category == "permission"],
            "credentials": edges,
            "credential_sources_unread": [f.to_dict() for f in found if f.key == "credential_source"],
            "mcp_servers": [],
            "plugins": [f.to_dict() for f in found if f.category == "integration" and f.key == "plugin"],
            "hooks": [f.to_dict() for f in found if f.category == "integration" and f.key == "hooks_configured"],
            "entities": {"credentials": entities, "mcp_servers": {}},
            "actions": _unknown(_NOT_BUILT["actions"]),
            "status": _status(c),
        }
    )
    return detail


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
        detail = build_detail(unquote(path[len("/api/agents/") :]), collected)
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
