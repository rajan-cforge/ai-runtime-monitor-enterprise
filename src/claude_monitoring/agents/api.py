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
from importlib import resources
from typing import Any
from urllib.parse import unquote

from claude_monitoring.agents import registry, runstate
from claude_monitoring.agents.model import Agent, Tri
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
    "permissions": "permission readers are not built yet (track T2)",
    "credentials": "credential readers are not built yet (track T2)",
    "mcp_servers": "integration mapping is not built yet (track T3)",
    "actions": "per-agent actions are not built yet (track T3)",
}

Collected = tuple[list[Agent], dict[str, RunState], DiscoveryContext]


def collect() -> Collected:
    """Discover agents and read their run-state from the live machine."""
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
    finally:
        if conn is not None:
            conn.close()
    states = runstate.compute_run_states(
        agents, runstate.snapshot_processes(), ctx, launchd_pids=runstate.snapshot_launchd_pids()
    )
    return agents, states, ctx


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unknown(reason: str) -> dict[str, Any]:
    return {"state": Tri.UNKNOWN.value, "reason": reason}


def _status(ctx: DiscoveryContext) -> dict[str, dict[str, Any]]:
    status = {name: _unknown(reason) for name, reason in _NOT_BUILT.items()}
    gaps = registry.discovery_gaps(ctx)
    if gaps:
        status["discovery"] = _unknown("; ".join(gaps) + ": an agent missing from this list may still be installed")
    return status


def _version(agent: Agent) -> dict[str, Any]:
    if agent.version:
        return {"state": Tri.YES.value, "value": agent.version, "reason": None}
    return {"state": Tri.UNKNOWN.value, "value": None, "reason": "no version found for this agent"}


def _coverage(agent: Agent, state: RunState) -> dict[str, dict[str, Any]]:
    """Coverage per column: full = zero unknown cells, partial = some, none = all."""
    cells = [agent.installed.state is not Tri.UNKNOWN, bool(agent.version), state.tri is not Tri.UNKNOWN]
    reasons = [r for r in (agent.installed.reason, None if agent.version else "version unknown", state.reason) if r]
    if all(cells):
        inventory = {"level": "full", "reason": None}
    else:
        inventory = {"level": "partial" if any(cells) else "none", "reason": "; ".join(reasons)}
    out = {"inventory": inventory}
    for column, key in (("permissions", "permissions"), ("integrations", "mcp_servers"), ("actions", "actions")):
        out[column] = {"level": "none", "reason": _NOT_BUILT[key]}
    return out


def _summary(agent: Agent, state: RunState, ctx: DiscoveryContext) -> dict[str, Any]:
    run = state.to_dict(ctx.home)
    return {
        "id": agent.id,
        "aliases": list(agent.aliases),
        "name": agent.name,
        "kind": agent.kind,
        "known": agent.known,
        "installed": agent.installed.to_dict(),
        "version": _version(agent),
        "run_state": {k: run[k] for k in ("state", "reason", "join", "process_count")},
        "coverage": _coverage(agent, state),
        "counts": {"components": len(agent.components)},
    }


def build_list(agents: list[Agent], states: dict[str, RunState], ctx: DiscoveryContext) -> dict[str, Any]:
    """The ``GET /api/agents`` response."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "window": WINDOW,
        "agents": [_summary(a, states[a.id], ctx) for a in agents],
        "credentials": [],
        "mcp_servers": [],
        "unattributed": _unknown(_NOT_BUILT["actions"]),
        "status": _status(ctx),
    }


def build_detail(
    agent_id: str, agents: list[Agent], states: dict[str, RunState], ctx: DiscoveryContext
) -> dict[str, Any] | None:
    """The ``GET /api/agents/<id>`` response, or ``None`` when the id is unknown."""
    canonical = registry.resolve_agent_id(agent_id, agents)
    if canonical is None:
        return None
    agent = next(a for a in agents if a.id == canonical)
    detail = _summary(agent, states[agent.id], ctx)
    detail.update(
        {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _now(),
            "window": WINDOW,
            "run_state": states[agent.id].to_dict(ctx.home),
            "components": [c.to_dict() for c in agent.components],
            "permissions": [],
            "credentials": [],
            "mcp_servers": [],
            "plugins": [],
            "entities": {"credentials": {}, "mcp_servers": {}},
            "actions": _unknown(_NOT_BUILT["actions"]),
            "status": _status(ctx),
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
        if path in _STATIC:
            name, content_type = _STATIC[path]
            body = resources.files("claude_monitoring").joinpath("web", name).read_bytes()
            _send(handler, 200, body, content_type, {"Content-Security-Policy": _CSP})
            return
        if path != "/api/agents" and not path.startswith("/api/agents/"):
            _send_json(handler, 404, {"error": "not found"})
            return
        # Always authenticate against the fixed route name. The handler exempts
        # paths that end in ".html"; passing the request path would let
        # /api/agents/<anything>.html through without a token.
        if not handler._check_auth("/api/agents", params):
            _send_json(handler, 401, {"error": "unauthorized"})
            return
        collected = collect()
        if path == "/api/agents":
            _send_json(handler, 200, build_list(*collected))
            return
        detail = build_detail(unquote(path[len("/api/agents/") :]), *collected)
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
