"""MCP servers an agent configures, as integration findings.

Each configured server is one finding whose ``location`` is the shared
node id (``mcp:<name>#<fingerprint>``). Environment variables are reported
by name. The definitions themselves, with redacted arguments, are built by
``agents/mcp.py``.
"""

from __future__ import annotations

from claude_monitoring.agents import mcp
from claude_monitoring.agents.findings import Finding, ReadContext
from claude_monitoring.agents.masking import mask_text
from claude_monitoring.agents.model import Agent, Tri

NAME = "mcp_server"
_AGENTS = frozenset({"claude-code", "claude-desktop", "cursor"})


class McpServerReader:
    """Reports which MCP servers an agent has configured, and where."""

    name = NAME

    def applies_to(self, agent: Agent) -> bool:
        """Only agents whose MCP configuration location is known."""
        return agent.id in _AGENTS

    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]:
        """One finding per configured server, per env-var name, and per unreadable config file."""
        result = mcp.scan_definitions(agent, ctx)
        out: list[Finding] = []
        for d in result.definitions:
            out.append(
                Finding(NAME, "integration", "mcp_server", d.scope, Tri.YES, None, mask_text(d.name), d.id, d.source)
            )
            for env_name in d.env_var_names:
                out.append(
                    Finding(
                        NAME, "integration", "mcp_env_var", d.scope, Tri.YES, None, mask_text(env_name), d.id, d.source
                    )
                )
        for path in result.unreadable:
            out.append(
                Finding(
                    NAME,
                    "integration",
                    "mcp_config",
                    "user",
                    Tri.UNKNOWN,
                    "MCP configuration could not be read",
                    "MCP configuration",
                    path,
                    path,
                )
            )
        if result.projects_not_read:
            out.append(
                Finding(
                    NAME,
                    "integration",
                    "mcp_project_configs",
                    "user",
                    Tri.UNKNOWN,
                    f"project .mcp.json read for the {mcp.MAX_PROJECTS} newest projects only; "
                    f"{result.projects_not_read} older projects not read",
                    "project MCP configuration",
                    None,
                    ".mcp.json",
                )
            )
        if not out:
            out.append(Finding(NAME, "integration", "mcp_configured", "user", Tri.NO, None,
                               "no MCP server configured", None, "MCP configuration"))  # fmt: skip
        return out


READER = McpServerReader()
