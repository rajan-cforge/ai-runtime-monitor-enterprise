"""macOS privacy grants (TCC). Best effort; no new privilege is requested.

The user's TCC database cannot be read without Full Disk Access, and Vigil
does not ask for it. Each grant is therefore reported ``unknown`` with
that reason, never as "none".
"""

from __future__ import annotations

from claude_monitoring.agents.findings import Finding, ReadContext
from claude_monitoring.agents.model import Agent, Tri

_GRANTS = (
    ("tcc.full_disk_access", "Full Disk Access"),
    ("tcc.accessibility", "Accessibility"),
    ("tcc.screen_recording", "Screen Recording"),
    ("tcc.automation", "Automation (control other apps)"),
    ("tcc.files_and_folders", "Desktop, Documents and Downloads folders"),
)
_TCC_DB = "~/Library/Application Support/com.apple.TCC/TCC.db"
_REASON = "TCC.db unreadable without Full Disk Access"


class MacosGrantsReader:
    """Reports each privacy grant as unknown while the TCC database is unreadable."""

    name = "macos_grants"

    def applies_to(self, agent: Agent) -> bool:
        """Grants attach to things that run as processes on this Mac."""
        return agent.kind in ("app", "cli", "service")

    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]:
        """Return one unknown finding per grant."""
        del agent, ctx
        return [
            Finding(self.name, "permission", key, "user", Tri.UNKNOWN, _REASON, label, None, _TCC_DB)
            for key, label in _GRANTS
        ]


READER = MacosGrantsReader()
