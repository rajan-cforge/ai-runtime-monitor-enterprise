"""Serve the /agents page against a throwaway home full of hostile names.

A manual check for INV-B (the page cannot execute data). Nothing here is
part of the product, and nothing is read from the real machine: the home
directory, the database, the token, the managed-settings directory and the
process table are all replaced with planted ones under a temporary
directory that is deleted on exit.

    .venv/bin/python scripts/dev/agents_hostile_demo.py [port]

Open the printed URL, paste the token from the printed file, and look at
the Claude Code agent. Every name below must appear as plain text. A
payload that ran would change the tab title to ``XSS-RAN``.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

IMG = "<img src=x onerror=document.title='XSS-RAN'>"
SCRIPT = "<script>document.title='XSS-RAN'</script>"
JS_URL = "javascript:document.title='XSS-RAN'"
LONG = "A" * 300
HOSTILE = (IMG, SCRIPT, JS_URL, LONG)
# A directory name cannot contain "/", so the project-path forms drop the closing-tag slash
# and the 300-character form is two nested 150-character directories.
PROJECT_DIRS = (IMG, "<script>document.title='XSS-RAN'<script>", JS_URL, f"{'B' * 150}/{'C' * 150}")


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def plant(root: Path) -> tuple[Path, Path, list[str]]:
    """Create the planted home and database. Returns (home, db path, project paths)."""
    home = root / "home"
    _write(home / ".local/share/claude/versions/1.0.0", "")
    _write(home / ".aws/config", "".join(f"[profile {name}]\nregion = us-east-1\n" for name in HOSTILE))
    projects = [str(root / "projects" / name) for name in PROJECT_DIRS]
    for index, project in enumerate(projects):
        name = HOSTILE[index]
        _write(Path(project) / ".claude/settings.json", {"permissions": {"allow": [f"Bash({name})"]}})
        _write(Path(project) / ".mcp.json", {"mcpServers": {name: {"command": "srv", "args": [name]}}})
    _write(
        home / ".claude.json",
        {"mcpServers": {name: {"command": "srv", "args": ["--label", name]} for name in HOSTILE}},
    )
    _write(
        home / ".claude/settings.json",
        {
            "permissions": {
                "allow": [f"Bash({name})" for name in HOSTILE],
                "deny": [f"Read({name})" for name in HOSTILE],
                "additionalDirectories": list(HOSTILE),
            },
            "enabledPlugins": dict.fromkeys(HOSTILE, True),
        },
    )
    db_path = root / "monitor.db"
    from claude_monitoring.db import init_db

    init_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        for index, project in enumerate(projects):
            conn.execute(
                "INSERT INTO sessions (session_id, start_time, cwd, last_activity, agent_type) VALUES (?, ?, ?, ?, ?)",
                (f"demo-{index}", "2026-12-01T00:00:00Z", project, f"2026-12-01T00:0{index}:00Z", "claude_code"),
            )
        conn.commit()
    finally:
        conn.close()
    return home, db_path, projects


def main() -> int:
    """Plant the home, start the real handler on a spare port, and serve until interrupted."""
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9098
    with tempfile.TemporaryDirectory(prefix="vigil-hostile-") as tmp:
        root = Path(tmp).resolve()
        home, db_path, _ = plant(root)
        token_path = root / "dashboard-token"

        from claude_monitoring import security
        from claude_monitoring.agents import findings, registry, runstate

        for name in ("Applications", "brew"):
            (root / name).mkdir()
        context = registry.DiscoveryContext(home=home, applications=root / "Applications", brew=root / "brew")
        own = runstate.ProcessInfo(pid=1, ppid=0, name="demo", exe="/usr/bin/true")
        patches = [
            patch("claude_monitoring.config.get_db_path", return_value=db_path),
            patch("claude_monitoring.db.get_db_path", return_value=db_path),
            patch("claude_monitoring.security.get_token_path", return_value=token_path),
            patch("claude_monitoring.agents.registry.default_context", return_value=context),
            patch("claude_monitoring.agents.runstate.snapshot_processes", return_value=[own]),
            patch("claude_monitoring.agents.runstate.snapshot_launchd_pids", return_value={}),
            patch(
                "claude_monitoring.agents.api.ReadContext",
                partial(findings.ReadContext, managed_dir=root / "managed"),
            ),
        ]
        for item in patches:
            item.start()
        security.ensure_dashboard_token()

        from claude_monitoring.dashboard_handler import DashboardHandler

        print(f"URL:   http://127.0.0.1:{port}/agents#/agent/claude-code")
        print(f"Token: in the file {token_path}  (pbcopy < that file, then paste)")
        print("Planted home only; no real data. Ctrl-C stops the server and deletes the directory.")
        sys.stdout.flush()
        try:
            ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler).serve_forever()
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
