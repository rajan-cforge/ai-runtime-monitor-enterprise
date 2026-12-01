"""``python -m claude_monitoring.agents`` runs the ``ai-monitor agents`` command."""

from __future__ import annotations

import sys

if __name__ == "__main__":
    from claude_monitoring.agents import cli

    raise SystemExit(cli.main(sys.argv[1:]))
