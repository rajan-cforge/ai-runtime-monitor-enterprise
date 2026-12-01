"""``python -m claude_monitoring.agents`` runs the ``ai-monitor agents`` command."""

from __future__ import annotations

import sys
import time

if __name__ == "__main__":
    if sys.argv[1:] == ["--sleep-for-test"]:
        time.sleep(30)  # a harmless long-lived child for the self-exclusion test
        raise SystemExit(0)
    from claude_monitoring.agents import cli

    raise SystemExit(cli.main(sys.argv[1:]))
