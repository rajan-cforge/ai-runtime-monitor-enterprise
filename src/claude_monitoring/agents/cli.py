"""``ai-monitor agents`` and ``ai-monitor agents <id>`` (design note, P5 roll-up)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from claude_monitoring.agents import api


def _state_text(cell: dict[str, Any]) -> str:
    """A state for the terminal. An unknown state always prints its reason."""
    state = str(cell.get("state"))
    if state == "unknown":
        return f"unknown ({cell.get('reason')})"
    count = cell.get("process_count")
    return f"{state} x{count}" if state == "running" and count else state


def _print_list(payload: dict[str, Any]) -> None:
    rows = [("AGENT", "KIND", "VERSION", "STATE")]
    for agent in payload["agents"]:
        version = agent["version"]["value"] or f"unknown ({agent['version']['reason']})"
        rows.append((agent["id"], agent["kind"], version, _state_text(agent["run_state"])))
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    for row in rows:
        sys.stdout.write("  ".join(col.ljust(widths[i]) for i, col in enumerate(row[:3])) + "  " + row[3] + "\n")
    for name, cell in payload["status"].items():
        sys.stdout.write(f"{name}: unknown ({cell['reason']})\n")


def _print_detail(detail: dict[str, Any]) -> None:
    out = sys.stdout.write
    out(f"{detail['name']}  [{detail['id']}]  {detail['kind']}\n")
    out(f"  version:    {detail['version']['value'] or 'unknown (' + str(detail['version']['reason']) + ')'}\n")
    out(f"  run-state:  {_state_text(detail['run_state'])}\n")
    for proc in detail["run_state"]["processes"]:
        out(f"    pid {proc['pid']}  via {proc['via']}  {proc['exe']}\n")
    out(f"  components: {len(detail['components'])}\n")
    for comp in detail["components"]:
        out(f"    {comp['kind']:<12} {comp['name']}  ({comp['join']}; {comp['source']})\n")
    for column, cell in detail["coverage"].items():
        reason = f" — {cell['reason']}" if cell["reason"] else ""
        out(f"  {column + ':':<14}{cell['level']}{reason}\n")


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(prog="ai-monitor agents", description="What each AI agent on this machine is.")
    parser.add_argument("agent_id", nargs="?", help="Show one agent (id or alias).")
    parser.add_argument("--json", action="store_true", help="Print the API response as JSON.")
    args = parser.parse_args(argv)

    collected = api.collect()
    if args.agent_id is None:
        payload = api.build_list(collected)
        if args.json:
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            _print_list(payload)
        return 0
    detail = api.build_detail(args.agent_id, collected)
    if detail is None:
        sys.stderr.write("unknown agent id\n")
        return 2
    if args.json:
        sys.stdout.write(json.dumps(detail, indent=2) + "\n")
    else:
        _print_detail(detail)
    return 0
