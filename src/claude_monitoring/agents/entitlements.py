"""Whether an app runs inside the macOS App Sandbox, read from its code signature.

``codesign -d --entitlements - --xml <path>`` prints the entitlements as a
property list. Observed on macOS 26 (2026-12-01): exit 0 with a plist for a
signed app with entitlements, exit 0 with no output for a signed binary
without any, exit 1 for an unsigned or missing path.

This reads a signature. It does not run or modify the app, and it asks for
no privilege.
"""

from __future__ import annotations

import logging
import plistlib
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from claude_monitoring.agents.model import Agent, Tri, TriValue

logger = logging.getLogger(__name__)

_CODESIGN = "/usr/bin/codesign"
_SANDBOX_KEY = "com.apple.security.app-sandbox"
_TIMEOUT_SECONDS = 5


def path_sandbox_status(path: str, run: Callable[..., Any] = subprocess.run) -> TriValue:
    """Tri-state for one app bundle or executable: does it carry the app-sandbox entitlement?"""
    if not path.startswith("/"):
        return TriValue(Tri.UNKNOWN, "path is not absolute")
    try:
        done = run(
            [_CODESIGN, "-d", "--entitlements", "-", "--xml", path],
            capture_output=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("codesign could not be run: %s", type(exc).__name__)
        return TriValue(Tri.UNKNOWN, "the code signature could not be read")
    if done.returncode != 0:
        return TriValue(Tri.UNKNOWN, "unsigned, or the code signature could not be read")
    if not done.stdout.strip():
        return TriValue(Tri.NO)
    try:
        data = plistlib.loads(done.stdout)
    except Exception as exc:  # plistlib raises several unrelated types on bad input
        logger.warning("entitlements could not be parsed: %s", type(exc).__name__)
        return TriValue(Tri.UNKNOWN, "the entitlements could not be parsed")
    if not isinstance(data, dict):
        return TriValue(Tri.UNKNOWN, "the entitlements could not be parsed")
    return TriValue(Tri.YES if data.get(_SANDBOX_KEY) is True else Tri.NO)


def agent_sandbox_status(agent: Agent, home: Path, run: Callable[..., Any] = subprocess.run) -> Tri:
    """The widest result across the agent's app and helper components.

    One unsandboxed component is enough for the agent to reach the user's
    files, so any ``known-no`` wins; otherwise any undetermined component
    makes the answer unknown; only when every component is sandboxed is the
    agent sandboxed.
    """
    states: list[Tri] = []
    for comp in agent.components:
        if comp.kind not in ("app", "helper") or not comp.path:
            continue
        path = str(home) + comp.path[1:] if comp.path.startswith("~/") else comp.path
        states.append(path_sandbox_status(path, run=run).state)
    if Tri.NO in states:
        return Tri.NO
    if not states or Tri.UNKNOWN in states:
        return Tri.UNKNOWN
    return Tri.YES
