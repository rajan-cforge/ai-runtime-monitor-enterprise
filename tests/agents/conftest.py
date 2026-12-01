"""Shared fixtures for the agent-surface tests: a planted fake machine.

Nothing here touches the real home directory, /Applications, or the
process table. Every path is under ``tmp_path``.
"""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

from claude_monitoring.agents.registry import DiscoveryContext

CLAUDE_EXT_ID = "fcoeoabgfenejglbffodgkkbkcdhcgfn"


def make_app(apps: Path, name: str, bundle_id: str, version: str = "1.2.3") -> Path:
    """Create a minimal ``<name>.app`` bundle with an Info.plist."""
    contents = apps / f"{name}.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    with open(contents / "Info.plist", "wb") as fh:
        plistlib.dump(
            {"CFBundleIdentifier": bundle_id, "CFBundleShortVersionString": version, "CFBundleName": name},
            fh,
        )
    return apps / f"{name}.app"


def make_launch_agent(directory: Path, label: str, program_arguments: list[str], env: dict | None = None) -> Path:
    """Create a LaunchAgent plist."""
    directory.mkdir(parents=True, exist_ok=True)
    payload: dict = {"Label": label, "ProgramArguments": program_arguments}
    if env is not None:
        payload["EnvironmentVariables"] = env
    path = directory / f"{label}.plist"
    with open(path, "wb") as fh:
        plistlib.dump(payload, fh)
    return path


def make_node_package(root: Path, name: str, version: str) -> Path:
    """Create ``<root>/<name>/package.json``."""
    pkg = root / name
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": name, "version": version}))
    return pkg


@pytest.fixture
def machine(tmp_path: Path) -> DiscoveryContext:
    """An empty fake machine: home, /Applications, Homebrew prefix."""
    home = tmp_path / "home"
    apps = tmp_path / "Applications"
    brew = tmp_path / "brew"
    for d in (home, apps, brew):
        d.mkdir()
    return DiscoveryContext(home=home, applications=apps, brew=brew)


@pytest.fixture
def populated(machine: DiscoveryContext) -> DiscoveryContext:
    """The fake machine with the Part 1 ground-truth agents installed."""
    apps, home, brew = machine.applications, machine.home, machine.brew
    make_app(apps, "Claude", "com.anthropic.claudefordesktop", "1.0.0")
    make_app(apps, "ChatGPT", "com.openai.codex", "2.0.0")
    make_app(apps, "Cursor", "com.todesktop.230313mzl4w4u92", "3.0.0")
    make_app(apps, "Ollama", "com.electron.ollama", "0.9.0")
    make_app(apps, "Sculptor", "com.electron.sculptor", "0.1.0")
    make_app(apps, "Cluely", "com.cluely.app", "0.2.0")
    make_app(apps, "CodexBar", "com.steipete.codexbar", "0.3.0")
    make_app(apps, "Safari", "com.apple.Safari", "18.0")  # not an agent

    versions = home / ".local" / "share" / "claude" / "versions"
    versions.mkdir(parents=True)
    for v in ("2.1.212", "2.1.333", "2.1.99"):
        (versions / v).write_text("")

    node_modules = brew / "lib" / "node_modules"
    make_node_package(node_modules, "@openai/codex", "0.50.0")
    openclaw = make_node_package(node_modules, "openclaw", "1.4.0")
    make_node_package(
        brew / "Cellar" / "gemini-cli" / "0.35.3" / "libexec" / "lib" / "node_modules", "@google/gemini-cli", "0.35.3"
    )

    make_launch_agent(
        home / "Library" / "LaunchAgents",
        "ai.openclaw.gateway",
        [str(brew / "bin" / "node"), str(openclaw / "dist" / "index.js")],
        env={"OPENCLAW_GATEWAY_TOKEN": "PLANTED-LAUNCHD-SECRET-9f3a"},
    )
    make_launch_agent(home / "Library" / "LaunchAgents", "com.google.keystone.agent", ["/usr/bin/true"])

    helper = home / ".codex" / "computer-use" / "Codex Computer Use.app" / "Contents" / "MacOS"
    helper.mkdir(parents=True)
    (helper / "SkyComputerUseService").write_text("")

    for profile in ("Default", "Profile 1", "Profile 3"):
        ext = home / "Library" / "Application Support" / "Google" / "Chrome" / profile / "Extensions" / CLAUDE_EXT_ID
        (ext / "1.0.109_0").mkdir(parents=True)
        (ext / "1.0.109_0" / "manifest.json").write_text("{}")
    return machine
