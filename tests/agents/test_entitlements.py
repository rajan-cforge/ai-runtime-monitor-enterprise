"""App-sandbox detection from the code signature (design note section 6)."""

from __future__ import annotations

import plistlib
import subprocess
from pathlib import Path

import pytest

from claude_monitoring.agents import entitlements
from claude_monitoring.agents.model import Agent, Component, Tri, TriValue


def _runner(outputs: dict[str, tuple[int, bytes]]):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        calls.append(list(argv))
        assert kwargs.get("shell") is not True
        rc, out = outputs[argv[-1]]
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr=b"")

    run.calls = calls
    return run


SANDBOXED = plistlib.dumps({"com.apple.security.app-sandbox": True, "com.apple.security.network.client": True})
NOT_SANDBOXED = plistlib.dumps({"com.apple.security.cs.allow-jit": True})
SANDBOX_FALSE = plistlib.dumps({"com.apple.security.app-sandbox": False})


class TestPathStatus:
    @pytest.mark.parametrize(
        ("rc", "out", "state"),
        [
            (0, SANDBOXED, Tri.YES),
            (0, NOT_SANDBOXED, Tri.NO),
            (0, SANDBOX_FALSE, Tri.NO),
            (0, b"", Tri.NO),  # signed, no entitlements at all
            (1, b"", Tri.UNKNOWN),  # unsigned or missing
            (0, b"\x00not a plist", Tri.UNKNOWN),
            (0, plistlib.dumps(["a list"]), Tri.UNKNOWN),
        ],
    )
    def test_outcomes(self, rc, out, state):
        status = entitlements.path_sandbox_status(
            "/Applications/X.app", run=_runner({"/Applications/X.app": (rc, out)})
        )
        assert status.state is state
        assert (status.reason is not None) == (state is Tri.UNKNOWN)

    def test_uses_an_argv_list_and_the_absolute_codesign_path(self):
        run = _runner({"/A.app": (0, b"")})
        entitlements.path_sandbox_status("/A.app", run=run)
        assert run.calls == [["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", "/A.app"]]

    def test_subprocess_failure_is_unknown(self):
        def boom(argv, **kwargs):
            raise OSError("no codesign")

        assert entitlements.path_sandbox_status("/A.app", run=boom).state is Tri.UNKNOWN

    def test_relative_or_option_like_path_is_refused(self):
        run = _runner({})
        assert entitlements.path_sandbox_status("--deep", run=run).state is Tri.UNKNOWN
        assert entitlements.path_sandbox_status("relative/X.app", run=run).state is Tri.UNKNOWN
        assert run.calls == []


class TestAgentStatus:
    def _agent(self, home: Path, comps):
        return Agent(id="a", name="a", kind="app", known=True, installed=TriValue(Tri.YES), components=comps)

    def test_sandboxed_app_with_unsandboxed_helper_reports_the_widest(self, tmp_path):
        comps = [
            Component("app", "ChatGPT.app", "/Applications/ChatGPT.app", "exact", "Info.plist"),
            Component("helper", "Sky", "~/.codex/Sky", "exact", "helper path"),
        ]
        run = _runner({"/Applications/ChatGPT.app": (0, SANDBOXED), f"{tmp_path}/.codex/Sky": (0, NOT_SANDBOXED)})
        assert entitlements.agent_sandbox_status(self._agent(tmp_path, comps), tmp_path, run=run) is Tri.NO

    def test_all_sandboxed_is_yes(self, tmp_path):
        comps = [Component("app", "X.app", "/Applications/X.app", "exact", "Info.plist")]
        run = _runner({"/Applications/X.app": (0, SANDBOXED)})
        assert entitlements.agent_sandbox_status(self._agent(tmp_path, comps), tmp_path, run=run) is Tri.YES

    def test_sandboxed_plus_undetermined_is_unknown(self, tmp_path):
        comps = [
            Component("app", "X.app", "/Applications/X.app", "exact", "Info.plist"),
            Component("helper", "h", "/opt/h", "exact", "helper path"),
        ]
        run = _runner({"/Applications/X.app": (0, SANDBOXED), "/opt/h": (1, b"")})
        assert entitlements.agent_sandbox_status(self._agent(tmp_path, comps), tmp_path, run=run) is Tri.UNKNOWN

    def test_agent_without_app_or_helper_is_unknown(self, tmp_path):
        assert entitlements.agent_sandbox_status(self._agent(tmp_path, []), tmp_path, run=_runner({})) is Tri.UNKNOWN


class TestOnThisMachine:
    """Empirical: the real codesign on a real system binary (CLAUDE.md checklist item 9)."""

    def test_a_signed_system_binary_without_the_entitlement_is_known_no(self):
        if not Path("/usr/bin/codesign").exists():
            pytest.skip("no codesign on this platform")
        assert entitlements.path_sandbox_status("/bin/ls").state is Tri.NO
