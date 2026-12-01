"""Claude Code permissions: settings files per scope, and flags on live processes.

Facts about the settings model are from Claude Code's documentation, read
2026-11-30 (design note section 7). They were not tested against a running
Claude Code, so findings that depend on documented behaviour are marked
``heuristic``.

Rule text and directory entries are configuration, not credentials, but a
rule can embed a secret (``Bash(curl -H "Authorization: ...")``), so every
string taken from a settings file passes through ``mask_text``. From a
process's arguments only the presence of three documented flags is read,
and a mode value only when it is one of the documented mode names.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from claude_monitoring.agents.findings import Finding, ReadContext
from claude_monitoring.agents.masking import mask_text
from claude_monitoring.agents.model import Agent, Tri, tilde

NAME = "claude_code_settings"
MODES = frozenset({"default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"})
_NOT_EFFECTIVE_FROM_PROJECT = frozenset({"auto", "bypassPermissions"})
_KNOWN_PERMISSION_KEYS = frozenset(
    {
        "allow",
        "ask",
        "deny",
        "defaultMode",
        "additionalDirectories",
        "disableBypassPermissionsMode",
        "disableAutoMode",
        "blockReadsOutsideWorkingDirectories",
        "blockWritesOutsideWorkingDirectories",
        "denyInsteadOfPrompting",
    }
)
_READ_TOP_LEVEL_KEYS = frozenset(
    {"permissions", "sandbox", "enabledPlugins", "hooks", "env", "skipDangerousModePermissionPrompt"}
)
"""Top-level keys this reader reads and reports."""
NON_PERMISSION_KEYS = frozenset(
    {
        "theme",
        "tui",
        "verbose",
        "model",
        "advisorModel",
        "alwaysThinkingEnabled",
        "agentPushNotifEnabled",
        "skipWorkflowUsageWarning",
        "outputStyle",
        "cleanupPeriodDays",
    }
)
"""Keys known to have no bearing on what the agent may do. They are read and produce no
finding. Any key outside both sets is reported as unknown(unrecognised key), never ignored."""
_RULE_LISTS = (("allow", "allow_rule"), ("deny", "deny_rule"), ("ask", "ask_rule"))
_MAX_LABEL = 300


def _ignorable(key: str, top_level: bool) -> bool:
    """A key that produces no finding: one the reader reads, a known non-permission key,
    a ``$schema`` pointer, or a ``//`` comment key (a common way to comment JSON)."""
    if key.startswith("//") or key == "$schema":
        return True
    return top_level and (key in _READ_TOP_LEVEL_KEYS or key in NON_PERMISSION_KEYS)


def _label(value: object, home: Path | None = None) -> str:
    """Mask a string from a settings file and write the home directory as ``~``."""
    if not isinstance(value, str):
        return ""
    if home is not None:
        value = value.replace(str(home), "~")
    return mask_text(value)[:_MAX_LABEL]


class _File:
    """One settings file and the scope its findings carry."""

    def __init__(self, path: Path, scope: str, home: Path) -> None:
        self.path = path
        self.scope = scope
        self.home = home
        self.shown = tilde(str(path), home) or str(path)

    def finding(
        self, category: str, key: str, state: Tri, label: str, location: str | None, reason: str | None = None,
        heuristic: bool = False,
    ) -> Finding:  # fmt: skip
        """Build a finding that carries this file's scope and source."""
        return Finding(NAME, category, key, self.scope, state, reason, label, location, self.shown, heuristic)


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _permission_findings(f: _File, perms: dict[str, Any], project_scope: bool) -> list[Finding]:
    out: list[Finding] = []
    mode = perms.get("defaultMode")
    loc = "permissions.defaultMode"
    if mode is None:
        out.append(f.finding("permission", "permission_mode", Tri.NO, "not set", loc))
    elif isinstance(mode, str) and mode in MODES:
        out.append(f.finding("permission", "permission_mode", Tri.YES, mode, loc))
        if project_scope and mode in _NOT_EFFECTIVE_FROM_PROJECT:
            out.append(
                f.finding("permission", "permission_mode_takes_effect", Tri.NO,
                          f"{mode} does not take effect from project settings, per documentation", loc, heuristic=True)
            )  # fmt: skip
    else:
        out.append(f.finding("permission", "permission_mode", Tri.UNKNOWN, "unrecognised value", loc,
                             reason="value is not a documented permission mode"))  # fmt: skip
    for list_key, finding_key in _RULE_LISTS:
        for rule in _strings(perms.get(list_key)):
            out.append(f.finding("permission", finding_key, Tri.YES, _label(rule, f.home), f"permissions.{list_key}"))
    for directory in _strings(perms.get("additionalDirectories")):
        out.append(f.finding("permission", "additional_directory", Tri.YES, _label(directory, f.home),
                             "permissions.additionalDirectories"))  # fmt: skip
    disabled = perms.get("disableBypassPermissionsMode") == "disable"
    out.append(f.finding("permission", "bypass_mode_disabled", Tri.YES if disabled else Tri.NO,
                         "bypassPermissions mode disabled" if disabled else "bypassPermissions mode not disabled",
                         "permissions.disableBypassPermissionsMode", heuristic=True))  # fmt: skip
    for key in sorted(k for k in perms if k not in _KNOWN_PERMISSION_KEYS and not _ignorable(str(k), top_level=False)):
        out.append(f.finding("permission", "unrecognised_permission_key", Tri.UNKNOWN, _label(str(key)),
                             f"permissions.{_label(str(key))}", reason="unrecognised key"))  # fmt: skip
    return out


def _sandbox_findings(f: _File, sandbox: object) -> list[Finding]:
    box = sandbox if isinstance(sandbox, dict) else {}
    enabled = box.get("enabled") is True
    out = [f.finding("permission", "sandbox_enabled", Tri.YES if enabled else Tri.NO,
                     "shell sandbox enabled" if enabled else "shell sandbox not enabled", "sandbox.enabled")]  # fmt: skip
    filesystem = box.get("filesystem") if isinstance(box.get("filesystem"), dict) else {}
    for entry in _strings(filesystem.get("denyRead")):
        out.append(
            f.finding("permission", "sandbox_deny_read", Tri.YES, _label(entry, f.home), "sandbox.filesystem.denyRead")
        )
    # The shape of sandbox.credentials has not been confirmed against documentation, so
    # nothing inside it is read: not its keys, not its entries, never its values.
    configured = bool(box.get("credentials"))
    out.append(f.finding("permission", "sandbox_credentials", Tri.YES if configured else Tri.NO,
                         "sandbox.credentials configured" if configured else "sandbox.credentials not configured",
                         "sandbox.credentials", heuristic=True))  # fmt: skip
    return out


def _integration_findings(f: _File, data: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    plugins = data.get("enabledPlugins")
    if isinstance(plugins, dict):
        for name in sorted(str(k) for k in plugins):
            state = Tri.YES if plugins.get(name) is True else Tri.NO
            out.append(f.finding("integration", "plugin", state, _label(name), "enabledPlugins"))
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event in sorted(str(k) for k in hooks):
            out.append(f.finding("integration", "hooks_configured", Tri.YES, _label(event), "hooks"))
    return out


def _top_level_findings(f: _File, data: dict[str, Any]) -> list[Finding]:
    """Keys outside ``permissions``: the bypass-prompt key, env-var names, and every key not read here."""
    key = "skipDangerousModePermissionPrompt"
    skipped = data.get(key) is True
    # The meaning is inferred from the key's name; it is not in the documentation that was read.
    out = [f.finding("permission", "skip_dangerous_mode_prompt", Tri.YES if skipped else Tri.NO,
                     "dangerous-mode permission prompt is skipped" if skipped
                     else "dangerous-mode permission prompt is not skipped", key, heuristic=True)]  # fmt: skip
    env = data.get("env")
    if isinstance(env, dict):
        for name in sorted(str(k) for k in env):  # names only: values are never read
            out.append(f.finding("permission", "settings_env_var", Tri.YES, _label(name), "env"))
    for name in sorted(str(k) for k in data if not _ignorable(str(k), top_level=True)):
        out.append(f.finding("permission", "unrecognised_setting", Tri.UNKNOWN, _label(name), _label(name),
                             reason="unrecognised key"))  # fmt: skip
    return out


def _read_file(f: _File, project_scope: bool = False) -> list[Finding]:
    """All findings from one settings file. A missing file is a fact, not a gap."""
    if not f.path.is_file():
        return [f.finding("permission", "settings_file", Tri.NO, "no settings file", None)]
    try:
        data = json.loads(f.path.read_text())
    except OSError:
        return [f.finding("permission", "settings_file", Tri.UNKNOWN, "settings file", None,
                          reason="settings file could not be read")]  # fmt: skip
    except ValueError:
        return [f.finding("permission", "settings_file", Tri.UNKNOWN, "settings file", None,
                          reason="settings file could not be parsed as JSON")]  # fmt: skip
    if not isinstance(data, dict):
        return [f.finding("permission", "settings_file", Tri.UNKNOWN, "settings file", None,
                          reason="settings file could not be parsed as a JSON object")]  # fmt: skip
    out = [f.finding("permission", "settings_file", Tri.YES, "settings file present", None)]
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    out += _permission_findings(f, perms, project_scope)
    out += _sandbox_findings(f, data.get("sandbox"))
    out += _integration_findings(f, data)
    out += _top_level_findings(f, data)
    return out


def _mode_from_args(args: tuple[str, ...]) -> tuple[bool, str | None]:
    """Return (flag present, value). Reads only ``--permission-mode`` and its value token."""
    for index, arg in enumerate(args):
        if arg == "--permission-mode":
            return True, args[index + 1] if index + 1 < len(args) else None
        if arg.startswith("--permission-mode="):
            return True, arg.split("=", 1)[1]
    return False, None


def _process_findings(pid: int, args: tuple[str, ...]) -> list[Finding]:
    scope, source = f"process:{pid}", "live process arguments"

    def make(key: str, state: Tri, label: str, reason: str | None = None) -> Finding:
        """Build a process-scope finding."""
        return Finding(NAME, "permission", key, scope, state, reason, label, "argv", source)

    has_mode, mode = _mode_from_args(args)
    bypass = "--dangerously-skip-permissions" in args or mode == "bypassPermissions"
    out = [make("bypass_flag", Tri.YES if bypass else Tri.NO, "bypass flag present" if bypass else "no bypass flag")]
    if "--allow-dangerously-skip-permissions" in args:
        out.append(make("bypass_available", Tri.YES, "bypass can be switched on in this session"))
    if has_mode:
        if mode in MODES:
            out.append(make("permission_mode_flag", Tri.YES, str(mode)))
        else:
            out.append(make("permission_mode_flag", Tri.UNKNOWN, "unrecognised value",
                            "value is not a documented permission mode"))  # fmt: skip
    out.append(make("permission_mode_now", Tri.UNKNOWN, "current permission mode", "mode can change in-session"))
    return out


class ClaudeCodeSettingsReader:
    """Reads Claude Code's settings at managed, user and project scope, and its live process flags."""

    name = NAME

    def applies_to(self, agent: Agent) -> bool:
        """Only Claude Code has this settings model."""
        return agent.id == "claude-code"

    def read(self, agent: Agent, ctx: ReadContext) -> list[Finding]:
        """Return findings grouped by scope: managed, user, each project, each process."""
        del agent
        out = _read_file(_File(ctx.managed_dir / "managed-settings.json", "managed", ctx.home))
        # Managed settings can also arrive as a configuration profile, which is not read.
        # Without this finding, an absent file would read as "no managed settings".
        out.append(Finding(NAME, "permission", "managed_configuration_profile", "managed", Tri.UNKNOWN,
                           "managed configuration profile not read", "managed configuration profile",
                           "com.anthropic.claudecode", "macOS configuration profile"))  # fmt: skip
        out += _read_file(_File(ctx.home / ".claude" / "settings.json", "user", ctx.home))
        for project in ctx.projects:
            scope = f"project:{tilde(project, ctx.home) or project}"
            root = Path(project)
            if not root.is_dir():
                out.append(Finding(NAME, "permission", "settings_file", scope, Tri.UNKNOWN, "project path missing",
                                   "settings file", None, tilde(project, ctx.home) or project))  # fmt: skip
                continue
            for name in ("settings.json", "settings.local.json"):
                out += _read_file(_File(root / ".claude" / name, scope, ctx.home), project_scope=True)
        if ctx.process_args is None:
            out.append(Finding(NAME, "permission", "bypass_flag", "user", Tri.UNKNOWN,
                               "live process arguments were not available", "bypass flag", "argv",
                               "live process arguments"))  # fmt: skip
        else:
            for pid in sorted(ctx.process_args):
                out += _process_findings(pid, ctx.process_args[pid])
        return out


READER = ClaudeCodeSettingsReader()
