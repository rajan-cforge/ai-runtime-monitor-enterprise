"""The canonical agent list (design note section 1).

An agent's id is a slug from ``KNOWN_AGENTS``. It is never derived from a
display name, a version or an install path. Agents found only by the
generic sweep get a derived id (``launchd:<label>``) and ``known=False``.

Discovery uses names and locations only: bundle identifiers, version
strings, directory names, LaunchAgent labels and program paths. A
LaunchAgent plist is parsed whole, so its ``EnvironmentVariables`` block
is in memory during the parse; no code here reads, copies or logs it.
"""

from __future__ import annotations

import json
import logging
import os
import plistlib
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from claude_monitoring.agents.model import JOIN_EXACT, JOIN_HEURISTIC, Agent, Component, Tri, TriValue, tilde
from claude_monitoring.constants import BROWSER_AI_PATTERNS

logger = logging.getLogger(__name__)

_INSTALLED = TriValue(Tri.YES)
_VERSION_RE = re.compile(r"^\d+(\.\d+)+")
_INTERPRETER_RE = re.compile(r"^(node|bun|deno|ruby|python)[\d.]*$", re.IGNORECASE)
_AI_LABEL_WORDS = ("claude", "anthropic", "openai", "chatgpt", "codex", "copilot", "gemini", "ollama", "openclaw")


@dataclass(frozen=True)
class DiscoveryContext:
    """The filesystem roots discovery reads. Injectable so tests use a planted machine."""

    home: Path
    applications: Path = Path("/Applications")
    brew: Path = Path("/opt/homebrew")

    @property
    def launch_agent_dirs(self) -> tuple[Path, ...]:
        """Per-user LaunchAgent directories."""
        return (self.home / "Library" / "LaunchAgents",)

    def expand(self, template: str) -> list[str]:
        """Expand ``{home}``, ``{apps}`` and ``{brew}`` and resolve the glob, sorted."""
        pattern = template.format(home=self.home, apps=self.applications, brew=self.brew)
        if not pattern.startswith("/"):
            return []
        try:
            return sorted(str(p) for p in Path("/").glob(pattern[1:]))
        except OSError as exc:
            logger.warning("glob failed under %s: %s", Path(pattern).parts[1:2], type(exc).__name__)
            return []


def default_context() -> DiscoveryContext:
    """The context for the real machine."""
    return DiscoveryContext(home=Path.home())


@dataclass(frozen=True)
class RegistryEntry:
    """One known agent and the anchors it claims."""

    slug: str
    name: str
    kind: str
    bundle_ids: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    """Glob templates. A match means installed, and is a process anchor."""
    helper_paths: tuple[str, ...] = ()
    """Glob templates for helper executables outside the main install."""
    bundle_helpers: tuple[str, ...] = ()
    """Globs relative to the app bundle for helpers worth naming."""
    launchd_labels: tuple[str, ...] = ()
    extension_ids: tuple[str, ...] = ()
    asset_sources: tuple[tuple[str, str], ...] = ()
    """(``assets.source``, component kind) pairs that belong to this agent."""
    session_agent_types: tuple[str, ...] = ()
    extra_aliases: tuple[str, ...] = ()
    interpreter_hosted: bool = False
    """The agent is a script run by a generic interpreter (node), not its own executable."""

    @property
    def aliases(self) -> tuple[str, ...]:
        """Derived ids this agent would have had before it was registered."""
        derived = [f"app:{b}" for b in self.bundle_ids] + [f"launchd:{label}" for label in self.launchd_labels]
        return tuple(derived) + self.extra_aliases


_NODE = ("{brew}/lib/node_modules/%s", "{home}/.nvm/versions/node/*/lib/node_modules/%s")
_CHROME_EXT = "{home}/Library/Application Support/Google/Chrome/*/Extensions/%s"

KNOWN_AGENTS: tuple[RegistryEntry, ...] = (
    RegistryEntry(
        slug="claude-code",
        name="Claude Code",
        kind="cli",
        paths=("{home}/.local/share/claude/versions/*",),
        asset_sources=(("claude-code-skills", "skill"),),
        session_agent_types=("claude_code",),
    ),
    RegistryEntry(
        slug="claude-desktop",
        name="Claude Desktop",
        kind="app",
        bundle_ids=("com.anthropic.claudefordesktop",),
        session_agent_types=("claude_desktop",),
    ),
    RegistryEntry(
        slug="chatgpt-desktop",
        name="ChatGPT Desktop",
        kind="app",
        bundle_ids=("com.openai.codex", "com.openai.chat"),
        helper_paths=("{home}/.codex/computer-use/*.app/Contents/MacOS/*",),
        bundle_helpers=("Contents/Resources/native/bare-modifier-monitor",),
        session_agent_types=("chatgpt_desktop",),
    ),
    RegistryEntry(
        slug="codex-cli",
        interpreter_hosted=True,
        name="Codex CLI",
        kind="cli",
        paths=tuple(t % "@openai/codex" for t in _NODE),
        session_agent_types=("codex",),
    ),
    RegistryEntry(
        slug="cursor",
        name="Cursor",
        kind="app",
        bundle_ids=("com.todesktop.230313mzl4w4u92",),
        session_agent_types=("cursor", "cursor_desktop"),
    ),
    RegistryEntry(
        slug="openclaw",
        interpreter_hosted=True,
        name="OpenClaw",
        kind="cli",
        paths=tuple(t % "openclaw" for t in _NODE),
        launchd_labels=("ai.openclaw.gateway",),
        asset_sources=(("openclaw-skills", "skill"),),
        session_agent_types=("openclaw",),
    ),
    RegistryEntry(
        slug="ollama",
        name="Ollama",
        kind="app",
        bundle_ids=("com.electron.ollama",),
        launchd_labels=("com.ollama.ollama",),
        asset_sources=(("ollama-models", "model"),),
    ),
    RegistryEntry(
        slug="gemini-cli",
        interpreter_hosted=True,
        name="Gemini CLI",
        kind="cli",
        paths=("{brew}/Cellar/gemini-cli/*", *(t % "@google/gemini-cli" for t in _NODE)),
    ),
    RegistryEntry(
        slug="claude-in-chrome",
        name="Claude in Chrome",
        kind="extension",
        extension_ids=("fcoeoabgfenejglbffodgkkbkcdhcgfn",),
    ),
    RegistryEntry(slug="sculptor", name="Sculptor", kind="app", bundle_ids=("com.electron.sculptor",)),
    RegistryEntry(slug="cluely", name="Cluely", kind="app", bundle_ids=("com.cluely.app",)),
    RegistryEntry(slug="codexbar", name="CodexBar", kind="app", bundle_ids=("com.steipete.codexbar",)),
)


@dataclass
class _Draft:
    """An agent under construction."""

    entry: RegistryEntry
    components: list[Component] = field(default_factory=list)
    anchors: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    launchd_programs: dict[str, str] = field(default_factory=dict)
    extension_manifests: int = 0


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version))


def _highest(versions: list[str]) -> str | None:
    return max(versions, key=_version_key) if versions else None


def _read_plist(path: Path) -> dict:
    with open(path, "rb") as fh:
        data = plistlib.load(fh)
    return data if isinstance(data, dict) else {}


def _path_version(path: Path) -> str | None:
    """Version of an install path: its package.json, else a version-shaped directory name."""
    package_json = path / "package.json"
    try:
        if package_json.is_file():
            data = json.loads(package_json.read_text())
            version = data.get("version") if isinstance(data, dict) else None
            if isinstance(version, str):
                return version
    except (OSError, ValueError):
        logger.warning("unreadable package.json under %s", path.name)
    return path.name if _VERSION_RE.match(path.name) else None


def _scan_apps(ctx: DiscoveryContext, drafts: dict[str, _Draft], by_bundle: dict[str, RegistryEntry]) -> list[Path]:
    """Match app bundles to agents by bundle identifier. Returns the bundles that could not be read."""
    unreadable: list[Path] = []
    for app in sorted(Path(p) for p in ctx.expand("{apps}/*.app")):
        try:
            info = _read_plist(app / "Contents" / "Info.plist")
        except Exception as exc:  # per-item isolation: a corrupt plist must not hide the rest
            logger.warning("unreadable bundle %s: %s", app.name, type(exc).__name__)
            unreadable.append(app)
            continue
        entry = by_bundle.get(str(info.get("CFBundleIdentifier") or ""))
        if entry is None:
            continue
        draft = drafts.setdefault(entry.slug, _Draft(entry))
        draft.components.append(Component("app", app.name, tilde(str(app), ctx.home), JOIN_EXACT, "Info.plist"))
        draft.anchors.append(os.path.realpath(app))
        version = info.get("CFBundleShortVersionString")
        if isinstance(version, str):
            draft.versions.append(version)
        for pattern in entry.bundle_helpers:
            for helper in (Path(p) for p in ctx.expand(str(app).replace("{", "{{").replace("}", "}}") + "/" + pattern)):
                draft.components.append(
                    Component("helper", helper.name, tilde(str(helper), ctx.home), JOIN_EXACT, "app bundle")
                )
    return unreadable


def _scan_paths(ctx: DiscoveryContext, drafts: dict[str, _Draft]) -> None:
    """Find CLI installs, out-of-bundle helpers and extension instances by path."""
    for entry in KNOWN_AGENTS:
        installs = [Path(p) for template in entry.paths for p in ctx.expand(template)]
        if installs:
            draft = drafts.setdefault(entry.slug, _Draft(entry))
            draft.anchors.extend(os.path.realpath(p) for p in installs)
            draft.versions.extend(v for v in (_path_version(p) for p in installs) if v)
            newest = max(installs, key=lambda p: _version_key(_path_version(p) or "0"))
            draft.components.append(
                Component("cli", entry.name, tilde(str(newest), ctx.home), JOIN_EXACT, "install path")
            )
        for template in entry.helper_paths:
            for helper in ctx.expand(template):
                draft = drafts.setdefault(entry.slug, _Draft(entry))
                draft.anchors.append(os.path.realpath(helper))
                draft.components.append(
                    Component("helper", Path(helper).name, tilde(helper, ctx.home), JOIN_EXACT, "helper path")
                )
        for ext_id in entry.extension_ids:
            for ext_dir in ctx.expand(_CHROME_EXT % ext_id):
                draft = drafts.setdefault(entry.slug, _Draft(entry))
                profile = Path(ext_dir).parent.parent.name
                draft.components.append(
                    Component(
                        "extension", f"Chrome profile: {profile}", tilde(ext_dir, ctx.home), JOIN_EXACT, "extension id"
                    )
                )
                for child in ctx.expand(ext_dir.replace("{", "{{").replace("}", "}}") + "/*"):
                    if _VERSION_RE.match(Path(child).name) and (Path(child) / "manifest.json").is_file():
                        draft.versions.append(Path(child).name.split("_")[0])
                        draft.extension_manifests += 1


def _launch_program(data: dict) -> tuple[str, str]:
    """Return (program, path that identifies the job) from a LaunchAgent plist.

    The identifying path is the program itself, or the script when the
    program is a generic interpreter. Other arguments are data and are ignored.
    """
    raw = data.get("ProgramArguments")
    args = [a for a in raw if isinstance(a, str)] if isinstance(raw, list) else []
    program = args[0] if args else str(data.get("Program") or "")
    identity = program
    if program and _INTERPRETER_RE.match(Path(program).name):
        script = next((a for a in args[1:] if not a.startswith("-")), "")
        identity = script if script.startswith("/") else ""
    return program, identity


def _scan_launch_agents(ctx: DiscoveryContext, drafts: dict[str, _Draft]) -> list[Agent]:
    """Attach LaunchAgents to their agent; return unregistered AI-looking ones.

    A label listed in the registry is an exact join. A job attached only
    because its program lies inside an agent's install is heuristic.
    """
    by_label = {label: e for e in KNOWN_AGENTS for label in e.launchd_labels}
    unknown: list[Agent] = []
    plists = [Path(p) for d in ctx.launch_agent_dirs for p in ctx.expand(str(d).replace("{", "{{") + "/*.plist")]
    for plist_path in plists:
        try:
            data = _read_plist(plist_path)
            label = str(data.get("Label") or plist_path.stem)
            program, identity = _launch_program(data)
        except Exception as exc:  # per-item isolation: one bad plist skips only itself
            logger.warning("skipping %s: %s", plist_path.name, type(exc).__name__)
            continue
        shown_path = tilde(str(plist_path), ctx.home)
        entry = by_label.get(label)
        if entry is not None:
            draft = drafts.setdefault(entry.slug, _Draft(entry))
            draft.components.append(Component("launch_agent", label, shown_path, JOIN_EXACT, "LaunchAgent label"))
            if program:
                draft.launchd_programs[label] = os.path.realpath(program)
            continue
        real = os.path.realpath(identity) if identity else ""
        owners = [(anc, d) for d in drafts.values() for anc in d.anchors if real == anc or real.startswith(anc + "/")]
        if owners:
            owner = max(owners, key=lambda pair: len(pair[0]))[1]
            owner.components.append(
                Component("launch_agent", label, shown_path, JOIN_HEURISTIC, "program path inside the agent's install")
            )
        elif any(word in label.lower() for word in _AI_LABEL_WORDS):
            unknown.append(
                Agent(
                    id=f"launchd:{label}",
                    name=label,
                    kind="service",
                    known=False,
                    installed=_INSTALLED
                    if identity and os.path.exists(identity)
                    else TriValue(Tri.UNKNOWN, "a LaunchAgent plist exists but its program was not found"),
                    components=[Component("launch_agent", label, shown_path, JOIN_HEURISTIC, "label keyword")],
                    no_process_reason="unregistered LaunchAgent: no executable anchor",
                )
            )
    return unknown


def _add_asset_components(conn: sqlite3.Connection, drafts: dict[str, _Draft], ctx: DiscoveryContext) -> None:
    """Split the ``ai_tool`` bucket: skills and models become components of their agent."""
    source_map = {src: (e.slug, kind) for e in KNOWN_AGENTS for src, kind in e.asset_sources}
    rows = conn.execute("SELECT name, install_path, source FROM assets ORDER BY name").fetchall()
    for name, install_path, source in rows:
        if source not in source_map:
            continue
        slug, kind = source_map[source]
        if slug in drafts:
            drafts[slug].components.append(Component(kind, name, tilde(install_path, ctx.home), JOIN_EXACT, source))


def _web_agents(conn: sqlite3.Connection) -> list[Agent]:
    """One agent per AI site seen in a browser. Nothing is installed, so inventory is unknown.

    The id is the site's host, taken from the host map (``BROWSER_AI_PATTERNS``),
    never from the display name stored in ``browser_sessions.service``. A
    service that is not in the map is not given an id of its own: such
    services are counted under one ``web:unmapped`` entry.
    """
    canonical: dict[str, str] = {}
    for host, service in BROWSER_AI_PATTERNS.items():
        canonical.setdefault(service, host)
    rows = conn.execute("SELECT DISTINCT service FROM browser_sessions ORDER BY service").fetchall()
    reason = "no installed artefact: seen as browser activity only"
    agents: dict[str, Agent] = {}
    unmapped = 0
    for row in rows:
        name = str(row[0])
        host = canonical.get(name)
        if host is None:
            unmapped += 1
            continue
        slug = re.sub(r"[^a-z0-9.]+", "-", name.lower()).strip("-.")
        agents[f"web:{host}"] = Agent(
            id=f"web:{host}",
            name=name,
            kind="web",
            known=True,
            installed=TriValue(Tri.UNKNOWN, reason),
            aliases=(f"web:{slug}",) if slug and slug != host else (),
            no_process_reason="runs inside the browser process",
        )
    if unmapped:
        agents["web:unmapped"] = Agent(
            id="web:unmapped",
            name="Browser AI services not in the host map",
            kind="web",
            known=False,
            installed=TriValue(Tri.UNKNOWN, f"{unmapped} browser services have no registered host"),
            no_process_reason="runs inside the browser process",
        )
    return list(agents.values())


def discovery_gaps(ctx: DiscoveryContext) -> list[str]:
    """Scan roots that could not be read. An agent missing from the list is not proof of absence."""
    gaps = []
    for label, root in (("Applications folder", ctx.applications), ("home folder", ctx.home)):
        if not os.access(root, os.R_OK | os.X_OK):
            gaps.append(f"{label} could not be read")
    return gaps


def _installed(draft: _Draft) -> TriValue:
    """Installed is known-yes only when an app bundle, a CLI install, or an extension with a manifest was found."""
    kinds = {c.kind for c in draft.components}
    if kinds & {"app", "cli"} or draft.extension_manifests:
        return _INSTALLED
    if "extension" in kinds:
        return TriValue(Tri.UNKNOWN, "an extension directory exists but holds no version with a manifest")
    if "helper" in kinds:
        return TriValue(Tri.UNKNOWN, "only a helper was found; the app itself was not")
    return TriValue(Tri.UNKNOWN, "a LaunchAgent plist exists but no install was found")


def discover_agents(ctx: DiscoveryContext, conn: sqlite3.Connection | None = None) -> list[Agent]:
    """Return every agent on the machine, sorted by id.

    ``conn`` is optional. Without it, or when its tables are missing,
    discovery uses the filesystem only.
    """
    drafts: dict[str, _Draft] = {}
    unreadable = _scan_apps(ctx, drafts, {b: e for e in KNOWN_AGENTS for b in e.bundle_ids})
    _scan_paths(ctx, drafts)
    extra = _scan_launch_agents(ctx, drafts)
    if unreadable:
        noun = "bundle" if len(unreadable) == 1 else "bundles"
        extra.append(
            Agent(
                id="app:unreadable",
                name="App bundles that could not be read",
                kind="app",
                known=False,
                installed=TriValue(Tri.UNKNOWN, f"{len(unreadable)} app {noun} could not be read"),
                components=[
                    Component("app", app.name, tilde(str(app), ctx.home), JOIN_HEURISTIC, "unreadable Info.plist")
                    for app in unreadable
                ],
                no_process_reason="the bundle could not be read, so it cannot be matched to an agent",
            )
        )
    if conn is not None:
        for step in (lambda: _add_asset_components(conn, drafts, ctx), lambda: extra.extend(_web_agents(conn))):
            try:
                step()
            except sqlite3.Error as exc:
                logger.warning("agent discovery: database part unavailable: %s", type(exc).__name__)

    agents = list(extra)
    for slug, draft in drafts.items():
        entry = draft.entry
        agents.append(
            Agent(
                id=slug,
                name=entry.name,
                kind=entry.kind,
                known=True,
                installed=_installed(draft),
                aliases=entry.aliases,
                version=_highest(draft.versions),
                components=draft.components,
                anchors=tuple(dict.fromkeys(draft.anchors)),
                session_agent_types=entry.session_agent_types,
                launchd_programs=dict(draft.launchd_programs),
                interpreter_hosted=entry.interpreter_hosted,
                no_process_reason="runs inside the browser process" if entry.kind == "extension" else None,
            )
        )
    return sorted(agents, key=lambda a: a.id)


def resolve_agent_id(candidate: str, agents: list[Agent]) -> str | None:
    """Map an id or alias to a canonical id. The candidate is only ever compared, never used as a path."""
    if not candidate:
        return None
    for agent in agents:
        if candidate == agent.id:
            return agent.id
    for agent in agents:
        if candidate in agent.aliases:
            return agent.id
    return None
