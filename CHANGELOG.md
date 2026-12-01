# Changelog

## [0.2.2] — unreleased

### Added

- **Agent view: `/agents` and `ai-monitor agents` (PRs #169, #170, #173).** A new page beside the existing dashboard, and the same data in the terminal.

  Vigil answers five questions for each AI agent on this Mac that is in its registry
  (macOS only):

  - **What it is** — its components (app, CLI, extension, helper, LaunchAgent), version, and
    whether it is installed.
  - **Is it running** — `running`, `not-running` or `unknown` with the reason.
  - **What it can reach** — for Claude Code, the permission mode and the allow / ask / deny
    rule counts per settings scope (managed, user, and the ten most recent projects);
    macOS privacy grants read `unknown` because Vigil does not read TCC.db. Credentials in
    reach are listed by name and location only (AWS profiles, SSH keys, gcloud configurations,
    agent auth files). Vigil never reads, stores or shows a credential value.
  - **What it is connected to** — MCP servers configured for Claude Code, Claude Desktop and
    Cursor, with arguments redacted; plugins and hooks from Claude Code settings.
  - **What it did** — counts from the last 7 days of activity Vigil already records, and for
    each credential whether a recorded command or tool event referenced it. A credential is
    `known-yes` (with evidence) or `unknown`; it is never reported as "not used".

  Every cell is `known-yes`, `known-no` or `unknown` with a reason. The Coverage view shows,
  per agent, how much of each answer is known.

  **Known limits**

  - **Vigil lists only agents in its registry. An AI app that is not in the registry is
    not shown.** There is no sweep for unregistered apps in this build. An unregistered
    LaunchAgent is shown only when its label contains an AI vendor word.
  - **Installed** is `known-yes` only when an app bundle, a CLI install, or an extension
    version with a manifest was found. A helper, an empty extension directory or a
    LaunchAgent plist alone reads `unknown`. App bundles whose `Info.plist` cannot be read
    are listed together as one `app:unreadable` entry, because without the bundle
    identifier they cannot be matched to an agent.
  - **Docker Desktop makes "not running" unknowable.** ✔ Docker Desktop's `cagent` process
    has no readable executable, its direct parent is launchd, and launchd does not list
    its pid under any label (checked 2026-12-01). Nothing but its own `argv[0]` says what
    it is, and that is not trusted. While Docker Desktop runs, every agent that is not
    running reads `unknown (1 of this user's processes could not be read)`.
  - **A terminal app that launches an agent with no shell in between counts as an
    application parent.** A child of it with no readable executable is then treated as part
    of the terminal app, not as unreadable.
  - **Not in this build:** the extension-manifest reader (extension permissions stay in the
    legacy dashboard), and the switch of `/` to the new page. `/agents` ships beside the old
    dashboard, which stays at `/`.
  - **MCP argument redaction over-masks.** A value after `-H`, `-u`, `-e` or `-p`, a long
    URL path segment containing a digit, and anything after `=` or `;` in a URL path are
    masked and left out of the fingerprint. Two servers that differ only in such a value
    share one node. A bare positional secret with no token shape is not recognised.
  - **MCP project configuration** (`.mcp.json`) is read for the ten most recent projects
    only; older projects are reported as not read. Which servers were called at runtime
    is not mapped yet.
  - **Run-state for agents that run under node** (Codex CLI, Gemini CLI, OpenClaw): a node
    process is classified only when the argument directly after `node` is an absolute
    script path, or launchd reports its pid. If any other node process is running, these
    agents read `unknown (N node processes could not be classified)`, not `not-running`.
  - **Vigil's own processes** are this process and its descendants, plus the pids in
    Vigil's pid files. A short-lived Vigil command started by an agent (for example
    `ai-monitor --status`) is not in a pid file, so it can appear as that agent's child.
  - **Children of an agent** are listed `via parent`. A child that detaches from its parent
    is no longer attributed.

  - **Implicit default-credential use is not detected.** Bare `aws`, `gcloud`, `ssh` and
    `git` commands use default credentials without naming them, so they produce no
    `touched` evidence.
  - **§7 is documentation, not observation.** The facts were read on 2026-11-30 from the
    unversioned online documentation and were not tested against a running Claude Code.
    Versions running on this machine that day: 2.1.212, 2.1.235, 2.1.332, 2.1.333.
  - **Deny rules and shell commands.** Documentation and reported behaviour disagree on
    how far a deny rule covers shell commands. A deny rule is shown as an annotation and
    never changes `reach`.
  - **Outside both controls.** MCP servers and hooks started by Claude Code run outside
    its deny rules and its sandbox. Their reach is the unsandboxed rule of §6.
  - **Command masking** misses a secret passed positionally with no recognisable shape, or
    under a name that does not look like a secret. An unquoted value ends at `;`, `&`, `|`
    or `)`, which end it for the shell too. Masking is applied only to text about to be
    returned, never to the whole table.
  - **Masking is frozen** (ruling 2026-12-02). It recognises GitHub, OpenAI/Anthropic and
    Slack token prefixes, AWS key ids, a 40-character AWS secret (including after `=` and with
    a leading `/`), PEM private-key blocks, and values in a secret position (flag, `NAME=value`,
    header, user:password, URL userinfo and query). A new gap is fixed only if it leaks one of
    those shapes or fails a generated test; otherwise it is recorded here or as an issue.
    Not masked: an MCP server's name.
    One override (ruling on PR #173): an MCP command string is parsed with a shell-aware
    splitter, so a quoted header is one argument and keeps only its name; a string that
    cannot be parsed shows its executable only.
  - **Stored commands contain unmasked secrets.** Masking happens when text is returned,
    not when it is stored: the database holds commands as observed, including 56 on this
    machine that contain a token or key id. Tracked for v0.3.0 (mask at write time).

  **How to run it**

  ```bash
  ai-monitor --start                 # the page is served by the dashboard
  open http://localhost:9081/agents  # paste the dashboard token when asked
  ai-monitor agents                  # the same list in the terminal
  ai-monitor agents claude-code      # one agent
  ai-monitor agents --json           # machine-readable
  ```

  The page asks for the dashboard bearer token on first visit and keeps it for the browser
  tab only. The existing dashboard stays at `/`.

- **P4.3 — runtime activity correlation (spec §7 + §7.1.1 amendment).** Host-based per-asset correlation against `api_calls`, surfaced through new `GET /api/asset/<id>/activity?window=24h|7d|30d` and a "Recent activity" section in the asset detail popover (PR #116). `attack_surface/activity/` new module: `expected_hosts.py` maps each discovery source to its expected destination-host set (or `None` for structural n/a — packages, MCP configs); `correlator.py::correlate_asset_activity` aggregates `api_calls` filtered on that whitelist + computes a new-host anomaly (last-24h ∖ prior-7d set-diff). Five-state `data_status` enum: `ok` / `correlatable_type_no_activity` / `asset_has_no_runtime_correlation` / `capture_off` / `asset_not_found`. The two no-data states are NEVER collapsed — Q8 rider, same Amendment-C discipline as §6.10 cve_status.
  - **Spec §7 source-honesty correction (§7.1.1 amendment, ratified Rajan 2026-06-12).** Spec §7.1 line 1007 referenced an `api_calls.process_id` column that has never existed (verified against `db.py:167-202` + the installed schema). Amendment Part (a) corrects the column reference; Part (b) ratifies host-based aggregation as v0.2.2's realized contract. PID-capture (Path B — adding `process_id` to the capture layer) is a C4 architecture change deferred to v0.3+ with its own privacy/security review.
  - **Q9 — `activity_recency` factor wired (was dormant).** Spec §6.1's 0.15-weight `activity_recency` factor was DDL'd-but-empty through PR #115 (empirical scan showed all rows at `activity_recency: 0`). Q9 ratification wires `risk/scoring.py::_compute_activity_recency` to read `last_seen_seconds` and map to spec §6.1 buckets (≤1h → 100, ≤24h → 80, ≤7d → 60, ≤30d → 30, else 0). Empirical band-migration table across the 1070-asset dev-machine scan: **3 band shifts (0.3%)** — Citi Shop + Okta Browser Plugin both LOW 32 → MEDIUM 44 (+12, recent activity bumps the band as designed), one Node openclaw asset LOW 34 → INFO 0 (-34, investigate as a tune-later carry-forward per §5a.3 — not a blocker, no 100-cap breach, no NULL-on-scored). Comfortably below the 25% structurally-alarming threshold Rajan set for the Q9 condition.
  - **27 new tests** (`tests/test_p4_3_activity_correlation.py`): envelope shape, all five `data_status` states + Q8-rider distinctness invariant, top-N aggregation + sort + per-asset host filter, new-host anomaly, `activity_recency` bucketing, expected-hosts contract, route-registration pin.
  - **Endpoint lands in `dashboard_handler.py`** (per #118 module split): `_api_asset_activity` is the thin handler; correlation logic stays in `attack_surface/activity/`. No new code lands in `monitor.py`. Route gated by `_check_auth` (no-ungated-route invariant preserved); route-registration pin + auth-gate parity tests confirm zero regression.
  - Bandit B608 annotations on the four destination_host IN-clause SQL constructions (placeholders fixed-length from the developer-controlled `_EXPECTED_HOSTS` literal; values bound).
- **`feat/daemon-discovery-scheduler` — closes the operator-path loop.** The daemon now runs `DiscoveryOrchestrator.scan(trigger="scheduled")` 60s after `--start` and every 24h thereafter (with a 1h backoff on transient failures). A fresh-machine daemon start populates the Assets tab without any manual CLI invocation. Closes the fourth shipped-but-dormant gap of v0.2.2 (after mappers → scoring → daemon-cadence → CLI-persistence). Three R1 cadence constants — `DISCOVERY_STARTUP_DELAY = 60s`, `DISCOVERY_CADENCE = 24h`, `DISCOVERY_FAILURE_BACKOFF = 1h` — judge AUTO-RATIFY per CONTRACT §5a/§6a (Rajan pre-signal 2026-06-12). Loop body lives in the new `src/claude_monitoring/discovery_scheduler.py` module (87 LOC) so it doesn't bloat `monitor.py`; thread launched from `start_monitoring()` as `DiscoveryScheduler`. P4.5 (background scheduler) will collapse the constants into a `schedule.toml`-driven config — no configurability promised in v0.2.2.
  - **In-flight-marker handling: wires the merged `audit.finalize_crashed_runs` (P1.5, dormant until now — the SIXTH shipped-but-dormant gap).** A daemon SIGKILLed mid-scan leaves `discovery_runs.completed_at = NULL` forever, which would surface a permanent "Scan running…" banner in the new envelope field below. Fix: `start_monitoring()` calls `attack_surface.orchestrator.audit.finalize_crashed_runs(conn)` BEFORE the scheduler thread launches. The function uses a 600s cutoff docstring-paired with `ScanLock.STALE_THRESHOLD_SEC` so stale lock + unfinished audit row reflect the same crashed-scan event, and sets `status="crashed"` + `finalized_at_daemon_startup=True` in the errors JSON so crash never becomes indistinguishable from clean completion. **Judge phase-a.a1 verdict 2026-06-12 caught my first-pass duplicate that re-implemented this with the wrong contract** (raw 4h UPDATE missing the crashed-status marker, breaking ScanLock consistency, with an operator-visible inversion at restart-after-1h-crash). Memory `project_shipped_but_dormant_pattern.md` updated to record that the architect-pass also missed it; only the judge's independent line-by-line read against merged main caught the dormant duplicate.
  - **`/api/assets` envelope adds `scan_in_progress`.** Sourced from `discovery_runs.completed_at IS NULL`. Dashboard renders "Scan running… (Xs in, trigger: scheduled)" instead of "No assets" when applicable — operator must never see "no assets" while a scan is grinding. Four-case truth table: rows × in-flight = empty+null/empty+inflight/populated+null/populated+inflight; rendered distinctly.
  - **CLI persistence becomes the default.** `python -m claude_monitoring.attack_surface.cli scan` now writes results to the live monitor DB. `--no-persist` preserves the legacy throwaway behavior for development debugging where touching the live DB is undesirable. Defaults do what an operator expects.
  - **§9.1.1 polling-cadence closeout (Rider 1).** Replaces the "never" prose in P4.2's amendment with the shipped cadence (60s startup delay → 24h periodic). The §9.1.1 gap P4.2 deferred to "P4.5's responsibility" closes here, with the proviso that P4.5 will adopt the constants as schema defaults.
  - **13 new tests** (`tests/test_daemon_discovery_scheduler.py`): scheduler timing (startup delay, periodic cadence, backoff inside-try-not-finally pin), persistence-via-conn, thread launch in `start_monitoring()`, CLI default + `--no-persist` pair, envelope tri-case (idle / in-flight / completed), same-process lock contention, startup-sweep clears-stale + leaves-recent.
  - **Architect-pass MINOR (folded in-scope):** all four lifecycle edges named by Rajan came back clean (thread shutdown, watchdog interaction, single-instance guard, scan-lock contention). The one BLOCKING-then-folded finding was the stale-NULL sweep — promoted from "carry-forward one-liner" to in-PR scope because shipping the envelope without it makes the field wrong by design after any daemon crash.
  - **SQLite busy_timeout bumped 5s → 30s (operator-path demo finding, 2026-06-13).** The first end-to-end demo against a live daemon revealed the scheduler's persist (1094 UPSERTs in one transaction) colliding with the live JSONLSessionWatcher's writer. The default 5s timeout was insufficient: scheduler crashed at "database is locked", backed off 1h per design, but operator never saw assets. Bumped `PRAGMA busy_timeout` to 30000ms in both `init_db` and `get_thread_db` so all conns share the headroom. Empirical: second demo persisted 1070 assets in 111s with the JSONL watcher still active. Test `test_busy_timeout_30s` pins the value.

### Refactored

- **`DashboardHandler` extracted to `dashboard_handler.py` (pure-move).** Wholesale extraction of `class DashboardHandler` + every `_api_*` method + `_format_uptime` + `DASHBOARD_HTML` loader from `monitor.py` (was 5547 lines) into the new `src/claude_monitoring/dashboard_handler.py` (2789 lines). `monitor.py` drops to 2807 lines. Zero behavior change: 42-route registration set identical (verified diff against `main`), every route still passes through `_check_auth` → `verify_token` (no-ungated-DashboardHandler-routes invariant preserved), do_GET/do_POST/do_OPTIONS bodies copied verbatim, `_check_auth` browser-extension exemptions (`/api/browser/ingest`, `/api/browser/heartbeat`) unchanged. `DashboardHandler`, `DASHBOARD_HTML`, `_format_uptime` re-exported from `claude_monitoring.monitor` so existing call sites (incl. test fixtures referencing `from claude_monitoring import monitor as mon; mon.DashboardHandler`) keep working without source change. Late-bound `_MonitorProxy` resolves back-references to monitor-module state (`DB_PATH`, `live_feed`, `JSONLSessionWatcher`, `compute_forecast`, `_scan_state*`, `push_live_event`, `plan_info`, `_enrich_supply_chain_alert`) via `sys.modules` at call time — avoids the circular-import crash that `from claude_monitoring import monitor` would trigger under `python -m claude_monitoring.monitor` (which double-loads monitor.py as both `__main__` and `claude_monitoring.monitor`). `scripts/check_file_size.py` ceiling ratcheted **5550 → 2900** (real ratchet down matching the new shape) per the "last bump" rider; both files sit ~110 lines under the new ceiling. Design-patterns baseline refreshed (count unchanged at 150 — same violations, new file:line addresses). All 2807 tests pass; full parity evidence in PR. Follow-ups deferred per pure-move discipline (do NOT fold here): consolidate `_api_*` methods into a single delegate map, promote `_send_json/_send_html/_send_csv` to a shared helpers module, audit the baselined `except Exception: pass` blocks.

### Documented

- **Repo hygiene — `main-protection` ruleset realigned to live CI matrix.** The `required_status_checks` list referenced a retired `test (ubuntu-latest, 3.9)` job from before the Python-version bump, which silently blocked every PR (since `strict_required_status_checks_policy: true` waits forever for a status that never arrives). Patched ruleset 16801272 to drop `3.9` and add `3.10` — matches the actual `.github/workflows/ci.yml` matrix (3.10–3.13 + macOS 3.12). All other protections (strict policy, do_not_enforce_on_create=false, deletion/non_fast_forward/required_linear_history, pull_request rule with required_approving_review_count=0) preserved byte-identical. PRs now merge through the normal gate without `--admin`.
- **P4.2 CVE-cache conformance — spec §9.1.1 amendment.** Ratified Rajan 2026-06-11. Names two intentional divergences between spec §9.1 + directive line 191 and the shipped implementation: (1) **storage shape** — PR #114 ships file-backed caches (`querybatch/<hash>.json` 24h symmetric TTL, `vulns/<vuln_id>.json` 7d TTL, chmod 600, atomic tempfile+rename) under `${VIGIL_OUTPUT}/cves/` instead of the relational `cve_cache` + `asset_cves` tables. Per-asset CVE data is materialized inline as `assets.risk_factors.cves` JSON via the §6.10 v1 schema. Tables stay DDL'd by P0.2 migrations and reserved for v0.3+ SQL consumers (reverse-CVE queries, severity histograms) without a schema-breaking migration. Rationale: privacy-posture isolation (CVE query metadata kept out of `monitor.db` blast radius); simpler TTL semantics (file mtime IS `fetched_at`); per-entry corruption isolation; no JOIN needed for v0.2.2 consumers. **(2) polling cadence** — the daemon does NOT periodically invoke the orchestrator. Verified `grep -rn "DiscoveryOrchestrator\|orchestrator\.scan" src/` returns one production caller, `attack_surface/cli.py:64`. The 24h TTL only kicks in on operator-triggered scans (CLI or dashboard); idle machines silently age past 24h. **Polling-cadence half of the contract is explicitly P4.5's responsibility** (directive §3 line 194: "Background scheduler. Daily discovery scan + daily CVE poll. Configurable schedule per spec §8.2"). Flagged so the v0.2.2 release-readiness note states "CVE freshness is scan-triggered" honestly rather than implying daemon-side polling exists. Inline comment blocks added above the two DDL'd-but-empty tables in `persistence/migrations.py` so future contributors don't reverse-engineer them as "forgotten." Naming reconciliation ratified: `cve_references` (the column name in migrations) is canonical, replacing spec's `references` which is a reserved SQL keyword that fails to parse.

### Known limitations

- **Browser-extension risk band capped at HIGH (without CVE feed evidence).** Per §6.1 four-factor weights + §6.2 max-wins rule composition, a Chrome / Edge / Brave / Arc extension's score is structurally bounded by `breadth_max(30) + rule_modifier_cap(30) = 60` — HIGH band lower edge — when (a) no CVEs are available (browser extensions are not indexed in OSV today), (b) no `integration_sensitivity` table entry covers the extension's host surface, and (c) PID-join activity correlation is deferred to v0.3+. Empirical scan of this machine: the Claude Chrome extension lands at MEDIUM 41 (21 breadth + 20 max-rule from six dangerous-combo rules tied at max-wins) — the math is internally consistent; the apparent "should be CRITICAL" feel is the §6.4 transparency mandate working as designed. Path B for v0.3: introduce a `host_extension_surface` integration_sensitivity entry (~70) for `<all_urls> + nativeMessaging` extensions, which would land Claude ext at high-MEDIUM 55. Decision-log entry 2026-06-11.

### Removed

- **`sync.py` + control-plane client surface.** The control plane (server half) was removed from the public repo in PR #110 (2026-06-09); this PR removes the corresponding client half. Removed: `src/claude_monitoring/sync.py` (365 lines: SyncAgent thread + _sanitize_payload sanitizer + watermark logic), `tests/test_sync.py`, `tests/test_sync_sanitize.py`, `monitor.py` sync-agent startup block, `--control-plane` + `--cp-api-key` CLI flags + their `start_monitoring()` params. **All captured data stays local. No daemon-side outbound sync surface.** The feature returns later as a properly-designed enterprise control plane with its own design doc and PRs.
  - **Trust-boundary B3 (Daemon ↔ Control Plane) deleted.** Threat model renumbered: old B4→new B3, old B5→new B4, old B6→new B5, old B7→new B6. `docs/spec/THREAT-MODEL.md` §5 (B3 STRIDE) deleted entirely; all cross-references in ARCHITECTURE.md, SECURITY-MANIFEST.md, DATA-CLASSIFICATION.md, spec/README.md, openapi.yaml, dependency-rationale.md updated.
  - **SECURITY-MANIFEST.md ASVS status changes** (architect-pass mandated source-honesty):
    - V2.4.1 (bcrypt for endpoint keys): IMPLEMENTED → **N/A**
    - V5.2.2 (sanitize unstructured data): IMPLEMENTED → **PARTIAL** (HTML escaping survives; structured-payload sanitization removed)
    - V6.4.2 (encryption in transit): IMPLEMENTED → **PARTIAL** (mitmproxy TLS path survives; outbound sync removed)
    - V9.1.1 (TLS 1.2+): IMPLEMENTED → **PARTIAL** (same rationale)
    - V2.7.6 (auth state never logged): IMPLEMENTED, evidence repointed to `security.py::verify_token`
    - V14.5.1 (HTTP method restrictions), A02, A07: evidence cleaned of sync references
  - **Schema:** `sync_state` table left dormant (lazily `CREATE TABLE IF NOT EXISTS`, no migration file existed). Users who ran `--control-plane` retain a dormant table; default DBs never had it. The future enterprise control plane will introduce its own versioned schema.
  - **Load-bearing pin tests** in `tests/test_no_sync_surface.py` (14 tests): grep-zero across src/ + tests/ for `SyncAgent`/`cp_url`/`_sanitize_payload`/`--control-plane`/etc.; file-absence (incl. `docs/spec/functional/sync.md` non-existence pin added in a2); import-raises-ModuleNotFoundError; threading-enumerate runtime check; `check_privacy_no_telemetry.py` still green.
  - **Spec doc scrub (a2 follow-up to judge CHANGES).** `docs/spec/functional/sync.md` deleted (archived to `~/Documents/vigil-notes/repo-hygiene/removed-2026-06/`). Present-tense control-plane prose reworded in `docs/spec/functional/db.md` (sync_state framed as dormant table only), `docs/spec/functional/monitor.md` (outbound scope clarified), `docs/spec/API-CONTRACTS.md` (HTTPS, `/api/fleet/*`, ingest references now explicitly planned-v1.0), `docs/spec/DATA-CLASSIFICATION.md` (log example switched off SyncAgent), `docs/spec/PRD.md:15` (control-plane lead-in reframed as planned tier). `.github/spec-requirements.yaml`'s `sync-sanitization-changes` rule and `.github/pull_request_template.md`'s C3 caller-audit section removed (both keyed to deleted symbols). Trust-boundary §2 list and §8 residual-risk table extended to include B6 (Discovery), correcting a pre-existing boundary-count omission flagged by the judge.

### Fixed

- **Issue #98 follow-up — lifecycle hardening (task #181, 4 legs).** Closes a class of regression discovered on 2026-06-10 where four separate pytest invocations (running against the production proxy port) caused the user's running daemon to log 9 false-positive `orphan_mitmdump` crashes and silently disable the system proxy for ~2 hours.
  - **Leg 1 — `kill_orphan_mitmproxy` parent-PID liveness check.** New `lifecycle.is_child_of_running_monitor(pid)` helper walks up to the candidate's parent and verifies the parent is a live `ai-monitor --start` process. `find_orphan_mitmproxy_on_port` now skips any mitmdump whose parent is a live monitor, so concurrent `--start` invocations and stray pytest fixtures can no longer SIGTERM another monitor's healthy mitmdump child.
  - **Leg 2 — Watchdog symmetric system-proxy restore.** New `lifecycle.handle_mitmdump_death_and_restart(pm)` helper snapshots system-proxy state BEFORE disabling, restarts mitmdump, and re-enables the proxy iff it was on pre-disable. Counterpart `lifecycle.enable_system_proxy_for_port(port)` added. Capture no longer goes silently off after a watchdog cycle.
  - **Leg 3 — `--start` single-instance guard.** `lifecycle.is_monitor_already_running()` + `lifecycle.refuse_if_already_running()` check fresh-heartbeat + live PID file at the TOP of the `--start` path (BEFORE `detect_stale_state()`). Second invocation exits 1 with `ai-monitor is already running (PID N) — use --status / --restart` and never reaches the cleanup path.
  - **Leg 4 — Watchdog UX: surface mitmdump's actual exit reason.** `ProxyManager` now tracks `consecutive_restart_count` (resets on healthy streak) and captures `_last_exit_code`. After ≥2 consecutive restarts, the watchdog prints `mitmdump died (exit=N tail=...) — disabling system proxy` so the operator sees the real cause (`address already in use`, `confdir missing`, etc.) instead of the generic "died — restarted" message that historically masked real issues.
  - **Regression fixture.** `tests/test_lifecycle.py::TestParentMonitorOwnedMitmdumpIsNotOrphan`, `TestFindOrphanSkipsLiveMonitorChildren`, `TestStartRefusesWhenDaemonAlreadyRunning`, `TestProxyManagerExitReasonAfterRepeatedRestarts`, plus `tests/test_watchdog_explicit_stop.py::TestWatchdogRestoresSystemProxyOnRestart` — 15 new tests pin the regression on the 2026-06-10 crashes-table trace.

### Added

- **dashboard-asset-view — visible attack-surface assets UI.** Closes the C-rider deferral from scan-scoring-callsite (judge-queued + Rajan-ratified 2026-06-11). New `Assets` tab in `dashboard.html` listing every row from the live `assets` table populated by the scan-scoring-callsite pipeline; clicking a row opens a §6.4 transparency-mandate breakdown popover (contributions × weights, applied rules, applied reputation, CVE list).
  - **`/api/assets`** — `?limit=200&offset=0&risk_band=&source=` pagination + filter. Envelope: `{rows, total, limit, offset, unscored_count}`. Sort: `risk_score DESC NULLS LAST, last_scanned DESC`. `unscored_count` is the global tail (NULLS LAST rider — operators see how many assets sit below page-one regardless of filter state). Limit silently clamps at `_MAX_LIMIT = 1000` (hot-path DoS guard per code-reviewer 2026-06-11); negative offset clamps to 0.
  - **`/api/asset/<id>`** — full row including parsed `risk_factors` JSON for the popover.
  - **`attack_surface/dashboard_api.py`** (new module, ~180 LOC) — `render_asset_row`, `list_assets`, `get_asset_detail`. Server-side cve_status / risk_score hints rendered via `attack_surface/rendering/cve_status_hints` — the ONE load-bearing call site per Amendment C. Dashboard JS never re-derives state→label mapping. Per-item isolation: malformed `risk_factors` / `ontology_tags` JSON in one row does not crash the endpoint.
  - **Dashboard UI** — new tab between Supply Chain and Alerts (Q4 ratification: behind-tab, NOT default on load — banding is untuned and assets become default later once banded values survive real use). New CSS: `.risk-info` (outlined, distinct from LOW per Q5: INFO ≠ safe ≠ unscored), `.risk-unscored` (italic muted; distinct from INFO and absent badge — three visually distinct treatments), `.cve-hint-*` (per-severity palette). Detail overlay renders factor contributions, applied rules with explanations + framework refs, applied reputation, CVE IDs + CVSS. Every operator-controllable string sink uses `escHtml`/`escAttr` — never bare `esc()`. Pager wired via `addEventListener`, not inline `onclick` (code-reviewer 2026-06-11 consistency fix).
  - **25 tests** (`tests/test_dashboard_asset_view.py`) — envelope shape, pagination (limit/offset/cap/negative), sort (NULLS LAST), filters (risk_band, source), server-side hints for all 4 `cve_status` states + NULL `risk_score`, Amendment C invariant pin, detail endpoint contract, route registration pin.
  - **Quality-gate maintenance** (Rajan-authorized 2026-06-11): `scripts/check_file_size.py` MAX_LINES bumped 5500 → 5550 — **last bump for monitor.py per directional rider** ("the file wants splitting, not stretching"; next nudge means whole-module extraction). `scripts/check_design_patterns_baseline.txt` line-number refresh after the ~180-LOC extraction; per-violation-class counts identical (96 `pass'` silent + 54 missing-docstring), only line numbers shifted — no new violations.

- **CVE dispatcher `_package_version` realigned to merged source contract (a2 — verdict scan-scoring-callsite.a1 Finding 1 fix).** The Phase-A-planned shape (`current_state["package"]` + `current_state["version"]`) was never emitted by the merged discovery sources, so `_package_version` returned `None` for every real PyPI/npm asset and OSV was never queried. Fixed by reading `current_state["package_name"]` (per `python_packages.py:252-258`, `python_project_deps.py:440-448`, `node_packages.py:411-419`) and `Asset.version`. Added range-spec rejection via `_EXACT_VERSION_RE` so `version_spec` ranges like `>=2.0` / `^1.0` / `*` on `python-project-deps` + `node-packages` skip OSV (return None) rather than guess at a lower bound and silently mis-attribute CVEs. Six new pin tests in `tests/test_p4_1_cve_dispatcher.py::TestPackageVersionMatchesMergedSourceShapes` construct each of the three source shapes verbatim from their `discover()` paths. Live empirical: 880 'ok' + 163 'not_applicable' + 27 'unavailable' across 1070 persisted assets in a real OSV round-trip scan.

- **`attack_surface/rendering/cve_status_hints.py` — C-rider render-rules layer (a2 — verdict Finding 3 minimum honoring).** Pure-Python policy that maps the §6.10 `risk_factors` triple → operator-facing `RenderHint(label, severity, tooltip)`. The five states from Rajan's C rider all have a defined rule: `not_applicable` → `("—", "neutral")`; `unavailable` + reason → `(<reason-specific label>, "warn-low")` (one per `UnavailableReason` enum value, plus forward-compat fallback); `ok + []` → `("no known vulns", "info")`; `ok + [v1, v2, …]` → `("N known vulns", "warn-high")`; NULL `risk_score` → `("not yet scored", "neutral")`. 18 tests pin every state including the Amendment C data-truthfulness invariant ('doesn't apply' and 'failed' must never share a label). The visible asset-list dashboard view does not yet exist as of this PR; this layer ships the contract first so the future dashboard UI PR has one load-bearing call site per state.

- **scan-scoring-callsite — risk scoring + CVE feed wired into the live scan flow.** Closes the "every risk score in the UI is dormant plumbing" gap: `DiscoveryOrchestrator.scan()` now invokes `CVEDispatcher.scan(assets)`, `score_asset_with_rules_and_reputation(...)` per asset, and persists `ontology_tags`, `risk_score`, `risk_band`, `risk_factors` columns that P1.3's drift §3 left intentionally NULL. Reverses drift §3 — the P1.3 test pinning the OLD contract is flipped to pin the NEW one (`test_orchestrator_writes_phase2_owned_columns_drift3_reversed`).
  - `_score_assets(assets)` on `DiscoveryOrchestrator` — fresh `CVEDispatcher()` + fresh `ReputationDispatcher(cache_path=...)` per scan (architect-pass DEFECT 1 fix: cross-scan reuse zeroes `PyPIScanBudget` after first scan); rules loaded from `DEFAULT_RULES_PATH` every scan (`load_curated_rules`); per-item isolation per `project_v022_per_item_isolation` rider — an exception scoring asset X omits X from the score dict so its siblings persist their scores.
  - `_factors_payload(score_result, cve_result)` — assembles the v1 `risk_factors` JSON (architect-pass DEFECT 2 fix: `cve_result` threaded through, not re-derived). Fields: `schema_version: 1`, `contributions`, `weights`, `applied_rules`, `applied_reputation`, `cves` (null | list[str]), `cve_status` (`ok` / `unavailable` / `not_applicable`), `cve_unavailable_reason`. Tri-state `cve_status` ratified by Rajan as Amendment C (2026-06-10).
  - `_UPSERT_SQL` extended with the 4 columns; `_persist_assets(..., *, score_results=None)` raises `ValueError` if `risk_score` falls outside `[0, 100]`. Assets that raise during scoring persist with all 4 columns NULL.
  - Spec amendments to `~/Documents/vigil-notes/v022-attack-surface-feature-spec-v1-LOCKED.md`: **§6.10** embeds the `risk_factors` v1 schema verbatim; **§8.3.1** narrows the multi-source CVE consensus to the actually-shipped OSV-only single-source posture (GHSA secondary + tertiary mirror deferred to v0.3+).
  - 13 Phase B tests (`tests/test_scan_scoring_callsite.py`) + 1 contract-pin update in `test_p1_3_orchestrator.py`.

- **P4.1 (Phase B) — OSV.dev CVE feed module landed; orchestrator wiring deferred to Phase C.** New `attack_surface/cves/` package built end-to-end so the dispatcher can be invoked by any future caller; the live scan flow is NOT yet wired (no existing orchestrator-side call site exists for the scoring layer — same posture as the P2.6 reputation `compose_with_*` functions today). Phase A consolidated decision packet ratified 2026-06-10 at `~/Documents/vigil-notes/v022/phase-4-prep/p4.1-osv-cve-feed-phase-a.md`. Empirical `/v1/querybatch` shape verified 2026-06-10 + 2026-06-11.
  - `cves/types.py` — `CVEResult` (frozen dataclass) wrapping the `{"cvss": float, "id": ...}` list shape `compute_risk_score` already accepts. Tri-state semantics: `None` + reason / `[]` / `[...]`. `UnavailableReason` enum: KILL_SWITCH / NO_NETWORK / RATE_LIMITED / BUDGET_EXHAUSTED / NETWORK_ERROR / PARSE_ERROR.
  - `cves/config.py` — env-var kill switches (`VIGIL_NO_CVE_FEED`, `NO_NETWORK`, default ENABLED per Phase A §6); TTLs CORRECTED per Phase A review (querybatch positive + negative = 24h symmetric, vuln-detail = 7d); 50-call per-scan budget; literal `api.osv.dev` host.
  - `cves/querybatch_cache.py` + `cves/vulns_cache.py` — two file-backed caches (chmod 600, atomic write, corrupted-file → cache-miss-not-raise) keyed on `(ecosystem, package, version)` and `vuln_id` respectively.
  - `cves/client.py` — `OSVClient` HTTP wrapper. `querybatch()` (POST), `vuln_detail()` (GET). 429/503 → ONE retry @ 2s backoff → `OSVRateLimited`; 404 → `OSVNotFound`; URLError / non-recoverable HTTP → `OSVNetworkError`; JSON shape mismatch → `OSVParseError`. URLs built via literal-prefix concat INSIDE the `urlopen()` call so the privacy gate statically verifies `api.osv.dev`.
  - `cves/dispatcher.py` — `CVEDispatcher.scan(assets)` per-scan orchestration. Three phases: (1) classify assets — only `python-packages` / `python-project-deps` / `node-packages` reach the lookup; skipped sources return `cves=None, reason=None`; (2) cache lookup + ONE consolidated querybatch call for uncached `(eco, pkg, ver)` tuples; (3) detail-fetch with 50-call budget — per-item isolation per `project_v022_per_item_isolation` rider: an individual vuln-detail failure (404, network, parse) logs WARNING + records the surviving vuln data; only when NO usable data was fetched for an asset does it surface as `reason=BUDGET_EXHAUSTED` / `=NETWORK_ERROR` / etc.
  - `cvss>=3.0` added as a runtime dependency (Phase A §8). Pure-Python CVSS:3.x / CVSS:2.x parser by RedHat Product Security. Section-2 entry in `docs/spec/dependency-rationale.md` per the doc's §4 rule.
  - `scripts/check_privacy_no_telemetry.py::ALLOWED_HOSTNAMES` lifted from "RESERVED, not yet wired" to "WIRED 2026-06-10". The bare `osv.dev` (web UI) entry dropped per Phase A §1 — only the API host is reached server-side.
  - 64 TDD tests (types: 7, config: 13, querybatch_cache: 11, vulns_cache: 6, client: 12, dispatcher: 7, plus the cvss-dep gate). All gates clean.
  - **Phase C scope deferred** — orchestrator wiring (instantiate `CVEDispatcher` per scan after assets discovered, pass result dict to scoring) + the scoring-callsite hookup are NOT in this PR. Same posture as the existing `compose_with_reputation` / `compose_with_curated_rules` functions, which also have no live caller today. Decision on where in the scan flow scoring runs is architect-pass material that affects the reputation surface equally; should land in a single coordinated PR rather than P4.1 alone.

- **P3.8 — Ontology mapping bodies wired for all 8 Phase-3 sources.** Replaces the structural-only `frozenset()` placeholders with real rule bodies for VSCode/Cursor extensions, Chromium extensions, Python packages + project deps, Node packages, Homebrew AI tools, and Claude Desktop integrations. The identity-only sources (`ollama-models`, `ai-tool-versions`, `ai-apps-info-plist`), skill sources (`claude-code-skills`, `openclaw-skills`), and the already-complete `mcp-servers` scored mapper are unchanged.
  - Chrome extension permission map now emits `SECRETS_ACCESS` (cookies/identity/browsingData), `SHELL_EXECUTE` (debugger/nativeMessaging), `NETWORK_UNRESTRICTED` (webRequest, wildcard host permissions), `NETWORK_SCOPED` (specific-origin host permissions — first wiring of this category), `SYSTEM_MODIFICATION` (management/contentSettings — first wiring), `CODE_EXECUTION` (background service worker / scripts), `FILE_SYSTEM_READ` (tabs/history/bookmarks/`<all_urls>` content scripts), and `FILE_SYSTEM_WRITE` (downloads). **R6 ratification (2026-06-09):** `nativeMessaging` co-emits `{SHELL_EXECUTE, INTER_TOOL_COMMUNICATION}` because the IPC channel to native host programs is itself an inter-tool protocol; `INTER_TOOL_COMMUNICATION`'s docstring is updated to cover non-MCP IPC.
  - VSCode/Cursor: `main` non-null → `CODE_EXECUTION`; `contributes_debug/terminal/tasks` → `SHELL_EXECUTE`; `extension_kind` contains `"workspace"` → `{FILE_SYSTEM_READ, FILE_SYSTEM_WRITE}`. Web-only extensions (browser-set, main-null) do NOT emit `CODE_EXECUTION`.
  - Python (installed + project-deps) and Node packages: narrow hand-curated package-name → capability hint tables (`requests`/`boto3`/`paramiko`/`cryptography`/`openai`/`anthropic`; `axios`/`shelljs`/`execa`/`@anthropic-ai/sdk`/etc.).
  - Node: lifecycle scripts OR bin entries on a self-asset (R3 — `dep_kind == "self"`) → `CODE_EXECUTION`.
  - Homebrew AP-4 taxonomy split: LLM HTTP servers (`ollama`/`llama`) → `{CODE_EXECUTION, NETWORK_UNRESTRICTED}`; GPU runtimes (`cuda`/`rocm`) → `CODE_EXECUTION` only; ML frameworks (`pytorch`/`tensorflow`/`jax`) → `CODE_EXECUTION` only; API client CLIs (`openai`/`anthropic`) → `NETWORK_UNRESTRICTED`. R4 ratification: declared capability per spec §6.6.
  - Claude Desktop integrations: `coworkWebSearchEnabled` → `NETWORK_UNRESTRICTED`; `coworkScheduledTasksEnabled` and `ccdScheduledTasksEnabled` → `CODE_EXECUTION` (R5 ratification); `filesystem_access` kind → `{FILE_SYSTEM_READ, FILE_SYSTEM_WRITE}`; `unknown_top_level` kind → empty (forward-compat capture, UI renders as "Not yet classified").
  - `categories.py` docstrings updated: `NETWORK_SCOPED` and `SYSTEM_MODIFICATION` are no longer "Dormant in Phase 2".
  - **Authorized deferral of directive §7.3.3** (`config/package-capability-hints.yaml` inlined instead per AP-3) and **§5.6** (unmapped Chrome permissions log at INFO instead of carrying an `unknown_permission` tag, per AP-5) — both logged in `~/Documents/vigil-notes/v022/directive-gap-log.md`.
  - `TestDerivedTagProhibition` parametric test gains 12 positive-case fixtures (AP-2 architect-pass condition) so the derived-tag prohibition is no longer pinned trivially by empty-`current_state` fixtures.
  - End-to-end integration: `cookies + <all_urls>` on a Chrome extension correctly derives `DATA_EXFILTRATION_CAPABLE` via `derived.py`.
  - **Operator-surprise expectations on first post-merge scan:** the Anthropic Claude browser extension on developer machines will jump to HIGH/CRITICAL (it has `nativeMessaging + debugger + <all_urls> + content_scripts(<all_urls>)`); any Chrome extension with `cookies + <all_urls>` will derive `DATA_EXFILTRATION_CAPABLE`; locally-installed Ollama formula jumps to HIGH on the supply-chain side (`{CODE_EXECUTION, NETWORK_UNRESTRICTED}`). All accurate, not regressions.

- **Dashboard dual-stack loopback hotfix (PR #108).** Fixes Chrome's `localhost` → `::1` Happy Eyeballs resolution returning `ERR_CONNECTION_REFUSED` against the IPv4-only dashboard listener. `LoopbackDualStackServer` wraps two `ReusableHTTPServer` instances — one on `127.0.0.1`, one on `[::1]` — preserving the localhost-only security invariant (no all-interfaces binding). Same class of bug as issue #75 (mitmproxy IPv4-only) — dashboard-side counterpart to PR #76.

## [0.2.1] — 2026-06-03

### Fixed

- **Streaming response bodies from Anthropic Messages API are now correctly captured by the proxy addon (PR — issue #65).** Previously silently dropped due to a dispatch bug: the response hook used `raw.startswith("data:")` to decide between SSE and JSON parsers, which matched OpenAI SSE but missed Anthropic SSE (which leads with `event: message_start\n...`). The SSE parser was never reached for Anthropic streams; the JSON fallback raised `json.JSONDecodeError`; the bare `except: pass` silently swallowed the error. Affects all proxy-captured Claude Desktop, ChatGPT Desktop, Cursor, and streaming Claude Code sessions. Non-streaming responses were unaffected. The new dispatch uses `Content-Type: text/event-stream` as the canonical signal with a body-sniff fallback covering both `event:` (Anthropic) and `data:` (OpenAI) prefixes. The bare `except: pass` is replaced with a two-tier handler: expected parse failures log at WARNING; anything else logs at ERROR with full traceback. Historical rows with empty content cannot be backfilled.

- **`ai-monitor --status` capture matrix now reflects live evidence, not a static `sys_proxy` boolean.** Pre-fix the three desktop-AI-app rows (Claude Desktop / ChatGPT Desktop / Cursor) all printed `✅ Proxy (full capture)` whenever the user enabled system proxy, regardless of whether those apps were actually routing through the proxy or whether content was being decrypted. Ground-truth verification on 2026-06-01 proved this label was false — all three apps showed ✅ in `--status` while their chat messages produced zero captured rows. The replacement combines two live signals — does the app have an ESTABLISHED TCP connection to `127.0.0.1:9080`, and are there decrypted content rows (`input_tokens > 0`) from the app's expected host in the last hour — into one of four verdicts: `✅ Proxy verified — N rows captured last hour`, `⚠ Reaches proxy, no decrypted content (host may not be in allow_hosts)`, `❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)`, or `❌ Process only (system proxy disabled)`. The matrix now distinguishes Claude Desktop's IPv6 bypass (#70), ChatGPT Desktop's allow_hosts exclusion (#71), and Cursor's plugin-helper bypass with distinct, actionable labels.

- **Reverted IPv6 dual-stack listener change (PR #74 reverts PR #73) due to mitmproxy 12.x setting `IPV6_V6ONLY=1`, which made the IPv4 listener inaccessible.** PR #73 added `--listen-host ::` to the mitmdump cmdline on the assumption that macOS BSD default `IPV6_V6ONLY=0` would yield a single dual-stack socket. Empirical test on the installed mitmproxy 12.2.3 showed the assumption was wrong: mitmproxy 12.x explicitly sets `IPV6_V6ONLY=1` when an explicit listen host is passed, collapsing the bind to IPv6-only. macOS system proxy is always configured at an IPv4 host (`networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 9080`), so all apps relying on system proxy got `Connection refused` after PR #73 merged. PR #74 restores the pre-PR-73 code; mitmproxy 12.x's default behaviour (no explicit `--listen-host`) binds BOTH IPv4 *:port and IPv6 *:port sockets, which is the working state. Issue #70 (Claude Desktop IPv6 bypass) remains open pending alternative approach — likely setting a second IPv6 system proxy via `networksetup` rather than changing the mitmproxy listener. A new empirical regression test in `tests/test_lifecycle.py::TestMitmdumpDualStackOnMacOS` runs a real mitmdump subprocess and asserts BOTH listeners are present; any future regression of this shape will fail at CI time instead of in production.

- **Response/request parsers now defend against non-dict JSON bodies.** Surfaced by the new ERROR-level logger added in the SSE dispatch fix above: `parse_response_body` was raising `AttributeError: 'NoneType' object has no attribute 'get'` when `json.loads(raw)` returned Python `None` (the body was the JSON literal `null`). All five JSON parsers (`parse_response_body`, `parse_openai_response`, `parse_google_response`, `parse_request_body`, `parse_openai_request`) now return the record unchanged when `body` is not a dict. Same defensive pattern across the response and request sides; the type annotation `body: dict` now matches runtime behaviour. Content fill rate for `/v1/messages` rows trended from 13% (pre-fix) to 82% (post-SSE-fix) and should climb further toward the legitimate ceiling with this guard in place.

### Documentation

- **README capture matrix and roadmap rewritten for accuracy.** Desktop AI app coverage (Claude Desktop, ChatGPT Desktop, Cursor) is documented with known limitations and the v0.3 architectural path forward (Apple Network Extension framework). Capture coverage claims match `--status` output verbatim (the four-verdict strings — `✅ JSONL + Proxy`, `⚠ Reaches proxy, no decrypted content (host may not be in allow_hosts)`, `❌ System proxy on but app routing direct (IPv6 / plugin-helper bypass)` — appear in the README's first-run "Expect" block character-for-character from `status.py`). New "Honest capture matrix" section lays out per-surface coverage (Full / Partial / Envelope-only) with the mechanism, the specific v0.2.1 limitation, and the typical live `--status` verdict. Top tagline reframed to lead with honesty and local/open positioning. `docs/spec/THREAT-MODEL.md` Boundary B4 explicitly frames the macOS Electron capture gaps as routing-layer bypass (the OS doesn't send the traffic to the boundary), not boundary-violation (the boundary's NameConstraints / no-modification / masking / auto-purge invariants are intact for every flow the proxy does intercept). `docs/spec/functional/security.md` §13 and `docs/ARCHITECTURE.md` §7 Layer 3 carry the same framing.

### Notes

- This sprint adopted empirical verification of architectural claims as a permanent SSDLC discipline (CLAUDE.md §9). The discipline is what produced the honest framing now in the README. Two examples from the sprint that the documentation pattern is responding to: PR #73 (mitmproxy IPv6 listener) was reverted by PR #74 after a real-subprocess regression test surfaced an `IPV6_V6ONLY=1` interaction that mitmproxy 12.x's documentation alone had not flagged; the PAC routing investigation rejected three candidate architectures (dual-host `networksetup`, scutil/SCPreferences, `file://` PAC for Electron main process) based on empirical evidence — lsof socket observations, controlled Swift `URLSession` tests, and live Claude Desktop process inspection — before recommending the v0.3 Network Extension pivot. The cost of these empirical checks (5-30 minutes each) saved at least one production revert cycle and re-baselined the roadmap with verified ground truth.

## [0.2.0] — 2026-05-28

Verified end-to-end on two machines (primary + new laptop) before release. Capture matrix confirmed working for: Claude Code JSONL sessions, browser AI on claude.ai / chatgpt.com / gemini.google.com via the Chrome extension, full HTTPS proxy interception for routed CLI tools, process / filesystem / network observation.

### Fixed (post-audit launch blockers)

- **Bug 8 — wizard regenerates CA on every `--setup` invocation (PR #58).** `--setup` is now idempotent. The wizard reuses an existing valid cert (parseable PEM, NameConstraints match current `AI_PROXY_DOMAINS`, not expired within a 30-day buffer) instead of overwriting it. Closes the "trust applied to cert A, --setup rotates to cert B, verifier reports B as untrusted" loop that prevented the documented recovery path from converging. New `--regenerate-ca` flag for the explicit force-regen case.
- **Bug 2 — osascript trust silently fails on macOS Sequoia+ (PR #59).** Root cause: `osascript "do shell script ... with administrator privileges"` runs root but lacks GUI session ownership; `SecTrustSettingsSetTrustSettings` returns `errSecInteractionNotAllowed` and the `security` binary exits 0 anyway. Apple DTS-confirmed; the `authorizationdb` workaround is SIP-protected dead on Sequoia. Fix: `trust_ca_cert_with_fallback` orchestrates a two-attempt strategy — osascript first (still works on Monterey/Ventura), then a terminal-sudo fallback that prints the exact `sudo security add-trusted-cert` command and polls `verify_ca_trusted` every 2s for up to 120s. Enter triggers an immediate recheck; Ctrl-C skips. Non-tty / CI returns False immediately without hanging on input.
- **PR #51 verified on two machines.** `AI_PROXY_DOMAINS = AI_API_DOMAINS` invariant confirmed: claude.ai / gemini.google.com / chatgpt.com all load with their real upstream certs (Let's Encrypt / Google Trust Services), not Vigil's CA. Selective SSL inspection working as designed; browser UI sites captured by the Chrome extension exclusively.

### Documentation accuracy (post-audit)

- **README install model switched to clone + venv + `pip install -e .` (PR #60).** No PyPI / pipx path for v0.2 — same flow for end users, security engineers, and contributors. Published-package install scoped to v0.3 alongside the privileged macOS helper.
- **README capability claims audited and reframed (PR #60).** Cost claim narrowed: per-message cost surfaces only for Claude Code sessions (read from the cost field Claude Code writes into its own JSONL); per-call dollar cost for non-Claude-Code traffic is v0.3 roadmap. Browser AI claim narrowed: verified end-to-end for claude.ai / chatgpt.com / gemini.google.com; coded support for perplexity.ai / copilot.microsoft.com / deepseek.com with verification in progress. "Zero configuration" softened to "set up once, captures continuously." `claude-watch` removed from the main README's flag table; full reference moved to new `docs/CLAUDE-WATCH.md` with explicit "when NOT to use claude-watch" warnings.
- **Dashboard cost card relabeled (PR #62).** "Est. Total Cost" → "Claude Code Spend / From session logs" — matches the README's honest cost framing. Same numeric source, more accurate label.

### Fixed (dashboard auth)

- **Export functions returning 401 (PR #61).** Root cause: the dashboard monkey-patches `window.fetch` to auto-attach the session token, but four call sites used `window.open` / `window.location.href` / `<a href>` — full-page navigations that bypass the fetch interceptor. Affected: CSV/JSON exports, Weekly Report HTML, Weekly Report Markdown, SBOM export. Fix: new `window.withAuthToken(url)` helper inside the same IIFE; all four call sites wrap their URL with it before navigating.

### Brand

### Brand renamed

- Renamed product from "AI Runtime Monitor" to **Vigil**. Package name (`ai-runtime-monitor`) and module name (`claude_monitoring`) preserved for v0.2.0 — module rename deferred to v0.3.

### Added

- **`ai-monitor --version`** CLI flag with three-step version resolution (importlib.metadata → setuptools_scm → static fallback).
- **`ai-monitor --no-proxy`** opt-out for environments without a trusted Vigil CA. `--with-proxy` is preserved as a no-op for backwards-compat.
- **First-run setup wizard** (`ai-monitor --setup`) now includes a Step 4 browser-extension install prompt; 5-step wizard end-to-end.
- **Pre-flight checks** at `--start` time. If mitmproxy is missing the daemon exits 2 with an actionable message; if the CA isn't trusted in the System keychain admin trust settings the daemon exits 3.
- **`--status` allow_hosts visibility** — shows the active mitmdump allow-hosts pattern and flags regressions to the PR #51 invariant.
- **CA trust verification** (`security.verify_ca_trusted`) — `Literal`-typed `TrustVerificationCode` reports the keychain state with an actionable recovery hint.

### Changed

- **mitmproxy** moved from the `[watch]` optional extra to the base dependency. `pip install ai-runtime-monitor` now ships a fully-functional product. `[watch]` retained as an empty no-op alias for backwards-compat; removal slated for v0.3.
- **Python floor** bumped to **3.10** (mitmproxy 10+ dropped 3.9 support).
- **`AI_PROXY_DOMAINS = AI_API_DOMAINS`** — mitmdump's `--allow-hosts` regex now contains only AI API endpoints; browser UI sites (claude.ai, chatgpt.com, gemini.google.com, perplexity.ai) are captured by the Chrome extension exclusively. Closes a class of dashboard-only false positives.
- **`_classify_browser_service`** uses exact / proper-subdomain hostname matching (`_matches(host, domain)`) instead of bare `in host` substring checks. Closes CodeQL `py/incomplete-url-substring-sanitization` findings on `watch.py`.

### Security

- Audit-driven launch hygiene: `SECURITY.md` comprehensive refresh, response-process SLA table, links to threat model and data classification.
- Comprehensive 2026-05-26 enterprise-readiness audit; findings folded into the launch sprint (this release).
- Slack-webhook test fixture rewritten to use `EXAMPLE`/`PLACEHOLDER` tokens that match the validator regex shape but cannot trigger secret scanning.

### Documentation

- README rebrand and four-badge row (CI, license, PyPI, Python).
- Threat-model coverage matrix: 11 verified T-codes, 13 verification-pending — full enumeration in `vigil-notes/threat-model-coverage-2026-05-27.md`.
- New design docs: `docs/spec/SSL_INSPECTION.md`, `docs/spec/SUPPLY_CHAIN_DESIGN.md`.

### Internal

- Project conventions captured: synthetic-fixtures rule, CodeQL Pattern A (Literal-typed state codes) and Pattern B (rationale + UI dismissal), three cycle-1 patterns (dead-branch preservation, threshold-grounded-in-upstream, coverage via testable invariants).

## [0.1.0] - 2026-03-04

### Added
- Three-layer monitoring: network (JSONL transcript tailing), filesystem (watchdog), process (psutil)
- SQLite event store with WAL mode for concurrent reads
- Web dashboard on port 9081 with Session Explorer, Live Feed, Analytics, System, and Alerts tabs
- Sensitive data detection (DLP): AWS keys, GitHub tokens, private keys, JWTs, credit cards, SSNs, and more
- Cost estimation and burn rate forecasting with subscription plan detection
- Browser AI activity tracking via Chrome history
- Network connection monitoring with hostname resolution
- File activity monitoring for AI agent working directories
- Export to JSON and NDJSON (SIEM-compatible)
- `claude-watch` proxy-based traffic interceptor for deep API-level monitoring
- CLI entry points: `ai-monitor` and `claude-watch`
- macOS LaunchAgent install/uninstall support
