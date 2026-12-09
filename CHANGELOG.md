# Changelog

All notable changes to this project are documented here.
This project follows [Semantic Versioning](https://semver.org/).

## [2.14.0] - Unreleased

A presentation and trust release: no change to how the watchdog behaves,
but a new front page, a documentation site, and a hardened, verifiable
release pipeline.

### Added
- **Documentation site** at <https://lethe044.github.io/hermes-incident-commander/>
  (MkDocs Material, dark/light, search): getting started, what it monitors,
  alerts and notifications, safe auto-remediation, incidents and the
  dashboard, Prometheus and Grafana, deployment, a full configuration
  reference, a command-line reference, Hermes Agent mode, and the security
  model, changelog, roadmap and contributing guide included from the
  repository files. Built with `mkdocs build --strict` on every push and PR
  and published to GitHub Pages from `main` (`.github/workflows/docs.yml`).
- **New README**: banner and logo, an animated terminal recording made from
  real command output, a feature overview, a five-line quick start with
  Docker/Kubernetes/systemd variants, a validated example config, a
  "how it works" diagram, a side-by-side safety model, and an honest "how it
  fits with other tools" section. Detailed material moved to the docs site;
  the README went from about 1100 lines to about 250 and uses only absolute
  links, so it renders the same on GitHub and PyPI.
- **Social preview image** (`docs/assets/social-preview.png`, 1280x640) for
  link cards.
- **Coverage badge** served from the docs site through a shields.io
  endpoint (`scripts/coverage_badge.py`) - no third-party coverage service.
  CI now enforces at least 85% coverage of `monitor/`.
- **CodeQL** (Python and GitHub Actions, `security-extended` queries) and
  **OpenSSF Scorecard** workflows, with a Scorecard badge.
- **Dependabot** for GitHub Actions, pip and the Docker base image.
- **Signed, attested releases**: release images get an SBOM, maximum build
  provenance and a keyless cosign signature; PyPI uploads explicitly
  request PEP 740 attestations. Verification steps are in the deployment
  guide and SECURITY.md.
- **SECURITY.md** (private vulnerability reporting, scope, supported
  versions), **CODE_OF_CONDUCT.md**, **CODEOWNERS**, YAML **issue forms**
  (bug report with required version and deployment fields, feature request
  with a safety-model checkbox, links to discussions, docs and private
  security reports), and an updated pull request template.
- `.pre-commit-config.yaml`, `make coverage`, `make docs`,
  `make docs-serve`, and `docs` / extended `dev` extras in `pyproject.toml`.
- `tests/test_project.py` - keeps the project honest: every config key
  (with its default), CLI flag, `hermes-ic` command, environment variable
  and Prometheus metric must be documented; every docs page must be in the
  navigation; README and docs YAML examples must parse and the README
  example config must validate; README links must be absolute; community
  files must exist; the social preview must fit GitHub's limits; every
  GitHub Action must be pinned to a commit SHA; every workflow must default
  to read-only permissions; the CI Python matrix must match the package
  classifiers; releases must stay attested and signed.

### Changed
- **CI runs the test suite on Python 3.13 as well** (3.10-3.13), and the
  package declares 3.13 support. Earlier release notes that mentioned 3.13
  were based on local runs only; it is now verified in CI.
- Every GitHub Action in every workflow is pinned to a full commit SHA, and
  every workflow defaults to read-only `contents` permission, with write
  permissions granted per job only where needed.
- The lint job now fails on Ruff `F`/`E9` findings (errors that break at
  runtime) in `monitor/`, `environments/` and `demo/`; the full style
  report stays informational.
- Package metadata: clearer description, more search keywords, Linux and
  console classifiers, and the Documentation and Security URLs now point to
  the docs site and SECURITY.md.
- Failed endpoint checks read `checkout: HTTP 503 (expected 2xx/3xx)`
  instead of `checkout (HTTP 503 (expected 2xx/3xx))`.
- `--no-notify` help now says it disables every channel, and the
  `hermes_watchdog_check_up` / `hermes_watchdog_check_latency_seconds`
  descriptions now mention TLS and DNS checks.

### Fixed
- README: a paragraph about maintenance windows had a list of unrelated
  metric names spliced into the middle of a sentence, the metrics list was
  missing the 2.13.0 metrics, and the "Running tests" and "Why" sections
  still quoted 220 tests and Python 3.10-3.12. Unsourced figures (incident
  cost per minute, average MTTR) were removed.

### Tests
- 22 new tests in `tests/test_project.py`. 455 tests total.

## [2.13.0] - Released

### Added
- **Disk-full forecast** (`monitor/forecast.py`, stdlib only) -
  `disk_forecast_hours` (0 = off) and `disk_forecast_window_hours`
  (default 6): each poll records per-filesystem usage in
  `disk_history.json` (pruned to two windows); a least-squares trend over
  the window is extrapolated to 100%. A filesystem predicted to be full
  within `disk_forecast_hours` is a new `disk_forecast` breach (category
  `disk`, rule-based fallback P2). No forecast without at least 5 samples
  spanning a quarter of the window (min. 20 min) and a positive slope.
  The prediction appears in the triage prompt and report, and as
  `hermes_watchdog_disk_full_in_hours{path}`. `--validate-config` warns if
  the window can't hold enough polls.
- **Multiple filesystems** - `extra_disk_paths` (paths, or
  `{path, threshold}`); any filesystem over its threshold is a `disk`
  breach; an unreadable path is reported as unavailable, never a breach.
  `hermes_watchdog_disk_usage_percent{path}`; the triage prompt, report,
  console line and fallback summary list every filesystem.
- **Recovery tracking** - when a recorded breach recovers, a line goes to
  `recoveries.jsonl` (dedup key, breach keys, category, when it started -
  the first breach, not the latest - and duration), and
  `hermes_watchdog_recoveries_total` is incremented.
- **Recovery notifications** - `notify_on_recovery: true` sends
  "✅ RECOVERED - <category>: back to normal after N min". Follows routing,
  never PagerDuty, skipped during quiet hours / maintenance or when the
  rate limit is reached.
- **Time to recover in the digest** - "Recovered: N - median time to
  recover X min, longest Y min (category)".
- **`hermes-ic ack [TARGET] [--note ...]`** - lists open incidents (dedup
  key, breach keys, since, acknowledged, P0 reminders), or acknowledges
  one by dedup key, breach key or category: no more P0 reminders for it,
  and a PagerDuty `acknowledge` event when PagerDuty is configured
  (`Notifier.acknowledge_pagerduty_event()`). Ambiguous or unknown targets
  are rejected. Cleared automatically on recovery. Unacknowledged P0
  reminders now say how to acknowledge them.
- **Runbook links** - `runbooks` (category or `default` -> URL/text),
  added to alerts, P0 reminders and a `## Runbook` section in reports.
- Grafana panels for extra filesystems, the disk-full forecast and
  recoveries.
- `tests/conftest.py` - an autouse fixture that points every module's
  state files at a temporary directory for every test, so the suite can
  never read or write a real `~/.hermes`.

### Tests
- 36 new tests: `TestDiskForecast` (10), `TestExtraDisks` (6),
  `TestRecoveryTracking` (7), `TestAcknowledge` (7), `TestRunbooks` (5)
  and `TestStateIsolation` (1). 433 tests total. Also run end to end
  with the real CLI: a forced disk breach without an API key, `hermes-ic
  ack` list/acknowledge, recovery with duration logged and the ack
  cleared, the runbook in the report, and the digest's "Recovered" line.

## [2.12.0] - Released

### Added
- **TLS certificate checks** - `tls_checks` (`host`, `port?` 443,
  `name?`, `warn_days?` 14, `server_name?` for SNI, `ca_file?` for an
  internal CA, `timeout_seconds?`): a real TLS handshake with normal
  certificate verification; an invalid certificate, a failed handshake or
  a certificate expiring within `warn_days` is a new `certificate` breach
  (category `network`, rule-based fallback P2). Days left are exported as
  `hermes_watchdog_cert_expiry_days{name}` (negative once expired).
- **DNS checks** - `dns_checks` (`hostname`, `expect?` address or list,
  `name?`) via the system resolver (IPv4 and IPv6); a failure is an
  `endpoint` breach like HTTP/TCP.
- **`--test-checks`** - runs every configured HTTP/TCP/TLS/DNS/process
  check once, prints a PASS/FAIL table with latency and detail, and exits
  1 if any failed. Records nothing.
- **Maintenance mode** - `hermes-ic maintenance start --minutes N
  [--reason ...] | extend --minutes N | status | end` (also
  `python -m monitor.maintenance`). While active, notifications and P0
  reminders are held exactly like quiet hours (including the "still
  ongoing" notice when the window ends) but incidents are still detected,
  triaged, reported and indexed. Windows always end (1 minute to 1 week;
  `extend` is capped too). New `hermes_watchdog_in_maintenance` gauge and
  `reason="maintenance"` in `hermes_watchdog_notifications_suppressed_total`.
- Grafana panels for TLS certificate days left and maintenance status.

### Changed
- The `endpoint` breach is now derived from the per-check results
  (excluding TLS, which has its own `certificate` breach) rather than from
  the list of failed-check names.
- The Kubernetes manifest's image tag is now part of the release checklist
  in CONTRIBUTING.md (a test already enforces it).

### Tests
- 25 new tests: `TestTLSAndDNSChecks` (14, TLS against a real local
  TLS server with a certificate generated by `openssl` at test time) and
  `TestMaintenanceMode` (11). 397 tests total.

## [2.11.0] - Released

### Added
- **HTTP, TCP and process checks** (`monitor/checks.py`, stdlib only) -
  `http_checks` (`url`, `name?`, `expect_status?` int or list - default any
  2xx/3xx, `contains?` substring in the first 1 MiB, `timeout_seconds?`
  default 5 / max 60, `follow_redirects?`), `tcp_checks` (`host`, `port`,
  `name?`, `timeout_seconds?`) and `watched_processes` (matched by process
  name or argv[0] basename). Checks run in parallel (bounded) on every
  poll. A failed check is an `endpoint` breach (category `network`), a
  missing process a `process` breach (category `service`); both flow
  through consecutive-breach counting, Claude triage (the prompt lists the
  failed checks/processes), the rule-based fallback (P1), routing, quiet
  hours, P0 reminders and the history/report. A broken check can never
  stop CPU/memory/disk monitoring. `--validate-config` checks URLs,
  status codes, ports, timeouts, unique names and unknown keys.
- **Check metrics** - `hermes_watchdog_check_up{name,type}`,
  `hermes_watchdog_check_latency_seconds{name,type}` (label values
  escaped per the exposition format) and
  `hermes_watchdog_missing_processes_count`.
- **Incident-storm protection** - `max_notifications_per_hour` (0 = off)
  with `rate_limit_exempt_severities` (default `[P0]`): a rolling-hour cap
  on notifications, persisted in `notification_rate.json` so it works for
  `--once`/cron too. The next notification that goes out says how many
  were held back and since when. Applies to P0 reminders as well; fails
  open on any bookkeeping error.
- **`hermes_watchdog_notifications_suppressed_total{reason}`** - every
  held-back notification counted by `flapping`, `quiet_hours`, `routing`
  or `rate_limit`.
- **Kubernetes DaemonSet** - `deploy/kubernetes/hermes-watchdog.yaml`
  (Namespace enforcing the `restricted` Pod Security Standard,
  ServiceAccount without a token, ConfigMap with the watchdog config,
  DaemonSet with readiness/liveness probes and Prometheus scrape
  annotations) plus `deploy/kubernetes/README.md`. A new CI job validates
  it in strict mode against Kubernetes 1.27 and 1.30 schemas.
- **"This Week" panel in the offline dashboard** - incidents in the last 7
  days vs the 7 before, and clickable chips for categories that came back
  3+ times (they filter the incidents table, like the category chart).
- **Grafana panels** for endpoint check up/down and latency, suppressed
  notifications by reason, and missing processes.

### Fixed
- Dashboard: the tallest bar's count label in "Incidents by Severity" was
  clipped by the top of the SVG.
- Dashboard: the summary cards used CSS grid and stacked vertically in
  renderers without grid support; they now use flexbox (with `-webkit-`
  fallbacks). The README screenshot was regenerated.

### Tests
- 39 new tests: `TestEndpointChecks` (20, HTTP checks against a real
  local server), `TestNotificationRateLimit` (8), `TestDashboardWeekPanel`
  (6, including a Node.js test that clicks a recurring-category chip) and
  `TestKubernetesManifest` (5). 372 tests total. Also verified by
  hand: every check type against real endpoints, closed ports, DNS
  failures and real processes; `/metrics` output parsed by the official
  `prometheus_client` parser; and the manifest validated with
  `kubernetes-validate --strict` against Kubernetes 1.27, 1.30 and 1.37.

## [2.10.0] - Released

### Added
- **Notification routing** - `notification_routing` in the watchdog
  config: rules of `{severities?, categories?, channels}`, first match
  wins, no match means every configured channel. Applied to incident
  alerts and P0 reminders (a reminder routed to no channels is skipped,
  not counted). `Notifier.send()`/`send_alert()` take a new `channels=`
  argument, and `Notifier.configured_channels` lists what is set up.
  `--validate-config` reports unknown channels and severities as errors,
  and warns about categories the watchdog never produces, unknown rule
  keys, rules that can never match because an earlier catch-all rule
  does, and rules that route to no channels.
- **Dead-man's switch heartbeat** - `heartbeat_url` /
  `heartbeat_interval_seconds` (default 300), `HERMES_HEARTBEAT_URL`, or
  `--heartbeat-url`: an HTTP GET after every completed check, rate-limited
  per process, for healthchecks.io / Uptime Kuma push / Better Stack.
  Never raises; non-http(s) URLs are ignored; dry runs don't ping.
  `install-watchdog.sh` now carries `HERMES_HEARTBEAT_URL` into its
  EnvironmentFile.
- **Container-aware metrics** - `metrics_source: cgroup` /
  `--metrics-source cgroup` reads the process's own cgroup (v1 or v2, auto
  detected, including combined `cpu,cpuacct` v1 mounts): CPU as a share
  of the CPU quota, memory against the memory limit minus reclaimable
  `inactive_file` (the same accounting as `docker stats`). Unlimited
  quotas fall back to all CPUs / host memory; a missing hierarchy falls
  back to host-wide metrics with a one-time warning.
- **Incident digest** - `incident_db.py --digest [--days N]` (default 7):
  incidents in the window and the change from the previous window,
  severity/category breakdown, auto-remediated count, busiest hour (UTC),
  categories that came back 3+ times, and the five most recent incidents.
  `--format text|markdown|json`; syncs the index first. `--send` posts the
  text version via the new `Notifier.send_digest()` to Discord/Slack/
  Teams/generic webhook (never PagerDuty) and exits non-zero if nothing
  could be delivered.
- **Weekly digest timer** - `install-watchdog.sh --with-digest-timer
  [--digest-days N]` installs a systemd timer (Mondays 09:00, persistent)
  running `incident_db.py --digest --send`; removed by `--uninstall`.
- **`hermes-ic` command** - `hermes-ic watch | db | digest | dashboard |
  notify-test | version` (`monitor/cli.py`), forwarding arguments to the
  existing modules. The `hermes-ic-*` scripts are unchanged.
- **CI**: the wheel smoke test also runs `hermes-ic`; the Docker workflow
  now runs the cgroup metrics against a real `--memory 256m --cpus 0.5`
  container on the runner.

### Changed
- `incident_db.py` rejects contradictory flags with a clear error
  (`--send` without `--digest`, `--format markdown` with `--search`/
  `--stats`, `--format csv` with `--digest`, `--days` below 1).

### Tests
- 64 new tests: `TestNotificationRouting` (17), `TestHeartbeat` (10),
  `TestCgroupMetrics` (12, v1 and v2 fixtures), `TestIncidentDigest` (17)
  and `TestUmbrellaCLI` (8). 333 tests total. Verified by hand as
  well: cgroup v1 readings inside a real `--memory 256m --cpus 0.5`
  container (0.5 CPU limit detected, a busy loop reads 100%, allocating
  150 MiB reads about 90-99%), the digest on sample history, and
  `install-watchdog.sh --with-digest-timer` installed, validated with
  `systemd-analyze calendar`, and uninstalled against a stub `systemctl`.

## [2.9.0] - Released

### Added
- **PyPI releases** - `.github/workflows/publish.yml` builds the sdist and
  wheel on every published GitHub Release, checks the tag matches
  `pyproject.toml`, smoke-tests the wheel in a clean virtualenv, and
  uploads with PyPI Trusted Publishing (OIDC - no stored API token). The
  annotated example config now ships inside the wheel as package data.
- **Docker image** - a `Dockerfile` (non-root user, `HEALTHCHECK` that
  fails if the poll loop stalls, works with `--read-only` and
  `--cap-drop ALL`), a hardened `docker-compose.example.yml`, and
  `.github/workflows/docker.yml`, which builds and smoke-tests the image on
  every push/PR and pushes a multi-arch (linux/amd64 + linux/arm64) image
  to `ghcr.io/<owner>/hermes-incident-commander` with `X.Y.Z`, `X.Y` and
  `latest` tags on release.
- **P0 escalation / re-notify** - `p0_renotify_minutes` (0 = off, the
  default) sends a reminder while a P0 is still breaching, and
  `p0_renotify_max` optionally caps reminders per incident. Reminders reuse
  the stored diagnosis (no extra Claude call), keep the same PagerDuty
  `dedup_key`, are held during quiet hours, stop as soon as the breach
  recovers, and fire during the watchdog's cooldown and a flapping
  throttle. Tracked in `p0_escalations.json`; validated by
  `--validate-config`, which also warns if the interval is shorter than
  `poll_interval_seconds`.
- **Teams Adaptive Cards** - `TEAMS_WEBHOOK_FORMAT=adaptive` (or
  `Notifier(teams_webhook_format="adaptive")`) sends an Adaptive Card 1.4
  in the envelope Teams Workflows webhooks expect, with a
  severity-colored heading and a Severity/Source fact set. Default stays
  `messagecard`; unknown values fall back to it. Captured by
  `install-watchdog.sh` too.
- **New Prometheus metrics** - `hermes_watchdog_incidents_total{severity}`
  (counter; P0-P3 series always present, starting at 0),
  `hermes_watchdog_p0_escalations_open`,
  `hermes_watchdog_last_check_timestamp_seconds` (for alerting when the
  watchdog itself goes stale) and `hermes_watchdog_build_info{version}`.
- **Grafana dashboard panels** for flapping, quiet hours, open P0
  escalations, time since last check, watchdog version, and incidents per
  hour by severity (`docs/assets/grafana-dashboard.json`).
- **CLI**: `--version` on `hermes-ic-watchdog`, `hermes-ic-search` and
  `hermes-ic-dashboard`; `--print-example-config` (prints the packaged,
  annotated example config); `--metrics-host` (default `127.0.0.1`, for
  containers).
- **CI `package` job** - builds the sdist/wheel, runs `twine check
  --strict`, installs the wheel in a clean virtualenv and runs every
  console script on every push.

### Fixed
- **The long-running watchdog ignored quiet hours, the flapping
  notification throttle and the "still ongoing after quiet hours" notice.**
  They were only implemented in `run_once()` (`--once`), while
  `watch_forever()` - the mode `install-watchdog.sh` installs as a systemd
  service - paged on every incident regardless. Both now share a single
  `handle_incident()`. `watch_forever()` also now passes the config to
  `write_incident()`, so flapping reports from the service include the
  suggested threshold fix.
- **A Claude triage failure crashed the long-running watchdog** (missing
  `ANTHROPIC_API_KEY`, network error, rate limit, API outage) and the
  incident that triggered it was never recorded or paged. `safe_triage()`
  now falls back to a rule-based diagnosis (failed service = P1, resource
  threshold = P2) so the incident is still written, indexed and notified;
  `recommended_actions` is always empty on a fallback, so
  auto-remediation never runs on it. The watchdog also prints a note at
  startup when no API key is set.
- Packaging metadata uses an SPDX `license = "MIT"` expression (the
  table form and license classifier are deprecated by setuptools), and
  README links/images are absolute so they render on PyPI.
- Removed the last em dashes from `requirements.txt` and `.env.example`;
  `.env.example` now lists every supported variable.

### Tests
- 49 new tests: `TestWatchForeverParity` (6), `TestP0Escalation` (18),
  `TestTeamsAdaptiveCard` (6), `TestVersion` (4, including pyproject /
  `__version__` / CHANGELOG consistency), `TestPrometheusNewMetrics` (5,
  including a check that every metric referenced by the Grafana dashboard
  is actually exported), `TestTriageFallback` (5), `TestMetricsHostFlag`
  (2) and `TestExampleConfig` (3). 269 tests total. The Docker image was
  also built and run by hand (version, packaged config validation,
  non-root uid, `/metrics`, `HEALTHCHECK` reaching `healthy`, and a forced
  breach under `--read-only --cap-drop ALL` producing a fallback report
  without crashing), and `install-watchdog.sh` was re-run end-to-end
  against a stub `systemctl` to confirm `TEAMS_WEBHOOK_FORMAT` reaches the
  EnvironmentFile.

## [2.8.0] - Released

### Added
- **Microsoft Teams notification channel** - `TEAMS_WEBHOOK_URL` (or
  `Notifier(teams_webhook_url=...)`) posts a MessageCard (the classic
  incoming-webhook connector format), colored by severity
  (red/orange/yellow/blue for P0-P3, gray for unset), alongside the
  existing Discord/Slack/PagerDuty/generic-webhook channels.
- **Flapping/quiet-hours Prometheus gauges** - `hermes_watchdog_flapping`
  and `hermes_watchdog_in_quiet_hours` on `/metrics`
  (`prometheus_exporter.py`), reflecting the current incident's
  suppression state, so an existing Grafana/Prometheus stack can show the
  same thing the dashboard and reports already do.
- **`--prune --archive DIR`** - `incident_db.py --prune --yes --archive DIR`
  moves old report files to `DIR` instead of deleting them outright (the
  SQLite/history rows are still removed from the active index either way -
  the archived file becomes the durable copy). `DIR` is created if needed.
- **Scheduled `--prune` via the systemd installer** - `install-watchdog.sh
  --with-prune-timer` (optionally with `--prune-older-than-days N`, default
  90) additionally installs a daily systemd timer that runs
  `incident_db.py --prune --yes`, so retention doesn't need a manual or
  cron-it-yourself step. `--uninstall --yes` removes the timer too if
  present.

### Fixed
- `install-watchdog.sh`'s EnvironmentFile writer only ever captured
  `DISCORD_WEBHOOK_URL`/`SLACK_WEBHOOK_URL`/`PAGERDUTY_ROUTING_KEY` from the
  shell - `TEAMS_WEBHOOK_URL`, `GENERIC_WEBHOOK_URL`, and
  `GENERIC_WEBHOOK_TEMPLATE` (added in 2.6.0/2.7.0) were silently dropped
  and never reached the installed systemd service. Now captures all of
  them.

### Tests
- 13 new tests: `TestIncidentDBPrune` archive tests (5), Prometheus
  flapping/quiet-hours gauge tests (3), and Microsoft Teams tests in
  `TestNotifier` (5). 220 tests total across the suite. `install-watchdog.sh`
  was also verified by hand end-to-end (dry run, a real install/uninstall
  against a scratch systemd/env directory with a stub `systemctl`, and
  `--help`) since it's bash and outside the pytest suite.

## [2.7.0] - Released

### Added
- **`incident_db.py --prune`** - `find_prunable()`/`prune()`: removes
  incidents older than `--older-than-days` (default 90) - their report
  `.md` file under `INCIDENT_DIR`, their SQLite row, and their
  `history.jsonl` line. Dry-run by default (prints what would be removed);
  `--yes` actually performs the deletion. Only ever touches informational
  report files and its own index/history rows - never a watched service or
  anything on the remediation allow-list.
- **"Still ongoing" notification after quiet hours end** - if a breach
  starts during a quiet-hours window (suppressed as usual) and is still
  active on the first poll after the window closes, that poll sends one
  notification noting how long it's been running, instead of staying
  silent until some unrelated later poll happens to notice. Tracked via a
  small `pending_quiet_notifications.json` state file, cleared as soon as
  the notice goes out.
- **Configurable generic-webhook payload template** - `GENERIC_WEBHOOK_TEMPLATE`
  lets the generic webhook match any target's expected JSON shape (Discord
  embeds, a custom internal schema, ...) via `{source}`/`{title}`/`{message}`/
  `{severity}` placeholders. Uses plain string substitution rather than
  `str.format()` specifically so the template's own JSON braces need no
  escaping, even for deeply nested objects; each placeholder renders as a
  full JSON-escaped value, so newlines or quotes in `message` can't break
  the resulting JSON. Falls back to the default fixed shape if the
  rendered template isn't valid JSON.
- **Download CSV button in the offline dashboard** - exports exactly
  what's currently visible in the incidents table (respects an active
  search or category-chart filter) as an RFC 4180 CSV, entirely
  client-side (`Blob` + `URL.createObjectURL`), no server round-trip.
- 21 new tests: `TestIncidentDBPrune` (7), generic-webhook-template tests
  in `TestNotifier` (8), quiet-hours "still ongoing" tests in
  `TestRunOnceAndPagerDutyResolve` (2), and `TestDashboardCSVDownload` (4,
  including a Node.js DOM-simulation test verifying CSV escaping and that
  export respects the active filter). 207 tests total across the suite.

## [2.6.0] - Released

### Added
- **Quiet hours / maintenance windows** - a new `quiet_hours` config field:
  recurring daily UTC windows (each `{"start": "HH:MM", "end": "HH:MM",
  "days": [...]}`, "days" optional, windows may wrap midnight) during
  which breaches are still detected, written to the report, and indexed
  as normal - only the outbound notification is suppressed. `in_quiet_hours()`
  in `monitor/watchdog.py`; validated by `--validate-config` (malformed
  windows, bad HH:MM format, invalid weekday abbreviations are all
  flagged as errors). The flapping-repeat throttle added in 2.5.0 and
  quiet hours now share one `suppress_reason` decision in `run_once()`.
- **Generic webhook notification channel** - `GENERIC_WEBHOOK_URL` (or
  `Notifier(generic_webhook_url=...)`) posts a small, stable JSON body
  (`source`, `title`, `message`, `severity` - severity omitted when not
  applicable) to any endpoint that accepts a JSON POST, for platforms
  without first-class support (Opsgenie, Microsoft Teams via a relay, an
  internal tool). Reaches every `send()`-based notification path
  (`send_alert`, `send_p0_alert`, `send_resolution`, `send_daily_briefing`,
  the `--test-notify` CLI helper).
- **Clickable category chart in the offline dashboard** - clicking a bar
  in "Incidents by Category" (`category_svg()`) now filters the
  recent-incidents table to that category via a new `window.filterByCategory()`,
  reusing the existing search box's filter logic rather than a separate
  implementation. Category names are safely escaped
  (`html.escape(json.dumps(...))`) before being embedded in the inline
  `onclick` handler.
- **`incident_db.py --stats --format csv`** - the severity/category
  breakdown as a flat `dimension,key,value` CSV, easy to chart in a
  spreadsheet. `--format` now applies uniformly to both `--search` and
  `--stats`.
- 27 new tests: generic-webhook tests in `TestNotifier` (4),
  `TestQuietHours` (10), `quiet_hours` validation tests in
  `TestValidateConfig` (6), `--stats --format csv` tests (2), clickable
  category-chart tests including a Node.js DOM-simulation test for
  `filterByCategory` (3), and quiet-hours suppression tests in
  `TestRunOnceAndPagerDutyResolve` (2). 186 tests total across the suite.

## [2.5.0] - Released

### Added
- **Threshold suggestion for flapping incidents** - `suggest_threshold()` in
  `monitor/watchdog.py`: when a cpu/mem/disk category is flapping, the
  report now proposes a specific new threshold value (preferring a learned
  `--adaptive-thresholds` baseline for the current hour when trusted data
  exists, otherwise a conservative +5 bump capped at 98) instead of just
  repeating the "FLAPPING DETECTED" warning. Non-numeric categories
  (`service`, `network`, ...) get no suggestion, since there's no single
  threshold to change.
- **Notification throttling during an ongoing flap** - once a category has
  crossed the flapping threshold and been alerted on once, `run_once()` no
  longer sends a repeat Discord/Slack/PagerDuty notification for every
  additional occurrence in the same window - only the first crossing
  notifies. The incident report and `history.jsonl` still record every
  occurrence; only the outbound page is throttled.
- **`incident_db.py --stats`** - `compute_stats()`/`format_stats()`: total
  incidents, breakdown by severity and category, auto-remediation rate,
  incidents in the last 7/30 days, most recent incident, and the busiest
  category. Supports `--format json` alongside the default text summary.
- **Category breakdown chart in the offline dashboard** - `category_svg()`
  in `monitor/dashboard.py`: a horizontal SVG bar chart of incident counts
  by category (same hand-rolled-SVG/no-chart.js style as the other charts),
  in its own panel between "Incidents by Severity" and the trend chart.
  Caps at 8 categories with a "+N more categories not shown" footer for
  hosts with a lot of distinct categories.

### Fixed
- **Real path-isolation bug in `flapping.py`, `baseline.py`, and
  `incident_db.py`.** Their `path`/`db_path` function parameters defaulted
  to a module-level constant (e.g. `path: Path = FREQUENCY_FILE`), which
  Python binds once at import time - so patching `flapping.FREQUENCY_FILE`
  (or `baseline.BASELINE_FILE`, `incident_db.DB_PATH`) afterward, including
  from tests via `monkeypatch`, was silently ignored and calls kept using
  the original path. In practice this meant several existing tests that
  believed they were writing to an isolated `tmp_path` were actually
  writing to the real `~/.hermes/incidents/` directory. Changed all of
  these to `path: Path | None = None` with the module constant resolved
  fresh inside the function body on every call, and updated the affected
  tests to patch every module a code path touches (watchdog's
  `write_incident()`/`run_once()` also reach into `monitor.flapping` and
  `monitor.incident_db`, not just its own globals).
- 29 new tests: `TestSuggestThreshold` (6), notification-throttling tests
  in `TestRunOnceAndPagerDutyResolve` (3), flapping-report-suggestion tests
  in `TestFlapping` (2), `TestIncidentDBStats` (10),
  `TestDashboardCategoryChart` (8) - plus path-isolation fixes to 2
  pre-existing tests that were unknowingly writing to the real
  `~/.hermes/incidents/`. 159 tests total across the suite.

## [2.4.0] - Released

### Added
- **Trend chart in the offline dashboard** - `monitor/dashboard.py` now
  renders a 14-day incidents-per-day line chart (`trend_svg()`, same
  hand-rolled-SVG/no-chart.js style as the severity bar chart) in its own
  panel between "Incidents by Severity" and the incidents table, so "is
  this getting better or worse" is visible at a glance without leaving the
  offline dashboard. Groups incidents by day from their timestamp (real
  ISO-8601 parse with a plain-prefix fallback for hand-typed dates);
  renders a "No incidents in the last N days" message instead of an empty
  chart when there's nothing to show.
- **`--validate-config`** - `monitor/watchdog.py --config PATH
  --validate-config` checks the file for unrecognized keys (a likely
  typo - these were previously silently ignored), thresholds outside
  0-100, a non-positive `poll_interval_seconds`, an invalid
  `consecutive_breaches_required`/`cooldown_minutes`, and allow-list
  entries that don't actually match anything (e.g. a `restart_services`
  entry for a service that isn't in `watched_services`, or
  `auto_remediate: true` with an empty allow-list). Prints the fully
  resolved config and exits 0/1 - without starting the watchdog.
  Complements `--dry-run`, which validates behavior against live metrics
  rather than the config file itself.
- **CSV/JSON export from `incident_db.py --search`** - `--format json` or
  `--format csv` alongside the existing default text output
  (`format_results()`), so a search's results can be piped straight into
  another tool or a weekly incident-review report instead of only being
  read on screen.
- 34 new tests in `tests/test_monitor.py` (`TestIncidentDBExport`: 7,
  `TestValidateConfig`: 20, `TestDashboardTrend`: 7). 130 tests total
  across the suite.

## [2.3.0] - Released

### Added
- **Search box in the offline dashboard** - `monitor/dashboard.py`'s
  "Recent Incidents" table now has a live, client-side search/filter
  (severity, category, root cause, or report filename). Pure vanilla JS,
  no new dependency; only rendered when there's at least one incident.
- **Notifier retry/backoff** - `monitor/notifier.py`'s `_post_json` now
  retries transient failures (timeouts, connection errors, HTTP 429/5xx)
  with exponential backoff (`max_retries=2`, `backoff_seconds=0.5` by
  default, both configurable on `Notifier(...)`). Non-retryable client
  errors (4xx other than 429) fail fast instead of wasting time retrying
  a bad payload or bad auth token.
- **Flapping detection** (`monitor/flapping.py`) - tracks how often each
  incident category has fired recently. 3+ incidents of the same category
  within 60 minutes (both configurable) gets flagged with a
  "⚠️ FLAPPING DETECTED" banner at the top of the incident report, a
  console warning, a `flapping` field in `history.jsonl`, and a
  "🔁 flapping" badge in the dashboard table.
- **`scripts/install-watchdog.sh`** - a one-command systemd installer for
  the watchdog. Dry-run by default (nothing is written until you pass
  `--yes`); idempotent; writes secrets to a root-only (chmod 600)
  EnvironmentFile rather than embedding them in the unit file; refuses to
  proceed with `--yes` if systemd isn't actually reachable instead of
  failing halfway through. `--uninstall --yes` removes it again.
- 26 new tests in `tests/test_monitor.py` (`TestNotifierRetry`: 5,
  `TestFlapping`: 7, `TestDashboardSearch`: 4, plus baseline/incident_db
  coverage from 2.2.0). 96 tests total across the suite.

## [2.2.0] - Released

### Added
- **2 more cloud-native incident scenarios**: `ecs-task-crashloop` (P1) and
  `lambda-timeout-spike` (P2). Fully self-contained (local JSON/log files
  standing in for `aws ecs describe-tasks` / CloudWatch Logs output) so
  they run the same in CI as on a laptop - no AWS credentials needed.
  10 incident scenarios total.
- **`monitor/incident_db.py`** - local incident search over
  `history.jsonl` and its linked `.md` reports, using SQLite (stdlib only,
  no new dependency). Uses FTS5 full-text search when available, and
  degrades automatically to a `LIKE`-based scan on SQLite builds without
  FTS5. `write_incident()` now keeps the index in sync automatically after
  every incident; `python -m monitor.incident_db --sync`/`--search` are
  there for manual use or a cron job.
- **`monitor/baseline.py` + `WatchdogConfig.adaptive_thresholds`** -
  opt-in, time-of-day-aware thresholds. Learns a running per-hour mean/
  stddev (Welford's algorithm) from the watchdog's own polls and can raise
  the effective threshold above your configured static one during
  historically busy hours - but never lower it, and never above
  `static_threshold * 1.5`, so an ongoing real incident can't train the
  watchdog into ignoring itself. `--adaptive-thresholds` to opt in,
  `--show-baseline` to inspect what's been learned per hour.
- **Grafana dashboard JSON** (`docs/assets/grafana-dashboard.json`) - a
  ready-to-import dashboard (CPU/mem/disk gauges, failed-services stat, a
  timeseries panel, and a breach-status timeline) for the Prometheus
  `/metrics` endpoint added in 2.1.0.
- 14 new tests in `tests/test_monitor.py` (`TestIncidentDB`: 6,
  `TestBaseline`: 8). 80 tests total.

## [2.1.0] - Released

### Added
- **Kubernetes pod crash-loop scenario** (`k8s-pod-crashloop`, P1) - new
  incident scenario in both the RL environment and the standalone demo.
  Degrades gracefully (like the Docker scenario) when `kubectl` or a
  cluster isn't available. 8 incident scenarios total.
- **PagerDuty integration** (`monitor/notifier.py`) - `send_pagerduty_event()`
  and `resolve_pagerduty_event()` trigger/resolve incidents via PagerDuty's
  Events API v2, using only stdlib `urllib` (no new dependency). Configured
  via `PAGERDUTY_ROUTING_KEY`. `send_alert()` and `send_p0_alert()` now fire
  PagerDuty automatically alongside Discord/Slack when a routing key is set.
- A real dashboard screenshot (`docs/assets/dashboard-screenshot.png`),
  generated from `monitor/dashboard.py`'s actual HTML output against sample
  incident data, and an illustrative demo terminal mockup
  (`docs/assets/demo-terminal-example.svg`) - both linked from the README.
- Live GitHub star-history chart embedded in the README.
- `ROADMAP.md` - a living backlog of ideas for continuous development,
  separate from the changelog so it doesn't need a release to be updated.
- **`--dry-run` mode** for the watchdog (`python -m monitor.watchdog --dry-run`)
  - runs one check, shows exactly what `--auto-remediate` would restart or
  delete (prefixed `[DRY RUN]`), and does not touch services, files, or
  notification channels. Lets you validate a new `watchdog_config.yaml`
  before trusting it.
- **PagerDuty resolve wiring** - the watchdog now tracks which breach types
  have an open PagerDuty incident (persisted to
  `~/.hermes/incidents/open_pagerduty_incidents.json` so it survives across
  `--once`/cron invocations) and calls `resolve_pagerduty_event()`
  automatically once a breach recovers, instead of leaving incidents open
  forever.
- **Prometheus `/metrics` endpoint** (`monitor/prometheus_exporter.py`) -
  optional, stdlib-only (`http.server`) exporter. Start it with
  `python -m monitor.watchdog --metrics-port 9877`; binds to `127.0.0.1` by
  default. Exposes `hermes_watchdog_cpu_percent`,
  `hermes_watchdog_mem_percent`, `hermes_watchdog_disk_percent`,
  `hermes_watchdog_failed_services_count`, and a `hermes_watchdog_breach`
  gauge per metric.
- 20 new tests in `tests/test_monitor.py` covering PagerDuty (9), dry-run
  remediation (4), `run_once` open/resolve wiring (4), and the Prometheus
  exporter (3). 66 tests total.

### Changed
- `SAFETY.md` and `.env.example` updated to cover `PAGERDUTY_ROUTING_KEY` as
  a secret with the same handling as webhook URLs.
- `skills/incident-commander/SKILL.md` - added a Kubernetes diagnostics
  block and a PagerDuty line to the notification templates and integration
  points; bumped skill `version` to `1.1`.

### Fixed
- Repo-wide em dash cleanup - all em dashes replaced with regular hyphens
  across every `.py`, `.md`, `.yaml`, and `.toml` file (code, comments,
  docs, and the dashboard's "not auto-fixed" table glyph), per the
  project's style rule.

## [2.0.0] - Released

### Added
- **Standalone Watchdog** (`monitor/watchdog.py`) - continuously monitors
  real host metrics (CPU, memory, disk, failed systemd services) via
  `psutil`, triages breaches with Claude, writes structured incident
  reports, and can optionally perform **safe, allow-listed** auto-remediation
  (restart a whitelisted service, clean a whitelisted log directory). Works
  with just `ANTHROPIC_API_KEY` - no Hermes Agent installation required.
- **Notifier module** (`monitor/notifier.py`) - dependency-free Discord and
  Slack webhook alerts (stdlib `urllib` only), with a `--test-notify` helper.
- **Offline HTML dashboard** (`monitor/dashboard.py`) - generates a single,
  self-contained, dependency-free dashboard from incident history, with
  severity breakdown and a recent-incidents table. No server, no CDN.
- Two new incident scenarios: `docker-container-crash` (P1) and
  `network-unreachable` (P1), in both the RL environment and the demo.
- `SAFETY.md` documenting the threat model for demo mode vs. the watchdog's
  allow-listed auto-remediation.
- `pyproject.toml` with console-script entry points (`hermes-ic-demo`,
  `hermes-ic-watchdog`, `hermes-ic-dashboard`, `hermes-ic-notify-test`).
- GitHub Actions CI (`.github/workflows/ci.yml`) - runs the smoke test and
  full pytest suite on Python 3.10/3.11/3.12 on every push and PR, plus a
  `ruff` lint job.
- Issue templates, PR template, and `CONTRIBUTING.md`.
- `tests/test_monitor.py` covering the notifier, watchdog breach/threshold
  logic, safe-remediation allow-listing, and dashboard rendering.

### Changed
- `README.md` restructured with a "Standalone Mode" quickstart, badges, and
  an updated architecture/scenario overview.

## [1.0.0] - Hackathon submission

- Initial release: Atropos RL environment, `demo/demo_incident.py`,
  `skills/incident-commander/SKILL.md`, 5 incident scenarios, test suite.
