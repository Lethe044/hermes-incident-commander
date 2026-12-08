# ⚕ Hermes Incident Commander

[![CI](https://github.com/Lethe044/hermes-incident-commander/actions/workflows/ci.yml/badge.svg)](https://github.com/Lethe044/hermes-incident-commander/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/Lethe044/hermes-incident-commander/blob/main/LICENSE)
[![Docker](https://github.com/Lethe044/hermes-incident-commander/actions/workflows/docker.yml/badge.svg)](https://github.com/Lethe044/hermes-incident-commander/actions/workflows/docker.yml)
[![PyPI](https://img.shields.io/pypi/v/hermes-incident-commander.svg)](https://pypi.org/project/hermes-incident-commander/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://github.com/Lethe044/hermes-incident-commander/blob/main/pyproject.toml)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/Lethe044/hermes-incident-commander/blob/main/CONTRIBUTING.md)

> **An autonomous SRE agent that detects, diagnoses, and heals production infrastructure - then learns from every incident it resolves.**

Originally built on [Hermes Agent](https://hermes-agent.nousresearch.com) by NousResearch
for the *"Show us what Hermes Agent can do"* hackathon. Now also ships a **standalone
watchdog** that runs on any real Linux host with nothing but an Anthropic API key -
no Hermes installation required.

---

## What's New in 2.13.0

- 🔮 **Disk-full forecast** - "/var will be full in ~9 hours at the
  current rate", before it crosses any threshold. A trend fitted over the
  last few hours of polls raises a `disk_forecast` breach when a
  filesystem is predicted to fill within `disk_forecast_hours`; it stays
  silent until there's enough evidence and the disk is actually growing.
  Exported as `hermes_watchdog_disk_full_in_hours`.
- 💽 **Multiple filesystems** - `extra_disk_paths` watches `/var`,
  `/data`, ... each with its own threshold.
- ✅ **Recovery tracking** - every recovered incident is logged with how
  long it lasted; `notify_on_recovery` sends "back to normal after 23 min";
  the digest now reports median and longest time to recover.
- 🙋 **`hermes-ic ack`** - list open incidents, or acknowledge one: stops
  its P0 reminders and acknowledges it in PagerDuty. Cleared automatically
  when the incident recovers.
- 📖 **Runbook links** - `runbooks` adds a link per category to alerts,
  P0 reminders and reports.
- 🧪 The test suite now isolates every state file automatically, so
  running it can never touch a real `~/.hermes`.

<details>
<summary><b>2.12.0</b></summary>

- 🔐 **TLS certificate checks** - `tls_checks` completes a real TLS
  handshake (normal verification, SNI, optional internal CA) and raises a
  `certificate` breach when a certificate is invalid or expires within
  `warn_days` (default 14). Days left are exported as
  `hermes_watchdog_cert_expiry_days` and shown in Grafana.
- 🧭 **DNS checks** - `dns_checks` makes sure a name resolves, and
  optionally that the answer contains the addresses you expect.
- 🛠️ **Maintenance mode** - `hermes-ic maintenance start --minutes 45
  --reason "db migration"` holds notifications during planned work, while
  incidents are still detected and recorded. Every window has an end
  (at most a week), so a forgotten one can't silence you forever; if
  something is still broken when it ends, you get a "still ongoing"
  notification.
- ✅ **`--test-checks`** - run every configured HTTP/TCP/TLS/DNS/process
  check once and get a PASS/FAIL table, without recording anything.
  Handy while writing a config, and in deploy pipelines (exit code 1 on
  any failure).

</details>

<details>
<summary><b>2.11.0</b></summary>

- 🌐 **HTTP, TCP and process checks** - "is my site returning 200 and
  saying `ok`?", "does Postgres accept connections on 5432?", "is
  `gunicorn` running?" - checked on every poll next to CPU/memory/disk,
  triaged like any other breach, and exported to Prometheus with per-check
  up/latency gauges. Read-only: HTTP checks only ever send a GET.
- 🌊 **Incident-storm protection** - `max_notifications_per_hour` caps
  pages during a cascade (P0s exempt by default). The next notification
  that goes out says how many were held back; reports and the index still
  record everything. Every suppressed notification is counted by reason in
  `hermes_watchdog_notifications_suppressed_total`.
- ☸️ **Kubernetes DaemonSet** - [`deploy/kubernetes/`](https://github.com/Lethe044/hermes-incident-commander/tree/main/deploy/kubernetes):
  one watchdog per node, compliant with the `restricted` Pod Security
  Standard (no root, no hostPath, no API token), validated in CI against
  Kubernetes 1.27 and 1.30 schemas.
- 📅 **"This Week" in the dashboard** - incidents this week vs last week
  and clickable chips for categories that keep coming back, matching the
  `hermes-ic digest` summary.
- 🐛 Dashboard fixes: the tallest severity bar's count label was clipped,
  and the summary cards stacked vertically in some rendering engines.

</details>

<details>
<summary><b>2.10.0</b></summary>

- 🧭 **Notification routing** - send P0s to PagerDuty + Teams, disk
  incidents only to Slack, and everything else everywhere, with a few
  lines of `notification_routing` config. First matching rule wins;
  `--validate-config` catches unknown channels, impossible severities,
  rules that can never match, and rules that would silence alerts.
- 💓 **Dead-man's switch heartbeat** - `heartbeat_url` (or
  `HERMES_HEARTBEAT_URL`) pings healthchecks.io / Uptime Kuma / Better
  Stack after every completed check, so you hear about it when the
  watchdog itself stops, not just when the host breaches.
- 📦 **Container-aware metrics** - `--metrics-source cgroup` watches the
  container's own CPU/memory against its limits (cgroup v1 and v2, same
  memory accounting as `docker stats`) instead of host-wide numbers.
- 📰 **Incident digest** - `hermes-ic digest` summarizes the last N days
  against the N days before (trend, severity/category breakdown, busiest
  hour, categories that keep coming back, most recent incidents);
  `--send` posts it to your chat channels (never PagerDuty), and
  `install-watchdog.sh --with-digest-timer` schedules it weekly.
- ⌨️ **`hermes-ic` command** - one entry point:
  `hermes-ic watch | db | digest | dashboard | notify-test | version`. The
  `hermes-ic-*` scripts keep working.

</details>

<details>
<summary><b>2.9.0</b></summary>

- 📦 **`pip install hermes-incident-commander`** and **`docker run
  ghcr.io/lethe044/hermes-incident-commander`** - every GitHub Release now
  publishes to PyPI (Trusted Publishing, no stored token) and pushes a
  multi-arch (amd64/arm64) image to GitHub Container Registry. The image
  runs as a non-root user, has a real `HEALTHCHECK`, and works with a
  read-only root filesystem and all capabilities dropped. See
  [Quick Start](#quick-start).
- 🐛 **The systemd service now honors quiet hours and the flapping
  throttle.** Until now, quiet hours, flapping notification throttling and
  the "still ongoing after quiet hours" notice only applied to `--once`
  runs - the long-running mode that `install-watchdog.sh` installs silently
  ignored them. Both modes now share one incident handler.
- 🛟 **Claude being unavailable no longer takes the watchdog down.** A
  missing API key, network error or rate limit during triage used to crash
  the long-running watchdog and drop the incident. It now falls back to a
  rule-based diagnosis: the incident is still recorded, indexed and paged
  (auto-remediation is never attempted on a fallback diagnosis).
- 🔔 **P0 escalation / re-notify** - `p0_renotify_minutes` (and optional
  `p0_renotify_max`) send a reminder while a P0 stays unresolved, even
  during the watchdog's cooldown or a flapping throttle. Reminders reuse
  the original diagnosis (no extra Claude call), respect quiet hours, and
  stop the moment the breach recovers.
- 🟦 **Teams Adaptive Cards** - `TEAMS_WEBHOOK_FORMAT=adaptive` for Teams
  Workflows webhooks, which reject the classic MessageCard format.
- 📈 **More Prometheus metrics + Grafana panels** -
  `hermes_watchdog_incidents_total{severity}`,
  `hermes_watchdog_p0_escalations_open`,
  `hermes_watchdog_last_check_timestamp_seconds` (alert when the watchdog
  itself goes stale) and `hermes_watchdog_build_info`. The importable
  Grafana dashboard now has panels for these plus the flapping and
  quiet-hours gauges, and a test guarantees it never references a metric
  the exporter doesn't serve.
- 🧰 `--version` on every CLI, `--print-example-config` (the annotated
  example config ships inside the wheel), and `--metrics-host` for
  containers.

</details>

<details>
<summary><b>Earlier releases</b> (2.0.0 - 2.8.0)</summary>

- 💬 **Microsoft Teams notification channel** - `TEAMS_WEBHOOK_URL` posts a
  MessageCard, colored by severity, alongside Discord/Slack/PagerDuty/the
  generic webhook.
- 📊 **Flapping/quiet-hours Prometheus gauges** - `hermes_watchdog_flapping`
  and `hermes_watchdog_in_quiet_hours` on `/metrics`, so an existing
  Grafana/Prometheus stack can show the same suppression state the
  dashboard and reports already do.
- ⏰ **Scheduled `--prune` via the systemd installer** - `install-watchdog.sh
  --with-prune-timer` sets up a daily systemd timer that runs
  `incident_db.py --prune --yes`, so retention doesn't need a manual or
  cron-it-yourself step.
- 🗄️ **`--prune --archive DIR`** - move old report files to cold storage
  instead of deleting them outright (the SQLite/history rows are removed
  from the active index either way).
- 🧹 **`incident_db.py --prune`** - removes incidents older than
  `--older-than-days` (report file, SQLite row, and `history.jsonl` line),
  dry-run by default, `--yes` to actually delete - keeps disk usage bounded
  on long-running installs.
- ⏳ **"Still ongoing" notification after quiet hours end** - if a breach
  starts during a quiet-hours window and is still active once the window
  closes, the very next poll sends one notification noting how long it's
  been running, instead of staying silent until an unrelated later poll
  happens to notice.
- 🧩 **Configurable generic-webhook payload template** - `GENERIC_WEBHOOK_TEMPLATE`
  lets the generic webhook match any target JSON shape (Discord embeds, a
  custom internal schema, ...) via `{source}`/`{title}`/`{message}`/`{severity}`
  placeholders, with no brace-escaping needed even for deeply nested JSON.
- ⬇️ **Download CSV button in the offline dashboard** - exports exactly
  what's currently visible in the incidents table (respects an active
  search or category-chart filter), client-side, no server.
- 🔕 **Quiet hours / maintenance windows** - configure recurring daily UTC
  windows (e.g. a known nightly batch job) during which breaches are still
  detected, reported, and indexed as normal, but the outbound notification
  is suppressed. Validated by `--validate-config` too.
- 🌐 **Generic webhook notification channel** - `GENERIC_WEBHOOK_URL` posts
  a small, stable JSON body (`source`, `title`, `message`, `severity`) to
  any endpoint, for platforms without first-class support here (Opsgenie,
  Microsoft Teams via a relay, an internal tool).
- 🖱️ **Clickable category chart in the offline dashboard** - click a bar in
  "Incidents by Category" to filter the recent-incidents table to that
  category, reusing the existing search box's filtering logic.
- 📤 **`incident_db.py --stats --format csv`** - the severity/category
  breakdown as a flat CSV, easy to chart in a spreadsheet.
- 💡 **Flapping incidents now suggest a concrete threshold fix** - instead
  of just repeating "this is flapping," the report proposes a specific new
  `cpu_threshold`/`mem_threshold`/`disk_threshold` value (learned from
  `--adaptive-thresholds` baseline data when available, otherwise a
  conservative bump) - and the watchdog throttles repeat notifications for
  the same ongoing flap so you're not paged over and over for the same
  known issue.
- 📊 **`incident_db.py --stats`** - total incidents, breakdown by severity
  and category, auto-remediation rate, incidents in the last 7/30 days,
  and the busiest category, as text or `--format json`.
- 🗂️ **Category breakdown chart in the offline dashboard** - a horizontal
  bar chart of incident counts by category, next to the severity and trend
  charts.
- 🐛 **Fixed a real path-isolation bug** in `flapping.py`, `baseline.py`,
  and `incident_db.py`: their default file-path arguments were bound at
  import time, so tests (or any other caller) patching the module-level
  path constant after import were silently ignored and could write to the
  real `~/.hermes/incidents/` instead of the intended location. Paths are
  now resolved fresh on every call.
- 📈 **Trend chart in the offline dashboard** - a 14-day incidents-per-day
  line chart (still a hand-rolled SVG, no chart.js) sits next to the
  severity breakdown so "is this getting better or worse" is visible at a
  glance.
- ✅ **`--validate-config`** - checks a `watchdog_config.yaml` for typos
  (unrecognized keys), out-of-range thresholds, and invalid allow-list
  entries, prints the resolved config, and exits - without starting the
  watchdog. Complements `--dry-run`, which validates behavior against live
  metrics rather than the config file itself.
- 📤 **CSV/JSON export from `incident_db.py --search`** - `--format json`
  or `--format csv` alongside the default human-readable text, so a search
  can be piped straight into a weekly incident-review report.
- 🔎 **Search box in the offline dashboard** - filter incidents by
  severity, category, root cause, or report filename, client-side, no server.
- 🔁 **Notifier retry/backoff** - a transient network blip during a real
  incident no longer means the page silently never goes out.
- 🌀 **Flapping detection** - 3+ incidents of the same category within an
  hour get flagged in the report, the console, and the dashboard instead of
  repeating silently forever.
- 🛠️ **`scripts/install-watchdog.sh`** - one-command systemd install for
  the watchdog. Dry-run by default; safe by design. See [Standalone Mode](#standalone-mode-no-hermes-required).
- 🔍 **Local incident search** - `monitor/incident_db.py` builds a SQLite +
  full-text-search index over your incident history, auto-updated after
  every incident. No server, no new dependency.
- 📅 **Adaptive, time-of-day-aware thresholds** - `--adaptive-thresholds`
  learns a per-hour baseline so a predictable nightly batch job doesn't page
  you, while still catching real anomalies. Opt-in; can only raise the bar
  above your configured threshold, never lower it.
- ☁️ **10 incident scenarios total** - including Docker, Kubernetes, ECS,
  and Lambda, alongside the original service/disk/memory/CPU/network ones.
- 📈 **Prometheus `/metrics` + a ready-to-import Grafana dashboard JSON**,
  and a **`--dry-run` mode** to preview `--auto-remediate` before trusting it.
- 📟 **PagerDuty integration** (trigger + auto-resolve), alongside
  Discord/Slack, with zero new dependencies.
- 🛰️ **Standalone Watchdog** - monitor a real host's CPU/memory/disk and failed
  systemd units, get Claude-powered triage, and (opt-in) safe auto-remediation.
  No Hermes install needed.
- 📊 **Offline HTML Dashboard**, **CI on every push**, a written
  **[SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md)** threat model, and a living **[ROADMAP.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/ROADMAP.md)**.

</details>

Full history in [CHANGELOG.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/CHANGELOG.md) · what's coming in [ROADMAP.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/ROADMAP.md).

---

## Quick Start

Three ways to run the standalone watchdog (observe-only by default - it
never restarts or deletes anything unless you opt in with an allow-list):

```bash
# 1. From PyPI
pip install hermes-incident-commander
export ANTHROPIC_API_KEY=sk-ant-...
hermes-ic watch --once                                      # one check, then exit
hermes-ic watch --print-example-config > watchdog.yaml      # annotated config to edit
hermes-ic watch --config watchdog.yaml --validate-config
hermes-ic digest                                            # what happened this week?

# 2. With Docker (multi-arch image from GitHub Container Registry)
docker run -d --name hermes-watchdog \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v hermes-data:/home/hermes/.hermes \
  -v /:/host:ro \
  -p 127.0.0.1:9877:9877 \
  ghcr.io/lethe044/hermes-incident-commander:latest \
  --metrics-host 0.0.0.0 --metrics-port 9877 --disk-path /host

# 3. From source
git clone https://github.com/Lethe044/hermes-incident-commander
cd hermes-incident-commander && pip install -e .
python -m monitor.watchdog --once
```

No API key yet? The watchdog still runs: incidents are detected, recorded
and notified with a rule-based diagnosis instead of Claude triage.

---

## The Problem

When a production server goes down at 3 AM, an on-call engineer has to:

1. Wake up, check alerts
2. SSH in, run diagnostics manually
3. Piece together root cause from logs
4. Apply a fix - hopefully the right one
5. Verify it worked
6. Write a post-mortem nobody will read

**Mean time to resolve (MTTR) for P0 incidents averages 45–60 minutes.** Much of that is humans doing things a sufficiently capable agent could do faster and better.

Hermes Incident Commander does all of it - autonomously, in minutes, getting smarter with each incident it handles.

---

## Demo

```bash
# Install dependencies
pip install anthropic rich

# Set your API key
export ANTHROPIC_API_KEY=sk-ant-...

# Run a demo incident (disk full scenario)
python demo/demo_incident.py --scenario disk-full-logs

# Try other scenarios
python demo/demo_incident.py --scenario svc-crash-nginx
python demo/demo_incident.py --scenario cpu-runaway-process
```

**What you'll see:**
- Hermes detects the incident and classifies severity (P0/P1/P2/P3)
- Runs parallel diagnostics across CPU, memory, disk, and services
- Identifies root cause with explicit reasoning
- Applies the safest effective fix
- Verifies the fix worked
- Writes a structured post-incident report to `~/.hermes/incidents/`
- Creates a **new prevention skill** in `~/.hermes/skills/` so it handles this faster next time

<p align="center">
  <img src="https://raw.githubusercontent.com/Lethe044/hermes-incident-commander/main/docs/assets/demo-terminal-example.svg" alt="Illustrative example of demo_incident.py output" width="700">
</p>

<p align="center"><sub>Illustrative example of what a run looks like - hand-assembled from real transcript
shapes, not a captured live session (turn count, timings, and exact tool calls will vary run to run).</sub></p>

> ⚠️ The demo and the RL training environment give the model **full terminal
> access**. Only run them in a disposable sandbox/VM/container - see
> [SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md).

---

## Standalone Mode (No Hermes Required)

You don't need a Hermes Agent installation to get real value out of this
project. `monitor/watchdog.py` runs as an always-on process on any Linux host
and needs nothing but `ANTHROPIC_API_KEY`:

```bash
pip install hermes-incident-commander   # or from a checkout: pip install -e .

export ANTHROPIC_API_KEY=sk-ant-...
# optional, for real-time alerts (any subset - all can be set at once):
export DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
export TEAMS_WEBHOOK_URL=https://outlook.office.com/webhook/...
export TEAMS_WEBHOOK_FORMAT=adaptive  # only for Teams *Workflows* webhooks (default: messagecard)
export PAGERDUTY_ROUTING_KEY=...
export GENERIC_WEBHOOK_URL=...        # any endpoint that accepts a JSON POST
export GENERIC_WEBHOOK_TEMPLATE='{"text": {message}}'   # optional - match a specific target's schema

# Single check - good for testing or a cron job
python -m monitor.watchdog --once

# Preview what --auto-remediate would do, without doing it
python -m monitor.watchdog --dry-run

# Continuous monitoring (observe-only by default)
python -m monitor.watchdog --cpu-threshold 85 --interval 30

# Opt in to SAFE, allow-listed auto-remediation (see monitor/watchdog_config.example.yaml)
python -m monitor.watchdog --config monitor/watchdog_config.yaml --auto-remediate

# Also serve Prometheus-format metrics at http://127.0.0.1:9877/metrics
python -m monitor.watchdog --metrics-port 9877

# Installed from PyPI? Everything is also under one command:
#   hermes-ic watch | db | digest | dashboard | notify-test | maintenance | ack | version
# (the older hermes-ic-watchdog / hermes-ic-search / ... scripts still work)
hermes-ic version

# Weekly summary: trend vs the previous week, breakdowns, recurring categories
python -m monitor.incident_db --digest --days 7
python -m monitor.incident_db --digest --days 7 --send    # post to your chat channels

# Dead-man's switch + container-aware metrics
python -m monitor.watchdog --heartbeat-url https://hc-ping.com/your-uuid
python -m monitor.watchdog --metrics-source cgroup      # inside a container

# Learn a per-hour baseline so a predictable nightly batch job doesn't page you
python -m monitor.watchdog --adaptive-thresholds
python -m monitor.watchdog --show-baseline

# Search past incidents ("have we seen this before?") - no server, just SQLite
python -m monitor.incident_db --sync
python -m monitor.incident_db --search "nginx"
python -m monitor.incident_db --search "nginx" --format json     # or --format csv
python -m monitor.incident_db --stats                            # or --format json/csv
python -m monitor.incident_db --prune --older-than-days 90       # dry run
python -m monitor.incident_db --prune --older-than-days 90 --yes # actually remove
python -m monitor.incident_db --prune --older-than-days 90 --archive /backup/incidents --yes

# Check a config file for typos/invalid allow-list entries before using it
python -m monitor.watchdog --config monitor/watchdog_config.yaml --validate-config

# One-command systemd install (dry-run by default - see exactly what it would do)
./scripts/install-watchdog.sh
sudo ./scripts/install-watchdog.sh --yes --auto-remediate --adaptive-thresholds
sudo ./scripts/install-watchdog.sh --yes --with-prune-timer --prune-older-than-days 90
sudo ./scripts/install-watchdog.sh --yes --with-digest-timer --digest-days 7
```

Unlike the demo/training environment, the watchdog **never gives the model
shell access**. It collects real metrics with `psutil`, sends only numbers to
Claude, and any remediation is restricted to an explicit allow-list you
configure (restart *this specific* service, clean *this specific* log
directory). Full threat model in [SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md). `--dry-run` runs one
check and prints exactly what would be restarted or deleted (prefixed
`[DRY RUN]`) without doing it or notifying anyone - a safe way to validate a
new `watchdog_config.yaml` before turning `--auto-remediate` on for real.

`--adaptive-thresholds` (`monitor/baseline.py`) learns a running mean/stddev
per hour-of-day from the watchdog's own polls. It can only ever **raise**
the effective threshold above what you configured - never lower it - and is
capped at 1.5x your static threshold, so a real ongoing incident can't
slowly train the watchdog into ignoring itself. It's off by default; nothing
changes unless you opt in.

`monitor/notifier.py` fans an alert out to every channel you've configured -
Discord, Slack, Microsoft Teams, a generic webhook, and/or PagerDuty (via
the Events API v2) - so it's safe to set all of them; nothing extra fires
for channels you leave unconfigured. When PagerDuty is configured, the
watchdog also tracks which breach types have an open incident and calls
PagerDuty's resolve endpoint automatically once things recover, instead of
leaving pages open forever. Delivery to any channel now retries transient
failures (timeouts, connection drops, HTTP 429/5xx) with exponential
backoff, so a brief network blip during a real incident doesn't mean the
page silently never arrives.

If the same category of incident fires 3+ times within an hour,
`monitor/flapping.py` flags it - a "⚠️ FLAPPING DETECTED" banner at the top
of the report, a console warning, and a badge in the dashboard - since
that's usually either a root cause that isn't actually fixed, or a
threshold tuned too tight for normal load. For cpu/mem/disk, the banner
also proposes a concrete new threshold (`suggest_threshold()` - a learned
`--adaptive-thresholds` baseline value when trusted data exists, otherwise
a conservative bump) instead of just repeating the warning forever. Once a
category has crossed the flapping threshold and been alerted on once, the
watchdog throttles further Discord/Slack/PagerDuty/webhook notifications
for that same ongoing flap - the report and `history.jsonl` still record
every occurrence, only the repeat page is suppressed.

The same suppression applies during a configured **quiet hours** window -
a recurring daily UTC time range (e.g. a known nightly batch job) set via
`quiet_hours` in the config:

```yaml
quiet_hours:
  - start: "02:00"
    end: "03:00"          # daily, every day
  - start: "23:00"
    end: "05:00"
    days: [sat, sun]       # only Saturday and Sunday nights
```

Breaches inside a quiet-hours window are still detected, written to the
report, and indexed as normal - only the outbound notification is
suppressed, which is different from `--dry-run` (which also skips
auto-remediation and PagerDuty bookkeeping entirely). If a breach is still
active once the window closes, the next poll sends one notification
noting how long it's been running - "silent during quiet hours" doesn't
mean "silent forever" if the problem outlasts the maintenance window.
Since 2.9.0 this works identically in `--once` (cron) runs and in the
long-running mode the systemd installer sets up.

For P0s specifically, a single page can be easy to miss. Set
`p0_renotify_minutes` to have the watchdog send a reminder while a P0 is
still breaching:

```yaml
p0_renotify_minutes: 30   # remind every 30 min while the P0 is unresolved (0 = off, the default)
p0_renotify_max: 3        # optional cap on reminders per incident (0 = no cap)
```

Reminders go to the same channels with the same PagerDuty `dedup_key`,
reuse the original diagnosis (no extra Claude call or cost), are held
during quiet hours, and stop the moment the breach recovers. They also
fire during the watchdog's `cooldown_minutes` and while repeat pages are
throttled as flapping - exactly the situations where a still-burning P0
would otherwise go quiet.

If Claude triage fails (no `ANTHROPIC_API_KEY`, a network error, a rate
limit), the watchdog doesn't crash: it writes the incident with a
rule-based diagnosis (a failed watched service is P1, a resource threshold
is P2), notifies as usual, and never runs auto-remediation on it.

By default every alert goes to every channel you've configured. To be
more selective, add `notification_routing` - rules checked top to bottom,
first match wins, and anything that matches no rule still goes everywhere
(so a gap in your rules can never silently drop an alert):

```yaml
notification_routing:
  - severities: [P0]
    channels: [pagerduty, teams]      # pages go to the on-call tools
  - categories: [disk]
    channels: [slack]                 # disk noise stays in Slack
  - severities: [P3]
    channels: []                      # P3s: report + index only, no notification
```

Channels are `discord`, `slack`, `teams`, `pagerduty` and `generic`.
Routing applies to P0 reminders too. `--validate-config` flags unknown
channels or severities, categories the watchdog never produces, rules
that can never match because a catch-all rule above them already does,
and rules that route to no channels.

CPU, memory and disk aren't the only things that break. The watchdog can
also check what your users actually hit, on every poll:

```yaml
http_checks:
  - name: shop
    url: https://shop.example.com/health
    expect_status: 200            # default: any 2xx/3xx
    contains: '"status":"ok"'     # optional: must appear in the response
    timeout_seconds: 5            # default 5, max 60
tcp_checks:
  - name: postgres
    host: 127.0.0.1
    port: 5432
watched_processes: [gunicorn, redis-server]   # for hosts/containers without systemd
tls_checks:
  - name: shop-cert
    host: shop.example.com        # port 443 by default
    warn_days: 21                 # fail 21 days before expiry (default 14)
dns_checks:
  - hostname: shop.example.com
    expect: [203.0.113.10]        # optional: these addresses must be in the answer
```

Try them before you rely on them - `--test-checks` runs everything once
and prints a table, without recording an incident or sending anything:

```bash
$ hermes-ic watch --config watchdog.yaml --test-checks
PASS  http    shop            84 ms  HTTP 200
PASS  tcp     postgres         1 ms  connected
FAIL  tls     shop-cert       41 ms  certificate expires in 9 day(s) (2026-12-16), warn_days=21
PASS  dns     shop-dns         3 ms  resolves to 203.0.113.10
PASS  process gunicorn               running

4/5 check(s) passed.
```

A failing HTTP/TCP/DNS check is an `endpoint` breach (category `network`),
an invalid or expiring certificate a `certificate` breach (also
`network`, usually P2), and a missing process a `process` breach
(category `service`). They go through
the same pipeline as everything else - consecutive-breach requirement,
Claude triage (which sees exactly which checks failed and why), reports,
routing, quiet hours, P0 reminders - and `/metrics` exposes
`hermes_watchdog_check_up{name,type}` and
`hermes_watchdog_check_latency_seconds{name,type}` per check. Checks run in
parallel so a few slow endpoints can't stretch a poll by the sum of their
timeouts. They're read-only: an HTTP check only ever sends a `GET`, a TCP
check only opens and closes a connection.

When something big breaks, everything breaks at once. Set
`max_notifications_per_hour` to cap how many notifications go out in any
rolling hour; severities in `rate_limit_exempt_severities` (default `[P0]`)
always go out. The next notification that does go out says how many were
held back and since when, and every incident is still in the reports, the
index and the dashboard. `hermes_watchdog_notifications_suppressed_total{reason}`
counts every held-back notification by why: `flapping`, `quiet_hours`,
`routing` or `rate_limit`.

Disks rarely fill up all at once. Watch every filesystem that matters,
and get warned while there's still time:

```yaml
extra_disk_paths:
  - /var                      # uses disk_threshold
  - path: /data
    threshold: 80
disk_forecast_hours: 24       # warn if any of them will be full within 24h
disk_forecast_window_hours: 6 # ...based on the trend over the last 6h of polls
```

The forecast fits a straight line through the recent samples of each
filesystem and extrapolates it to 100%. It says nothing until it has at
least five samples covering a quarter of the window and usage is actually
growing, so a flat, shrinking or one-off-spiky disk never triggers it.
The prediction goes into Claude's triage prompt and the report ("/var
88.0%, full in ~7.5h at the current rate") and to `/metrics` as
`hermes_watchdog_disk_full_in_hours{path}`.

When something you were paged for goes back to normal, the watchdog
resolves the PagerDuty incident and logs the recovery with how long it
lasted. Set `notify_on_recovery: true` to also get a "✅ RECOVERED - disk:
back to normal after 23 min" message (routed like other alerts, never sent
to PagerDuty, held during quiet hours and maintenance). The digest uses
the same log for "Recovered: 4 - median time to recover 12 min, longest
41 min (disk)".

Seen the page and working on it? Acknowledge it so the P0 reminders stop:

```bash
$ hermes-ic ack
hermes-ic-disk               disk               since 2026-12-07T23:45  not acknowledged, P0 reminders sent: 2
$ hermes-ic ack disk --note "rotating /var/log/app"
Acknowledged hermes-ic-disk - no more P0 reminders for it. PagerDuty incident acknowledged.
```

You can name an incident by its dedup key, breach key (`disk`) or category
(`memory`); the acknowledgement is cleared automatically when it recovers.
Add `runbooks` to put the right link in front of whoever gets paged:

```yaml
runbooks:
  disk: https://wiki.example.com/runbooks/disk-full
  default: https://wiki.example.com/runbooks/on-call
```

For planned work, use a maintenance window instead of editing
`quiet_hours`:

```bash
sudo hermes-ic maintenance start --minutes 45 --reason "db migration"
sudo hermes-ic maintenance extend --minutes 15     # running long
sudo hermes-ic maintenance status                  # exit 0 if active, 3 if not
sudo hermes-ic maintenance end                     # done early
```

While a window is active, incidents are detected, triaged, reported and
indexed as usual; only notifications and P0 reminders are held (counted as
`reason="maintenance"`, and `hermes_watchdog_in_maintenance`, `hermes_watchdog_disk_usage_percent{path}`,
`hermes_watchdog_disk_full_in_hours{path}`, `hermes_watchdog_recoveries_total` is 1). Every
window has an end time, at most a week out, so a forgotten window can't
silence the watchdog indefinitely - and if a category is still breaching
when it ends, you get one "still ongoing" notification, just like after
quiet hours. Run it as the same user as the watchdog (`sudo` for the
systemd service, `docker exec <container> hermes-ic maintenance ...` for
Docker).

Monitoring needs monitoring: if the watchdog process dies, nothing pages
you. Point `heartbeat_url` (or `HERMES_HEARTBEAT_URL`, or
`--heartbeat-url`) at a [healthchecks.io](https://healthchecks.io), Uptime
Kuma "push" or Better Stack heartbeat URL and the watchdog sends a plain
`GET` after every completed check (at most once per
`heartbeat_interval_seconds`, default 300). When the pings stop, that
service alerts you. The ping carries no data about your host.

`--digest` (or `hermes-ic digest`) answers "how was this week?": incidents
in the last `--days` days and the change from the period before, the
severity and category breakdown, how many were auto-remediated, the
busiest hour of day, categories that came back 3+ times (worth a real fix
or a threshold review), and the most recent incidents. `--format markdown`
for a wiki page, `--format json` for a script, and `--send` to post the
plain-text version to Discord/Slack/Teams/the generic webhook - never to
PagerDuty, since a digest is a report, not an incident.

Every incident is also indexed by `monitor/incident_db.py` (SQLite, with a
full-text search index when your Python's SQLite has FTS5 - falling back to
a plain `LIKE` scan otherwise) so "have we seen this before?" works without
a full Hermes install. `write_incident()` keeps it in sync automatically;
`--sync`/`--search` are there for manual use or a cron job, `--format
json`/`--format csv` let you pipe a search straight into another tool or a
weekly incident-review report instead of only reading it on screen,
`--stats` (also `--format json`/`--format csv`) prints a quick summary
(totals, by severity/category, auto-remediation rate, last 7/30 days,
busiest category), and `--prune --older-than-days N` (dry-run unless
`--yes`) removes old incidents - their report file, SQLite row, and
`history.jsonl` line - so a long-running install doesn't grow `INCIDENT_DIR`
forever.

Before trusting a new `watchdog_config.yaml`, run `--validate-config`: it
flags unrecognized keys (a likely typo), thresholds outside 0-100,
negative intervals, malformed `quiet_hours` windows, and allow-list entries
that don't actually match anything (like a `restart_services` entry for a
service that isn't in `watched_services`) - then prints the fully resolved
config and exits, without starting the watchdog.

Want it running on boot without setting up the systemd unit by hand?
[`scripts/install-watchdog.sh`](scripts/install-watchdog.sh) does that in
one command - dry-run by default, and it writes your API key/secrets to a
root-only file rather than into the unit file itself. Add
`--with-prune-timer` to also install a daily systemd timer that runs
`incident_db.py --prune --yes` (`--prune-older-than-days` to change the
threshold, default 90), so retention doesn't need a manual/cron-it-yourself
step. `--uninstall --yes` removes everything this installed, watchdog
service and prune timer alike.

Once you have some incident history, generate a dashboard:

```bash
python -m monitor.dashboard --open
```

This writes a single, self-contained HTML file (no server, no external
requests) with a "This Week" summary (this week vs last week, and
clickable chips for categories that keep coming back), incident counts by
severity and category (click a
category bar to filter the table below to it), a 14-day incidents-per-day
trend, auto-remediation rate, and a searchable recent-incidents table with
a "Download CSV" button that exports exactly what's currently visible
(respects an active search or category filter), client-side, no server
round-trip.

<p align="center">
  <img src="https://raw.githubusercontent.com/Lethe044/hermes-incident-commander/main/docs/assets/dashboard-screenshot.png" alt="Hermes Incident Commander dashboard, rendered from monitor/dashboard.py with sample data, including the incidents-per-day trend chart" width="700">
</p>

<p align="center"><sub>Real output of <code>monitor/dashboard.py</code> - rendered from sample incident history (including the "This Week" panel, the category breakdown, 14-day trend chart, search box with CSV export, and a flapping badge), not a mockup.</sub></p>

If you already run Prometheus and Grafana, you can scrape the watchdog
directly instead of (or alongside) the dashboard - `--metrics-port` starts a
tiny, dependency-free `/metrics` endpoint (`monitor/prometheus_exporter.py`)
exposing `hermes_watchdog_cpu_percent`, `hermes_watchdog_mem_percent`,
`hermes_watchdog_disk_percent`, `hermes_watchdog_failed_services_count`,
a `hermes_watchdog_breach{metric="..."}` gauge per tracked metric, and
`hermes_watchdog_flapping`/`hermes_watchdog_in_quiet_hours` reflecting the
current incident's suppression state, `hermes_watchdog_incidents_total{severity="..."}`,
`hermes_watchdog_p0_escalations_open`, `hermes_watchdog_build_info{version="..."}`,
`hermes_watchdog_notifications_suppressed_total{reason="..."}`, per-check
`hermes_watchdog_check_up`/`hermes_watchdog_check_latency_seconds`,
`hermes_watchdog_missing_processes_count`, `hermes_watchdog_cert_expiry_days{name}`,
`hermes_watchdog_in_maintenance`
and `hermes_watchdog_last_check_timestamp_seconds` - alert on
`time() - hermes_watchdog_last_check_timestamp_seconds > 600` to find out
when the watchdog itself has stopped. It binds to `127.0.0.1` by default
(`--metrics-host` changes that, for containers) and is read-only - it
cannot be used to control the watchdog. Import
[`docs/assets/grafana-dashboard.json`](https://github.com/Lethe044/hermes-incident-commander/blob/main/docs/assets/grafana-dashboard.json)
into Grafana to get CPU/memory/disk gauges, a breach timeline, flapping /
quiet-hours / open-P0 / watchdog-staleness stats, incidents per hour by
severity, an up/down timeline and latency graph for every endpoint check,
suppressed notifications by reason, TLS certificate days left,
maintenance status, every extra filesystem, the disk-full forecast and
recoveries, without building panels by hand.

### Docker

The image (`ghcr.io/lethe044/hermes-incident-commander`, or `docker build
.` from a checkout) runs `hermes-ic-watchdog` as an unprivileged user with
`/metrics` on port 9877 and a `HEALTHCHECK` that fails if the poll loop
stops. [`docker-compose.example.yml`](https://github.com/Lethe044/hermes-incident-commander/blob/main/docker-compose.example.yml)
is a hardened starting point (read-only root filesystem, all capabilities
dropped, `no-new-privileges`, port published on localhost only).

What a container can and can't see:

- **CPU and memory** come from `/proc`, which reports host-wide numbers -
  or, with `--metrics-source cgroup`, from the container's own cgroup
  (v1 or v2): usage against its `--cpus`/`--memory` limits, with the same
  memory accounting as `docker stats`. Use that when the watchdog should
  watch one container rather than the whole host.
- **Disk** needs the host filesystem mounted read-only (`-v /:/host:ro`)
  and `--disk-path /host`; otherwise you're measuring the container's own
  overlay filesystem.
- **systemd services** can't be watched or restarted from inside a
  container - use the systemd installer for that. Leave
  `watched_services`/`restart_services` empty in a container config.
- Never mount `/var/run/docker.sock` into it. Nothing here needs it, and
  it would turn a read-only monitor into something that can control the
  host (see SAFETY.md).

### Kubernetes

[`deploy/kubernetes/hermes-watchdog.yaml`](https://github.com/Lethe044/hermes-incident-commander/blob/main/deploy/kubernetes/hermes-watchdog.yaml)
runs one observe-only watchdog per node as a DaemonSet, configured through
a ConfigMap, with secrets from an optional `hermes-watchdog-env` Secret:

```bash
kubectl apply -f deploy/kubernetes/hermes-watchdog.yaml
kubectl -n hermes-incident-commander create secret generic hermes-watchdog-env --from-env-file=.env
```

Its namespace enforces the `restricted` Pod Security Standard and the pod
complies: non-root, read-only root filesystem, all capabilities dropped,
no `hostPath`, no service-account token. It watches node-wide CPU/memory,
the node's container storage, and any HTTP/TCP checks you add - including
in-cluster Services. Details in
[`deploy/kubernetes/README.md`](https://github.com/Lethe044/hermes-incident-commander/blob/main/deploy/kubernetes/README.md).

---

## How It Uses Every Hermes Feature

This project was designed to push every capability of Hermes Agent:

| Hermes Feature | How It's Used |
|---|---|
| **Persistent Memory** | Builds a system topology map over time. Learns which services fail together, time-of-day patterns, and which remediations work on YOUR infrastructure. |
| **Skill Auto-Creation** | After every novel incident, writes a new `SKILL.md` prevention playbook. Hermes gets measurably better at your stack over weeks. |
| **Cron Scheduler** | Every 5 min: critical health check. Every hour: full audit. Daily 08:00: morning briefing to Telegram. |
| **Gateway (Telegram/Discord/PagerDuty)** | Real-time P0 alerts, resolution notices, and daily briefings delivered to your phone or on-call rotation. |
| **Subagent Spawning** | For multi-service environments, spawns parallel subagents to investigate nginx, database, and application layers simultaneously. |
| **Session Search (FTS5)** | "Have we seen this error before?" - searches past incidents for matching patterns. |
| **execute_code** | Collapses multi-step diagnostic pipelines into single inference turns, dramatically reducing latency. |
| **MCP Integration** | Connects to cloud provider APIs (AWS/GCP/Azure MCP servers) for auto-scaling and cloud-native remediation. |

---

## Architecture

```mermaid
flowchart TD
    ALERT([🚨 Incident Alert]) --> DETECT

    DETECT["🔍 DETECT<br/>Gather system vitals<br/>CPU • Memory • Disk • Services"]
    TRIAGE["⚖️ TRIAGE<br/>Classify severity<br/>P0 · P1 · P2 · P3"]
    DIAGNOSE["🔬 DIAGNOSE<br/>Root cause analysis<br/>Logs · Processes · Stack traces"]
    REMEDIATE["🔧 REMEDIATE<br/>Apply safest fix<br/>Tier 1 → 2 → 3"]
    VERIFY["✅ VERIFY<br/>Confirm resolution<br/>Before vs after metrics"]

    DETECT --> TRIAGE --> DIAGNOSE --> REMEDIATE --> VERIFY

    CRON["⏱️ CRON<br/>Every 5 min: health check<br/>Every hour: full audit<br/>Daily 08:00: briefing"]
    CRON -->|triggers| DETECT

    LEARN["🧠 LEARN<br/>Write post-incident report<br/>Create prevention SKILL.md<br/>Update MEMORY.md<br/>Search past incidents (FTS5)"]
    VERIFY --> LEARN

    GATEWAY["📲 GATEWAY<br/>Telegram · Discord · Slack"]
    TRIAGE -->|"🚨 P0/P1 alert"| GATEWAY
    VERIFY -->|"✅ resolved"| GATEWAY
    CRON -->|"📋 daily briefing"| GATEWAY

    style DETECT fill:#1e3a5f,color:#fff
    style TRIAGE fill:#7b2d00,color:#fff
    style DIAGNOSE fill:#1e3a5f,color:#fff
    style REMEDIATE fill:#1a4731,color:#fff
    style VERIFY fill:#1a4731,color:#fff
    style LEARN fill:#3d2068,color:#fff
    style CRON fill:#2d2d2d,color:#fff
    style GATEWAY fill:#2d2d2d,color:#fff
    style ALERT fill:#7b2d00,color:#fff
```

---

## Project Structure

```mermaid
graph LR
    ROOT["📁 hermes-incident-commander"]

    ROOT --> SKILLS["📁 skills/"]
    ROOT --> ENVS["📁 environments/"]
    ROOT --> DEMO["📁 demo/"]
    ROOT --> MON["📁 monitor/"]
    ROOT --> SCRIPTS["📁 scripts/"]
    ROOT --> TESTS["📁 tests/"]
    ROOT --> DOCS["📁 docs/"]
    ROOT --> CI["📁 .github/workflows/"]
    ROOT --> REQ["📄 requirements.txt · pyproject.toml"]
    ROOT --> DOCKER["🐳 Dockerfile · docker-compose.example.yml"]
    ROOT --> DEPLOY["☸️ deploy/kubernetes/<br/>← restricted-PSS DaemonSet"]

    SKILLS --> SKILL_MD["📄 incident-commander/SKILL.md<br/>← install into ~/.hermes/skills/"]

    ENVS --> ENV_PY["🐍 incident_env.py<br/>← Atropos RL environment, 10 scenarios"]
    ENVS --> ENV_CFG["⚙️ incident_config.yaml<br/>← training configuration"]

    DEMO --> DEMO_PY["🐍 demo_incident.py<br/>← standalone sandboxed demo"]

    MON --> WATCHDOG["🐍 watchdog.py<br/>← real-host monitor, no Hermes needed"]
    MON --> NOTIFY["🐍 notifier.py<br/>← Discord / Slack / Teams / PagerDuty / webhook, with retry"]
    MON --> DASH["🐍 dashboard.py<br/>← offline HTML dashboard + search"]
    MON --> PROM["🐍 prometheus_exporter.py<br/>← optional /metrics endpoint"]
    MON --> IDB["🐍 incident_db.py<br/>← SQLite search, stats, digest, prune"]
    MON --> BASE["🐍 baseline.py<br/>← time-of-day-aware thresholds"]
    MON --> FLAP["🐍 flapping.py<br/>← repeated-incident detection"]
    MON --> CLI["🐍 cli.py<br/>← the hermes-ic command"]
    MON --> CHECKS["🐍 checks.py<br/>← HTTP / TCP / TLS / DNS / process checks"]
    MON --> MAINT["🐍 maintenance.py<br/>← on-demand maintenance windows"]
    MON --> FCAST["🐍 forecast.py<br/>← disk-full forecast"]

    SCRIPTS --> INSTALL["🔧 install-watchdog.sh<br/>← one-command systemd install, dry-run by default"]

    TESTS --> TEST_PY["🐍 test_incident_env.py + test_monitor.py<br/>← 433 pytest cases"]

    DOCS --> SETUP["📄 SETUP.md"]
    DOCS --> WRITEUP["📄 WRITEUP.md"]
    DOCS --> ASSETS["🖼️ assets/<br/>← dashboard screenshot, demo mockup, Grafana JSON"]

    CI --> CIWORKFLOW["⚙️ ci.yml<br/>← tests, smoke test, wheel build on every push"]
    CI --> PUBWORKFLOW["⚙️ publish.yml<br/>← PyPI release (Trusted Publishing)"]
    CI --> DOCKERWORKFLOW["⚙️ docker.yml<br/>← image smoke test + GHCR release"]

    style ROOT fill:#1e3a5f,color:#fff
    style SKILL_MD fill:#1a4731,color:#fff
    style ENV_PY fill:#3d2068,color:#fff
    style DEMO_PY fill:#7b2d00,color:#fff
    style TEST_PY fill:#2d2d2d,color:#fff
    style WATCHDOG fill:#1a4731,color:#fff
    style NOTIFY fill:#1a4731,color:#fff
    style DASH fill:#1a4731,color:#fff
    style PROM fill:#1a4731,color:#fff
    style IDB fill:#1a4731,color:#fff
    style BASE fill:#1a4731,color:#fff
    style FLAP fill:#1a4731,color:#fff
    style CLI fill:#1a4731,color:#fff
    style CHECKS fill:#1a4731,color:#fff
    style MAINT fill:#1a4731,color:#fff
    style FCAST fill:#1a4731,color:#fff
    style DEPLOY fill:#1e3a5f,color:#fff
    style INSTALL fill:#7b2d00,color:#fff
    style CIWORKFLOW fill:#2d2d2d,color:#fff
    style PUBWORKFLOW fill:#2d2d2d,color:#fff
    style DOCKERWORKFLOW fill:#2d2d2d,color:#fff
    style DOCKER fill:#1e3a5f,color:#fff
```

---

## Installation (Full Hermes Setup)

### 1. Install Hermes Agent

```bash
curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash
```

### 2. Configure Hermes

```bash
hermes setup        # Interactive setup wizard
hermes model        # Choose your model (Nous Portal recommended)
hermes gateway setup  # Connect Telegram/Discord for alerts
```

### 3. Install the Incident Commander Skill

```bash
# Copy the skill to Hermes's skills directory
cp -r skills/incident-commander ~/.hermes/skills/

# Verify it's loaded
hermes
> /skills
```

### 4. Set Up Monitoring Cron Jobs

In your Hermes conversation:
```
Set up incident monitoring: run a health check every 5 minutes and alert me
on Telegram if anything is P0 or P1. Send me a daily briefing at 08:00.
```

Hermes will install the cron jobs automatically.

### 5. Run the RL Training Environment (Optional)

```bash
# Install Atropos
pip install atroposlib

# Generate SFT training data
python environments/incident_env.py process --config environments/incident_config.yaml

# Full RL training (requires VLLM)
python environments/incident_env.py serve --config environments/incident_config.yaml
```

---

## Reward Function (for RL Training)

The training environment uses a multi-component reward that captures real SRE quality:

```mermaid
pie title Reward Components
    "Resolution - Did the incident get fixed?" : 50
    "RCA Quality - Root cause explained?" : 15
    "Report Quality - Post-mortem written?" : 15
    "Skill Created - Prevention skill added?" : 10
    "Response Speed - Fast MTTR?" : 5
    "Tool Efficiency - Minimal tool calls?" : 5
```

---

## Incident Scenarios (Training Scenarios)

| ID | Severity | Category | Description |
|---|---|---|---|
| `svc-crash-nginx` | P0 | service | nginx crashed, website unreachable |
| `disk-full-logs` | P1 | disk | 95% disk usage from exploded log files |
| `memory-leak-process` | P1 | memory | Mystery process eating 150MB+ |
| `docker-container-crash` | P1 | docker | Container stuck in a restart/crash loop |
| `k8s-pod-crashloop` | P1 | kubernetes | Pod stuck in CrashLoopBackOff |
| `ecs-task-crashloop` | P1 | ecs | ECS task stuck in a deploy/rollback loop |
| `network-unreachable` | P1 | network | Upstream dependency unreachable, timeouts spiking |
| `cpu-runaway-process` | P2 | cpu | 95% CPU from runaway computation |
| `failed-systemd-unit` | P2 | service | Custom worker service in failed state |
| `lambda-timeout-spike` | P2 | lambda | Lambda function timing out on cold starts |

---

## Running Tests

```bash
# Install test dependencies
pip install pytest pytest-asyncio psutil

# Fast sanity check, no dependencies beyond the stdlib + pyyaml
python environments/incident_env.py --smoke-test

# Run full test suite (433 tests: scenarios, reward function, skill file,
# demo script, notifier incl. Teams MessageCard/Adaptive Card + PagerDuty +
# retry/backoff + generic webhook w/ custom templates, watchdog dry-run/
# resolve wiring/--validate-config/notification throttling/quiet hours +
# still-ongoing notice in both --once and long-running mode, P0
# escalation reminders, triage-failure fallback, notification routing,
# heartbeat, cgroup v1/v2 metrics, incident digest, the hermes-ic command,
# HTTP/TCP/process checks against a real local server, notification rate
# limiting, the dashboard's week panel (incl. a Node.js click test), the
# Kubernetes manifest's Pod Security settings, TLS checks against a real
# local TLS server, DNS checks, --test-checks, maintenance windows, the
# disk-full forecast, extra filesystems, recovery tracking, hermes-ic ack,
# runbooks,
# Prometheus exporter incl.
# counters/staleness/Grafana-dashboard consistency, incident
# search + stats + prune/archive (SQLite/FTS + CSV/JSON export), adaptive
# baseline, flapping detection + threshold suggestion, dashboard incl.
# search box + trend + clickable category charts + CSV download)
pytest tests/ -v

# Run specific test classes
pytest tests/test_incident_env.py::TestScenarioDefinitions -v
pytest tests/test_incident_env.py::TestRewardFunction -v
pytest tests/test_monitor.py::TestSafeRemediation -v
```

CI runs both of the above automatically on every push and PR across Python
3.10, 3.11, and 3.12, builds the wheel and runs every console script from a
clean virtualenv, and builds + smoke-tests the Docker image (including its
`HEALTHCHECK`) - see the badges at the top of this README or
[`.github/workflows/`](https://github.com/Lethe044/hermes-incident-commander/tree/main/.github/workflows).

---

## Why This Project Is Worth Using

1. **Real problem, real impact.** P0 incidents cost companies thousands of dollars per minute. Shaving 30 minutes off MTTR with an autonomous agent is immediately valuable.

2. **Uses every Hermes capability.** Memory, skills, cron, gateway, subagents, session search, execute_code - all integrated into a coherent, meaningful workflow.

3. **Self-improving.** The longer Hermes runs, the better it gets at your specific infrastructure. This is Hermes's core promise - "the agent that grows with you" - demonstrated concretely.

4. **Closes the training loop.** The Atropos RL environment means this isn't just a demo - it's a path to training models that are genuinely better at agentic SRE tasks.

5. **Works standalone, today, on a real host.** `monitor/watchdog.py` doesn't need Hermes at all - just `ANTHROPIC_API_KEY` - and is built with an explicit, documented safety model instead of giving an LLM raw shell access to your production box.

6. **Ships with working code and CI.** The demo runs standalone, 220 tests pass, GitHub Actions verifies every push, and the skill file installs in one command.

---

## Star History

<a href="https://star-history.com/#Lethe044/hermes-incident-commander&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Lethe044/hermes-incident-commander&type=Date&theme=dark" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Lethe044/hermes-incident-commander&type=Date" />
  </picture>
</a>

## Contributing

New incident scenarios, notifier integrations, and dashboard improvements are
welcome - see [CONTRIBUTING.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/CONTRIBUTING.md) for how to get set up and
what a good PR looks like, and [ROADMAP.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/ROADMAP.md) if you want ideas.
This project is meant to keep growing - if you use it and hit a rough edge,
please open an issue even if you don't have time to fix it yourself.

## Safety

Please read [SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md) before pointing anything in this repo at
a machine you care about - demo mode and the watchdog have very different
risk profiles.

## License

MIT - see [LICENSE](https://github.com/Lethe044/hermes-incident-commander/blob/main/LICENSE).

---

*Built with [Hermes Agent](https://hermes-agent.nousresearch.com) - the agent that grows with you.*
