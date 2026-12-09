# Configuration reference

The watchdog reads a YAML file passed with `--config`. Every key is
optional; anything you leave out uses the default below. Get an annotated
starting point with:

```bash
hermes-ic watch --print-example-config > watchdog.yaml
hermes-ic watch --config watchdog.yaml --validate-config
```

`--validate-config` reports unknown keys (usually typos), out-of-range
values, malformed windows and rules, allow-list entries that can never
match, and settings that can't work together - then prints the fully
resolved config.

## Thresholds and polling

| Key | Default | Description |
| --- | --- | --- |
| `cpu_threshold` | `90.0` | CPU usage percent that counts as a breach |
| `mem_threshold` | `90.0` | Memory usage percent that counts as a breach |
| `disk_threshold` | `90.0` | Usage percent for `disk_path`, and the default for `extra_disk_paths` |
| `disk_path` | `/` | Primary filesystem to watch |
| `extra_disk_paths` | `[]` | More filesystems: `/var` or `{path: /data, threshold: 80}` |
| `disk_forecast_hours` | `0` | Raise a `disk_forecast` breach when a filesystem is predicted to be full within this many hours (0 = off) |
| `disk_forecast_window_hours` | `6` | How much recent history the forecast fits its trend to |
| `adaptive_thresholds` | `false` | Learn a per-hour-of-day baseline that can only raise thresholds (max 1.5x) |
| `metrics_source` | `host` | `host` for host-wide CPU/memory, `cgroup` for the container's own usage against its limits |
| `cgroup_root` | `/sys/fs/cgroup` | Where to read cgroup files when `metrics_source: cgroup` |
| `poll_interval_seconds` | `60` | Seconds between checks in the long-running mode |
| `consecutive_breaches_required` | `3` | Polls in a row a breach must last before it becomes an incident (long-running mode) |
| `cooldown_minutes` | `15` | After an incident, minutes before the same breach can trigger another one |

## What to check

| Key | Default | Description |
| --- | --- | --- |
| `watched_services` | `[]` | systemd units that must not be in the `failed` state |
| `watched_processes` | `[]` | Process names that must be running (name or argv[0] basename) |
| `http_checks` | `[]` | `{url, name?, expect_status?, contains?, timeout_seconds?, follow_redirects?}` |
| `tcp_checks` | `[]` | `{host, port, name?, timeout_seconds?}` |
| `tls_checks` | `[]` | `{host, port? (443), name?, warn_days? (14), server_name?, ca_file?, timeout_seconds?}` |
| `dns_checks` | `[]` | `{hostname, expect?, name?}` |

See [What it monitors](monitoring.md) for how each one behaves.

## Diagnosis and remediation

| Key | Default | Description |
| --- | --- | --- |
| `model` | `claude-sonnet-4-20250514` | Claude model used for triage |
| `auto_remediate` | `false` | Allow fixes from the allow-list below (also `--auto-remediate`) |
| `remediation_allowlist` | see below | `restart_services`, `clean_log_dirs`, `max_log_age_days` |
| `runbooks` | `{}` | Category (or `default`) to a runbook URL or short instruction |

`remediation_allowlist` defaults to
`{restart_services: [], clean_log_dirs: [], max_log_age_days: 14}` - in
other words, nothing is allowed. See [Safe auto-remediation](remediation.md).

## Notifications

Channel credentials come from environment variables (below), never from the
config file. These keys control *when* and *where* notifications go:

| Key | Default | Description |
| --- | --- | --- |
| `notification_routing` | `[]` | Rules `{severities?, categories?, channels}`; first match wins, no match = every channel |
| `quiet_hours` | `[]` | Daily UTC windows `{start, end, days?}` during which notifications are held |
| `max_notifications_per_hour` | `0` | Rolling-hour cap on notifications (0 = unlimited) |
| `rate_limit_exempt_severities` | `[P0]` | Severities that always go out regardless of the cap |
| `p0_renotify_minutes` | `0` | Remind about a still-breaching P0 every N minutes (0 = off) |
| `p0_renotify_max` | `0` | Maximum reminders per P0 incident (0 = no cap) |
| `notify_on_recovery` | `false` | Send a "back to normal after N min" message when an incident recovers |
| `heartbeat_url` | `""` | Dead-man's switch URL, pinged after every completed check |
| `heartbeat_interval_seconds` | `300` | Minimum seconds between heartbeat pings |

See [Alerts & notifications](alerting.md) for details and examples.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `ANTHROPIC_API_KEY` | Claude triage. Without it, incidents get a rule-based diagnosis |
| `DISCORD_WEBHOOK_URL` | Discord channel webhook |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook |
| `TEAMS_WEBHOOK_URL` | Microsoft Teams webhook |
| `TEAMS_WEBHOOK_FORMAT` | `messagecard` (default) or `adaptive` for Teams Workflows webhooks |
| `PAGERDUTY_ROUTING_KEY` | PagerDuty Events API v2 routing key |
| `GENERIC_WEBHOOK_URL` | Any endpoint that accepts a JSON POST |
| `GENERIC_WEBHOOK_TEMPLATE` | JSON template for the generic webhook, e.g. `{"text": {message}}` |
| `HERMES_HEARTBEAT_URL` | Heartbeat URL when `heartbeat_url` is not set in the config |

`.env.example` in the repository lists them all; `install-watchdog.sh`
copies whichever are set into its root-only EnvironmentFile.

## State files

Everything the watchdog remembers lives in `~/.hermes/incidents/` of the
user it runs as: reports (`*.md`), `history.jsonl`, the SQLite index
(`incidents.db`), and small JSON files for open incidents, acknowledgements,
recoveries, flapping counts, the disk-forecast history, the notification
rate limit, maintenance windows and the learned baseline
(`baseline.json`). Deleting the directory resets all of it.
