# Alerts and notifications

When a breach becomes an incident, the watchdog asks Claude for a diagnosis,
writes a report, and decides who to tell. This page covers each step.

```mermaid
flowchart LR
    B[Breach confirmed] --> T{Claude triage}
    T -->|ok| D[Diagnosis: severity, category, root cause]
    T -->|no key / error| F[Rule-based fallback]
    F --> D
    D --> R[Report + index]
    R --> S{Suppressed?}
    S -->|flapping, quiet hours, maintenance, rate limit| H[Held - counted in /metrics]
    S -->|no| N[Route to channels]
    N --> P[Slack / Discord / Teams / PagerDuty / webhook]
```

## Channels

Set any subset; nothing extra fires for channels you leave unset.

| Variable | Channel |
| --- | --- |
| `DISCORD_WEBHOOK_URL` | Discord |
| `SLACK_WEBHOOK_URL` | Slack |
| `TEAMS_WEBHOOK_URL` | Microsoft Teams (`TEAMS_WEBHOOK_FORMAT=adaptive` for Teams *Workflows* webhooks; default `messagecard`) |
| `PAGERDUTY_ROUTING_KEY` | PagerDuty Events API v2 |
| `GENERIC_WEBHOOK_URL` | any endpoint that accepts a JSON POST (`GENERIC_WEBHOOK_TEMPLATE` to match its schema) |

Delivery retries transient failures (timeouts, connection drops, HTTP 429
and 5xx) with exponential backoff, so a brief network blip during a real
incident doesn't mean the page silently never arrives. `hermes-ic
notify-test` sends a test message to every configured channel.

With PagerDuty configured, the watchdog remembers which breaches have an
open PagerDuty incident and resolves it automatically when the breach
recovers.

## When Claude is unavailable

If triage fails - no `ANTHROPIC_API_KEY`, a network error, a rate limit -
the watchdog doesn't crash and doesn't drop the incident. It writes a
rule-based diagnosis (a failed service, missing process or failing endpoint
is P1; a resource threshold, certificate or forecast is P2), notifies as
usual, and never runs auto-remediation on a fallback diagnosis.

## Routing

By default every alert goes to every configured channel. Rules are checked
top to bottom, the first match wins, and anything that matches no rule still
goes everywhere - so a gap in your rules can never silently drop an alert:

```yaml
notification_routing:
  - severities: [P0]
    channels: [pagerduty, teams]   # pages go to the on-call tools
  - categories: [disk]
    channels: [slack]              # disk noise stays in Slack
  - severities: [P3]
    channels: []                   # P3: report + index only, no notification
```

Channels are `discord`, `slack`, `teams`, `pagerduty` and `generic`.
Routing applies to P0 reminders and recovery messages too.
`--validate-config` flags unknown channels or severities, categories the
watchdog never produces, rules that can never match because a catch-all
above them already does, and rules that route to no channels.

## Keeping the noise down

Every suppressed notification is still a recorded incident - in the
report, the index and the dashboard - and is counted in
`hermes_watchdog_notifications_suppressed_total{reason}`.

### Flapping

If the same category fires 3+ times within an hour, the report gets a
"FLAPPING DETECTED" banner (for cpu/mem/disk with a concrete suggested
threshold), and repeat pages for that ongoing flap are throttled after the
first one.

### Quiet hours

Recurring daily windows, in UTC:

```yaml
quiet_hours:
  - start: "02:00"
    end: "03:00"            # every day
  - start: "23:00"
    end: "05:00"
    days: [sat, sun]        # only Saturday and Sunday nights
```

If a breach is still active when the window closes, the next poll sends one
notification saying how long it has been going on - quiet doesn't mean
silent forever.

### Maintenance windows

For planned work, start a window instead of editing `quiet_hours`:

```bash
sudo hermes-ic maintenance start --minutes 45 --reason "db migration"
sudo hermes-ic maintenance extend --minutes 15     # running long
sudo hermes-ic maintenance status                  # exit 0 if active, 3 if not
sudo hermes-ic maintenance end                     # done early
```

Incidents are still detected, triaged, reported and indexed; only
notifications and P0 reminders are held, and `hermes_watchdog_in_maintenance`
is 1. Every window has an end time at most a week away, so a forgotten
window can't silence the watchdog indefinitely, and a category still
breaching when it ends gets one "still ongoing" notification. Run the
command as the watchdog's user (`sudo` for the systemd service,
`docker exec <container> hermes-ic maintenance ...` for Docker).

### Incident storms

```yaml
max_notifications_per_hour: 20
rate_limit_exempt_severities: [P0]   # the default
```

At most this many notifications go out in any rolling hour; exempt
severities always go out. The next notification that does go out says how
many were held back and since when.

## P0 reminders and acknowledgement

A single page is easy to miss. While a P0 is still breaching, the watchdog
can remind you:

```yaml
p0_renotify_minutes: 30   # 0 = off (default)
p0_renotify_max: 3        # optional cap per incident (0 = no cap)
```

Reminders use the same channels and PagerDuty `dedup_key`, reuse the
original diagnosis (no extra Claude call), are held during quiet hours and
maintenance, and stop the moment the breach recovers. Seen it and working on
it? Acknowledge it:

```bash
$ hermes-ic ack
hermes-ic-disk               disk               since 2026-12-07T23:45  not acknowledged, P0 reminders sent: 2
$ hermes-ic ack disk --note "rotating /var/log/app"
Acknowledged hermes-ic-disk - no more P0 reminders for it. PagerDuty incident acknowledged.
```

Name the incident by dedup key, breach key (`disk`) or category (`memory`).
The acknowledgement is cleared automatically when the incident recovers.

## Recovery messages

```yaml
notify_on_recovery: true
```

When a breach that became an incident goes back to normal you get
"✅ RECOVERED - disk: back to normal after 23 min". It follows routing, is
never sent to PagerDuty (the PagerDuty incident is resolved separately), and
is skipped during quiet hours and maintenance. Every recovery is logged with
its duration either way, which is where the digest's time-to-recover figures
come from.

## Runbooks

```yaml
runbooks:
  disk: https://wiki.example.com/runbooks/disk-full
  default: https://wiki.example.com/runbooks/on-call
```

The matching link (or `default`) is added to alerts, P0 reminders and a
`## Runbook` section in the report.

## Monitoring the monitor

If the watchdog itself dies, nothing pages you. Point `heartbeat_url` (or
`HERMES_HEARTBEAT_URL`, or `--heartbeat-url`) at a
[healthchecks.io](https://healthchecks.io), Uptime Kuma "push" or Better
Stack heartbeat URL: the watchdog sends a plain `GET` after every completed
check (at most once per `heartbeat_interval_seconds`, default 300), and when
the pings stop, that service alerts you. The ping carries no data about your
host. With Prometheus, alert on
`time() - hermes_watchdog_last_check_timestamp_seconds > 600` instead.
