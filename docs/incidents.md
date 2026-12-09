# Incidents, search and the dashboard

Every incident leaves a trail you can come back to.

## Reports

Each incident is written to `~/.hermes/incidents/<timestamp>-<category>.md`:
the metrics at the time, Claude's diagnosis (or the rule-based fallback),
any flapping warning with a suggested threshold, what auto-remediation did
(if enabled), and the runbook link. A line also goes to `history.jsonl` for
tooling.

## Search, stats and retention

Every incident is indexed in SQLite (`monitor/incident_db.py`), with a
full-text index when your Python's SQLite has FTS5 and a plain `LIKE` scan
otherwise. No server involved.

```bash
hermes-ic db --search "nginx"                      # have we seen this before?
hermes-ic db --search "nginx" --format json        # or --format csv, for other tools
hermes-ic db --stats                               # totals, by severity/category, auto-remediation rate, 7/30 days
hermes-ic db --prune --older-than-days 90          # dry run
hermes-ic db --prune --older-than-days 90 --yes    # remove report, index row and history line
hermes-ic db --prune --older-than-days 90 --archive /backup/incidents --yes   # move reports instead
```

`install-watchdog.sh --with-prune-timer` schedules the prune daily.

## Weekly digest

```bash
hermes-ic digest                       # last 7 days vs the 7 before
hermes-ic digest --days 1 --format markdown
hermes-ic digest --send                # post it to Discord/Slack/Teams/webhook (never PagerDuty)
```

The digest answers "how was this week?": incidents and the change from the
previous period, the severity and category breakdown, how many were
auto-remediated, how many recovered and the median and longest time to
recover, the busiest hour of day, categories that came back 3+ times (worth
a real fix or a threshold review), and the most recent incidents.
`install-watchdog.sh --with-digest-timer` posts it every Monday at 09:00.

## Offline dashboard

```bash
hermes-ic dashboard --open
```

This writes a single, self-contained HTML file - no server, no external
requests - with a "This Week" summary (this week vs last week, and clickable
chips for categories that keep coming back), incidents by severity and
category (click a category to filter the table), a 14-day trend, the
auto-remediation rate, and a searchable incidents table with a "Download
CSV" button that exports exactly what is currently visible.

![Dashboard](assets/dashboard-screenshot.png)

*Real output of `monitor/dashboard.py`, rendered from sample incident
history.*
