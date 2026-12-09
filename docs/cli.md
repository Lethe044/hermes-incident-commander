# Command line

Everything is available under one command, `hermes-ic`. The older
per-tool scripts (`hermes-ic-watchdog`, `hermes-ic-search`,
`hermes-ic-dashboard`, `hermes-ic-notify-test`) and the
`python -m monitor.<module>` forms keep working.

| Command | What it does |
| --- | --- |
| `hermes-ic watch` | run the watchdog (same as `hermes-ic-watchdog`) |
| `hermes-ic db` | search, summarize, digest or prune the incident index (same as `hermes-ic-search`) |
| `hermes-ic digest` | summary of recent incidents (same as `hermes-ic db --digest`) |
| `hermes-ic dashboard` | generate the offline HTML dashboard |
| `hermes-ic notify-test` | send a test message to every configured channel |
| `hermes-ic maintenance` | hold notifications during planned work |
| `hermes-ic ack` | list open incidents, or acknowledge one |
| `hermes-ic version` | print the version |

Every command accepts `--help`.

## `hermes-ic watch`

| Option | Description |
| --- | --- |
| `--config FILE` | YAML config file (see the [configuration reference](configuration.md)) |
| `--once` | run a single check and exit - good for cron |
| `--dry-run` | run one check and show what `--auto-remediate` *would* do, without doing it or notifying anyone; implies `--once` |
| `--auto-remediate` | opt in to safe, allow-listed fixes (see [auto-remediation](remediation.md)) |
| `--adaptive-thresholds` | learn a per-hour baseline that can only raise thresholds |
| `--show-baseline` | print the learned baseline and exit |
| `--validate-config` | check `--config` for typos and invalid values, print the resolved config, exit |
| `--test-checks` | run every endpoint and process check once, print a table, exit 1 if any failed |
| `--print-example-config` | print the annotated example config and exit |
| `--metrics-port PORT` | serve Prometheus metrics at `/metrics` |
| `--metrics-host ADDR` | address for `/metrics` (default `127.0.0.1`; `0.0.0.0` inside containers) |
| `--metrics-source host\|cgroup` | host-wide CPU/memory, or the container's own cgroup |
| `--heartbeat-url URL` | dead-man's switch URL (also `HERMES_HEARTBEAT_URL`) |
| `--cpu-threshold N`, `--mem-threshold N`, `--disk-threshold N` | override the config thresholds |
| `--disk-path PATH` | filesystem to watch (default `/`) |
| `--interval SECONDS` | poll interval |
| `--no-notify` | disable all notifications |
| `--version` | print the version |

## `hermes-ic db`

| Option | Description |
| --- | --- |
| `--sync` | (re)build the index from `history.jsonl` |
| `--search QUERY` | search past incidents (`--limit N` for more or fewer results) |
| `--stats` | totals, by severity and category, auto-remediation rate, last 7/30 days |
| `--digest` | summary of the last `--days` days vs the days before |
| `--days N` | window for `--digest` (default 7) |
| `--send` | with `--digest`, post it to every chat channel (never PagerDuty) |
| `--format text\|json\|csv\|markdown` | output format (`csv` for search/stats, `markdown` for the digest) |
| `--prune` | remove incidents older than `--older-than-days` (dry run unless `--yes`) |
| `--older-than-days N` | age threshold for `--prune` (default 90) |
| `--yes` | actually perform the prune |
| `--archive DIR` | with `--prune --yes`, move report files to DIR instead of deleting them |
| `--version` | print the version |

## `hermes-ic maintenance`

```text
hermes-ic maintenance start --minutes N [--reason TEXT]   # replaces any active window; 1 minute to 1 week
hermes-ic maintenance extend --minutes N
hermes-ic maintenance status                              # exit 0 if active, 3 if not
hermes-ic maintenance end
```

## `hermes-ic ack`

```text
hermes-ic ack                       # list open incidents
hermes-ic ack TARGET [--note TEXT]  # TARGET: dedup key (hermes-ic-cpu), breach key (cpu) or category (memory)
```

## `hermes-ic dashboard`

| Option | Description |
| --- | --- |
| `--output FILE` | where to write the HTML (default `~/.hermes/dashboard.html`) |
| `--open` | open it in your browser |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | success |
| `1` | `--validate-config` found errors, a check failed (`--test-checks`), a notification could not be delivered (`digest --send`, `ack` to PagerDuty), or a runtime error |
| `2` | invalid command-line arguments, an unknown `ack` target, or an invalid `maintenance` duration |
| `3` | `maintenance status`: no window is active |
