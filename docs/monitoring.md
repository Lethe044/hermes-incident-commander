# What it monitors

Every poll (`poll_interval_seconds`, default 60) the watchdog collects a
snapshot and compares it to your thresholds and checks. A breach only turns
into an incident after `consecutive_breaches_required` polls in a row
(default 3) in the long-running mode, and then not again for the same
breach until `cooldown_minutes` have passed.

| Breach key | Raised when | Category |
| --- | --- | --- |
| `cpu` | CPU usage >= `cpu_threshold` | `cpu` |
| `mem` | memory usage >= `mem_threshold` | `memory` |
| `disk` | `disk_path` or any `extra_disk_paths` entry over its threshold | `disk` |
| `disk_forecast` | a filesystem is predicted to be full within `disk_forecast_hours` | `disk` |
| `service` | a `watched_services` systemd unit is in the `failed` state | `service` |
| `process` | a `watched_processes` entry has no running process | `service` |
| `endpoint` | an HTTP, TCP or DNS check fails | `network` |
| `certificate` | a TLS check fails or the certificate expires within `warn_days` | `network` |

The category is what [routing](alerting.md#routing), runbooks and the
digest use. Claude's triage can pick a more specific category than the
table (for example `docker`); without Claude the
[rule-based fallback](alerting.md#when-claude-is-unavailable) uses the table.

## CPU, memory and disk

```yaml
cpu_threshold: 90
mem_threshold: 90
disk_threshold: 90
disk_path: /
```

### Learned thresholds

`adaptive_thresholds: true` (or `--adaptive-thresholds`) learns a running
mean and standard deviation per hour of day from the watchdog's own polls
(`monitor/baseline.py`). It can only ever **raise** the effective threshold
above what you configured - never lower it - and is capped at 1.5x your
static threshold, so a real ongoing incident can't slowly train the watchdog
into ignoring itself. `--show-baseline` prints what it has learned.

### More filesystems

```yaml
extra_disk_paths:
  - /var                    # uses disk_threshold
  - path: /data
    threshold: 80
```

A path that can't be read (for example an unmounted volume) is reported as
unavailable and never counts as a breach.

### Disk-full forecast

Disks rarely fill up all at once. With a forecast enabled you hear
"/var will be full in ~9 hours at the current rate" while there is still
time to act:

```yaml
disk_forecast_hours: 24        # warn if any watched filesystem will be full within 24h
disk_forecast_window_hours: 6  # ...based on the trend over the last 6 hours of polls
```

Each poll records usage per filesystem (`disk_history.json`); a
least-squares line through the samples in the window is extrapolated to
100%. The forecast says nothing until it has at least five samples covering
a quarter of the window (minimum 20 minutes) and usage is actually growing,
so a flat, shrinking or one-off spiky disk never triggers it. The prediction
appears in the triage prompt, the report, and `/metrics` as
`hermes_watchdog_disk_full_in_hours{path}`.

### Inside a container

`metrics_source: cgroup` (or `--metrics-source cgroup`) measures the
container's own CPU and memory against its limits, cgroup v1 or v2, with the
same memory accounting as `docker stats`. Use it when the watchdog should
watch one container rather than the whole host. If no cgroup hierarchy is
readable it falls back to host-wide numbers with a one-time warning.

## Services and processes

```yaml
watched_services: [nginx, postgresql]     # systemd units
watched_processes: [gunicorn, redis-server]
```

`watched_services` asks systemd whether each unit is `failed`, so it needs
systemd. `watched_processes` works anywhere: a process matches by its name
or by the basename of its executable, so `gunicorn` matches even when the
process shows up as `python3`.

## Endpoint checks

```yaml
http_checks:
  - name: shop
    url: https://shop.example.com/health
    expect_status: 200            # default: any 2xx/3xx; a list is fine too
    contains: '"status":"ok"'     # optional: must appear in the first 1 MiB
    timeout_seconds: 5            # default 5, max 60
    follow_redirects: true        # default
tcp_checks:
  - name: postgres
    host: 127.0.0.1
    port: 5432
tls_checks:
  - name: shop-cert
    host: shop.example.com        # port 443 by default
    warn_days: 21                 # default 14
    # server_name: other.example.com   # SNI override
    # ca_file: /etc/ssl/internal-ca.pem
dns_checks:
  - hostname: shop.example.com
    expect: [203.0.113.10]        # optional: every address listed must be in the answer
```

Checks run in parallel, so a few slow endpoints can't stretch a poll by the
sum of their timeouts. They are read-only: an HTTP check only ever sends a
`GET`, a TCP check opens and closes a connection, a TLS check completes a
normal, verified handshake, and a DNS check is a lookup through the system
resolver.

Try them before you rely on them:

```bash
hermes-ic watch --config watchdog.yaml --test-checks
```

It runs every configured check once, prints a PASS/FAIL table with timings,
records nothing, and exits 1 if anything failed - which also makes it a
handy gate in a deploy pipeline.
