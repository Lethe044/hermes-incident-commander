# Prometheus and Grafana

If you already run Prometheus and Grafana, scrape the watchdog directly
instead of (or alongside) the offline dashboard.

```bash
hermes-ic watch --metrics-port 9877     # http://127.0.0.1:9877/metrics
```

The exporter is dependency-free (`monitor/prometheus_exporter.py`), binds
to `127.0.0.1` by default (`--metrics-host 0.0.0.0` exists for containers),
and is read-only - it cannot be used to control the watchdog.

## Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `hermes_watchdog_cpu_percent` | gauge | Current CPU usage percent |
| `hermes_watchdog_mem_percent` | gauge | Current memory usage percent |
| `hermes_watchdog_disk_percent` | gauge | Current usage of `disk_path` |
| `hermes_watchdog_disk_usage_percent{path}` | gauge | Usage of each `extra_disk_paths` filesystem |
| `hermes_watchdog_disk_full_in_hours{path}` | gauge | Forecast hours until a filesystem is full (only while growing) |
| `hermes_watchdog_failed_services_count` | gauge | Watched systemd services currently failed |
| `hermes_watchdog_missing_processes_count` | gauge | Watched processes currently not running |
| `hermes_watchdog_breach{metric}` | gauge | 1 while a breach key is over its threshold |
| `hermes_watchdog_check_up{name,type}` | gauge | 1 if an endpoint check (http, tcp, tls, dns) passed on the last poll |
| `hermes_watchdog_check_latency_seconds{name,type}` | gauge | How long the last endpoint check took |
| `hermes_watchdog_cert_expiry_days{name}` | gauge | Days until a `tls_checks` certificate expires (negative = expired) |
| `hermes_watchdog_flapping` | gauge | 1 while the current incident's category is flapping |
| `hermes_watchdog_in_quiet_hours` | gauge | 1 inside a configured quiet-hours window |
| `hermes_watchdog_in_maintenance` | gauge | 1 while a maintenance window is active |
| `hermes_watchdog_incidents_total{severity}` | counter | Incident reports written since start |
| `hermes_watchdog_notifications_suppressed_total{reason}` | counter | Notifications held back since start: `flapping`, `quiet_hours`, `maintenance`, `routing`, `rate_limit` |
| `hermes_watchdog_recoveries_total` | counter | Recorded incidents whose breach went back to normal |
| `hermes_watchdog_p0_escalations_open` | gauge | P0 incidents still breaching and tracked for reminders |
| `hermes_watchdog_build_info{version}` | gauge | Always 1; the version is in the label |
| `hermes_watchdog_last_check_timestamp_seconds` | gauge | Unix time of the last completed check |

Counters start from zero when the watchdog starts, and the per-severity and
per-reason series are always exported (at 0) so `rate()` and `increase()`
work before the first incident.

## Alerting on the watchdog itself

```yaml
- alert: HermesWatchdogStale
  expr: time() - hermes_watchdog_last_check_timestamp_seconds > 600
  for: 5m
  annotations:
    summary: "Hermes watchdog on {{ $labels.instance }} has not completed a check in 10 minutes"
```

## Grafana dashboard

Import
[`docs/assets/grafana-dashboard.json`](https://github.com/Lethe044/hermes-incident-commander/blob/main/docs/assets/grafana-dashboard.json)
(Dashboards, New, Import) and pick your Prometheus data source. It includes
CPU/memory/disk gauges, a breach timeline, flapping, quiet-hours,
maintenance, open-P0 and watchdog-staleness stats, incidents per hour by
severity, an up/down timeline and latency graph for every endpoint check,
suppressed notifications by reason, TLS certificate days left, every extra
filesystem, the disk-full forecast and recoveries. A test in the suite makes
sure the dashboard never references a metric the exporter doesn't serve.
