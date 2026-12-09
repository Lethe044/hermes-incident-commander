"""
Hermes Incident Commander - Prometheus Exporter
===================================================
A tiny, dependency-free HTTP server (stdlib http.server only) that exposes
the watchdog's most recent metrics snapshot in Prometheus text exposition
format on /metrics. Meant to run alongside:

    python -m monitor.watchdog --metrics-port 9877

so an existing Prometheus/Grafana stack can scrape the watchdog instead of
(or alongside) reading its JSONL history file.

This is read-only. It only ever serves numbers the watchdog has already
collected with psutil - it cannot be used to control the watchdog, trigger
remediation, or reach anything else on the host. It binds to 127.0.0.1 by
default; put it behind your own reverse proxy or firewall rule if you need
a remote Prometheus server to scrape it.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

_latest: dict[str, Any] = {}
_lock = threading.Lock()

# Severities always exported by hermes_watchdog_incidents_total, even at 0,
# so the series exist in Prometheus before the first incident (otherwise
# rate()/increase() queries and Grafana panels show "No data" until then).
_SEVERITIES = ("P0", "P1", "P2", "P3")
_incident_counts: dict[str, int] = {sev: 0 for sev in _SEVERITIES}
# Why a notification was held back - always exported (at 0) for the same
# reason as the severities above.
_SUPPRESSION_REASONS = ("flapping", "quiet_hours", "maintenance", "routing", "rate_limit")
_suppressed_counts: dict[str, int] = {r: 0 for r in _SUPPRESSION_REASONS}
_open_p0_escalations = 0
_in_maintenance = False
_recoveries_total = 0


def _label(value: Any) -> str:
    """Escapes a Prometheus label value (backslash, double quote, newline),
    per the text exposition format - check names come from user config."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _version() -> str:
    try:
        from monitor import __version__
        return __version__
    except Exception:  # noqa: BLE001 - a version label must never break /metrics
        return "unknown"


def update_latest_metrics(
    metrics: Any,
    breaches: dict[str, bool],
    is_flapping: bool = False,
    in_quiet_hours: bool = False,
) -> None:
    """Called by the watchdog after every poll to publish the latest
    snapshot. `metrics` is a monitor.watchdog.Metrics instance (typed as
    Any here to avoid a circular import). `is_flapping`/`in_quiet_hours`
    reflect the current incident's suppression state, if any - both
    default to False for a poll with no active incident."""
    with _lock:
        _latest["metrics"] = metrics
        _latest["breaches"] = dict(breaches)
        _latest["is_flapping"] = is_flapping
        _latest["in_quiet_hours"] = in_quiet_hours
        _latest["last_check"] = time.time()


def record_incident(severity: str) -> None:
    """Increments hermes_watchdog_incidents_total{severity=...}. Called by
    the watchdog once per incident report written (including dry runs and
    incidents whose notification was suppressed - this counts incidents,
    not pages). Unknown severities are counted under "unknown"."""
    key = severity if severity in _SEVERITIES else "unknown"
    with _lock:
        _incident_counts[key] = _incident_counts.get(key, 0) + 1


def record_suppressed_notification(reason: str) -> None:
    """Increments hermes_watchdog_notifications_suppressed_total{reason}.
    Unknown reasons are counted under "other"."""
    key = reason if reason in _SUPPRESSION_REASONS else "other"
    with _lock:
        _suppressed_counts[key] = _suppressed_counts.get(key, 0) + 1


def record_recovery() -> None:
    """Increments hermes_watchdog_recoveries_total (a recorded incident's
    breach went back to normal)."""
    global _recoveries_total
    with _lock:
        _recoveries_total += 1


def set_in_maintenance(active: bool) -> None:
    """Publishes hermes_watchdog_in_maintenance (see monitor/maintenance.py)."""
    global _in_maintenance
    with _lock:
        _in_maintenance = bool(active)


def set_open_p0_escalations(count: int) -> None:
    """Publishes how many P0 incidents are currently tracked for reminder
    notifications (see watchdog.check_p0_escalations)."""
    global _open_p0_escalations
    with _lock:
        _open_p0_escalations = max(0, int(count))


def reset_counters() -> None:
    """Resets the in-process counters. Only meant for tests."""
    global _open_p0_escalations, _in_maintenance, _recoveries_total
    with _lock:
        _in_maintenance = False
        _recoveries_total = 0
        _incident_counts.clear()
        _incident_counts.update({sev: 0 for sev in _SEVERITIES})
        _suppressed_counts.clear()
        _suppressed_counts.update({r: 0 for r in _SUPPRESSION_REASONS})
        _open_p0_escalations = 0


def render_prometheus_text() -> str:
    """Builds the /metrics response body. Exposed as a standalone function
    so it can be unit-tested without spinning up a real HTTP server."""
    with _lock:
        metrics = _latest.get("metrics")
        breaches = dict(_latest.get("breaches", {}))
        is_flapping = _latest.get("is_flapping", False)
        in_quiet_hours = _latest.get("in_quiet_hours", False)
        last_check = _latest.get("last_check")
        incident_counts = dict(_incident_counts)
        suppressed_counts = dict(_suppressed_counts)
        open_p0 = _open_p0_escalations
        in_maintenance = _in_maintenance
        recoveries_total = _recoveries_total

    if metrics is None:
        return "# Hermes Incident Commander watchdog has not completed a check yet\n"

    lines = [
        "# HELP hermes_watchdog_cpu_percent Current CPU usage percent",
        "# TYPE hermes_watchdog_cpu_percent gauge",
        f"hermes_watchdog_cpu_percent {metrics.cpu_percent}",
        "# HELP hermes_watchdog_mem_percent Current memory usage percent",
        "# TYPE hermes_watchdog_mem_percent gauge",
        f"hermes_watchdog_mem_percent {metrics.mem_percent}",
        "# HELP hermes_watchdog_disk_percent Current disk usage percent",
        "# TYPE hermes_watchdog_disk_percent gauge",
        f"hermes_watchdog_disk_percent {metrics.disk_percent}",
        "# HELP hermes_watchdog_failed_services_count Number of watched systemd services currently failed",
        "# TYPE hermes_watchdog_failed_services_count gauge",
        f"hermes_watchdog_failed_services_count {len(metrics.failed_services)}",
        "# HELP hermes_watchdog_missing_processes_count Number of watched processes currently not running",
        "# TYPE hermes_watchdog_missing_processes_count gauge",
        f"hermes_watchdog_missing_processes_count {len(getattr(metrics, 'missing_processes', []) or [])}",
        "# HELP hermes_watchdog_breach Whether a given metric is currently over its threshold (1) or not (0)",
        "# TYPE hermes_watchdog_breach gauge",
    ]
    for key in sorted(breaches):
        lines.append(f'hermes_watchdog_breach{{metric="{key}"}} {1 if breaches[key] else 0}')
    check_results = getattr(metrics, "check_results", None) or []
    if check_results:
        lines.extend([
            "# HELP hermes_watchdog_check_up Whether an endpoint check (http, tcp, tls, dns) passed on the last poll (1) or not (0)",
            "# TYPE hermes_watchdog_check_up gauge",
        ])
        for r in check_results:
            lines.append(
                f'hermes_watchdog_check_up{{name="{_label(r["name"])}",type="{_label(r["type"])}"}} '
                f'{1 if r["ok"] else 0}'
            )
        lines.extend([
            "# HELP hermes_watchdog_check_latency_seconds How long the last endpoint check (http, tcp, tls, dns) took",
            "# TYPE hermes_watchdog_check_latency_seconds gauge",
        ])
        for r in check_results:
            if r.get("latency_seconds") is not None:
                lines.append(
                    f'hermes_watchdog_check_latency_seconds{{name="{_label(r["name"])}",'
                    f'type="{_label(r["type"])}"}} {r["latency_seconds"]}'
                )
    extra_disks = getattr(metrics, "extra_disks", None) or []
    if extra_disks:
        lines.extend([
            "# HELP hermes_watchdog_disk_usage_percent Usage of each extra_disk_paths filesystem",
            "# TYPE hermes_watchdog_disk_usage_percent gauge",
        ])
        for d in extra_disks:
            if d.get("percent") is not None:
                lines.append(f'hermes_watchdog_disk_usage_percent{{path="{_label(d["path"])}"}} {d["percent"]}')
    forecasts = {k: v for k, v in (getattr(metrics, "disk_forecasts", None) or {}).items()
                 if isinstance(v, (int, float)) and not isinstance(v, bool)}
    if forecasts:
        lines.extend([
            "# HELP hermes_watchdog_disk_full_in_hours Forecast hours until a filesystem is full (only while growing)",
            "# TYPE hermes_watchdog_disk_full_in_hours gauge",
        ])
        for path in sorted(forecasts):
            lines.append(f'hermes_watchdog_disk_full_in_hours{{path="{_label(path)}"}} {forecasts[path]}')

    tls_results = [r for r in check_results if r.get("type") == "tls" and r.get("expires_in_days") is not None]
    if tls_results:
        lines.extend([
            "# HELP hermes_watchdog_cert_expiry_days Days until a tls_checks certificate expires (negative = expired)",
            "# TYPE hermes_watchdog_cert_expiry_days gauge",
        ])
        for r in tls_results:
            lines.append(f'hermes_watchdog_cert_expiry_days{{name="{_label(r["name"])}"}} {r["expires_in_days"]}')
    lines.extend([
        "# HELP hermes_watchdog_flapping Whether the current incident's category is flapping (1) or not (0)",
        "# TYPE hermes_watchdog_flapping gauge",
        f"hermes_watchdog_flapping {1 if is_flapping else 0}",
        "# HELP hermes_watchdog_in_quiet_hours Whether the watchdog is currently inside a configured quiet-hours window (1) or not (0)",
        "# TYPE hermes_watchdog_in_quiet_hours gauge",
        f"hermes_watchdog_in_quiet_hours {1 if in_quiet_hours else 0}",
        "# HELP hermes_watchdog_recoveries_total Recorded incidents whose breach went back to normal since start",
        "# TYPE hermes_watchdog_recoveries_total counter",
        f"hermes_watchdog_recoveries_total {recoveries_total}",
        "# HELP hermes_watchdog_in_maintenance Whether a maintenance window (hermes-ic maintenance) is active",
        "# TYPE hermes_watchdog_in_maintenance gauge",
        f"hermes_watchdog_in_maintenance {1 if in_maintenance else 0}",
        "# HELP hermes_watchdog_incidents_total Incident reports written since the watchdog started, by severity",
        "# TYPE hermes_watchdog_incidents_total counter",
    ])
    for sev in sorted(incident_counts):
        lines.append(f'hermes_watchdog_incidents_total{{severity="{sev}"}} {incident_counts[sev]}')
    lines.extend([
        "# HELP hermes_watchdog_notifications_suppressed_total Notifications held back since start, by reason",
        "# TYPE hermes_watchdog_notifications_suppressed_total counter",
    ])
    for reason in sorted(suppressed_counts):
        lines.append(f'hermes_watchdog_notifications_suppressed_total{{reason="{reason}"}} {suppressed_counts[reason]}')
    lines.extend([
        "# HELP hermes_watchdog_p0_escalations_open P0 incidents still breaching and tracked for reminder notifications",
        "# TYPE hermes_watchdog_p0_escalations_open gauge",
        f"hermes_watchdog_p0_escalations_open {open_p0}",
        "# HELP hermes_watchdog_build_info Watchdog version (always 1; the version is in the label)",
        "# TYPE hermes_watchdog_build_info gauge",
        f'hermes_watchdog_build_info{{version="{_version()}"}} 1',
    ])
    if last_check is not None:
        lines.extend([
            "# HELP hermes_watchdog_last_check_timestamp_seconds Unix time of the last completed check (alert if this goes stale)",
            "# TYPE hermes_watchdog_last_check_timestamp_seconds gauge",
            f"hermes_watchdog_last_check_timestamp_seconds {last_check:.3f}",
        ])
    lines.append("")
    return "\n".join(lines)


class _MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (stdlib method name)
        if self.path != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        body = render_prometheus_text().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass  # keep the watchdog's own console output clean


def start_metrics_server(port: int, host: str = "127.0.0.1") -> HTTPServer:
    """Starts a background daemon thread serving /metrics. Returns the
    server object; call .shutdown() on it to stop (mainly useful in tests -
    in normal use the process just exits)."""
    server = HTTPServer((host, port), _MetricsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
