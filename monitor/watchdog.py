#!/usr/bin/env python3
"""
Hermes Incident Commander - Standalone Watchdog
==================================================
Continuously monitors REAL host metrics (CPU, memory, disk, failed systemd
units) and, when a threshold is breached for several consecutive checks,
asks Claude to triage and diagnose the situation, writes a structured
incident report, sends a Discord/Slack alert, and - only if you explicitly
opt in - performs SAFE, allow-listed auto-remediation (restart a whitelisted
service, clean a whitelisted log directory). It never lets the model run
arbitrary shell commands on your machine.

This module does NOT require a Hermes Agent installation - only
`pip install psutil anthropic pyyaml` and an ANTHROPIC_API_KEY. This makes
Incident Commander usable as a real always-on tool, not just a hackathon demo.

Usage:
    export ANTHROPIC_API_KEY=sk-ant-...
    python -m monitor.watchdog                       # observe-only, safe default
    python -m monitor.watchdog --once                 # single check, good for cron/CI
    python -m monitor.watchdog --dry-run               # preview what auto-remediation would do
    python -m monitor.watchdog --auto-remediate        # opt in to safe auto-fixes
    python -m monitor.watchdog --config monitor/watchdog_config.yaml
    python -m monitor.watchdog --config monitor/watchdog_config.yaml --validate-config
    python -m monitor.watchdog --metrics-port 9877      # also serve Prometheus /metrics

See SAFETY.md for the full threat model of --auto-remediate.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False

try:
    import anthropic
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from monitor import __version__, forecast, maintenance
from monitor import checks as endpoint_checks
from monitor.notifier import CHANNELS, Notifier
from monitor.prometheus_exporter import (
    record_incident,
    record_recovery,
    record_suppressed_notification,
    set_in_maintenance,
    set_open_p0_escalations,
    start_metrics_server,
    update_latest_metrics,
)

INCIDENT_DIR = Path.home() / ".hermes" / "incidents"
HISTORY_LOG = INCIDENT_DIR / "history.jsonl"
OPEN_INCIDENTS_FILE = INCIDENT_DIR / "open_pagerduty_incidents.json"
PENDING_QUIET_FILE = INCIDENT_DIR / "pending_quiet_notifications.json"
ESCALATION_FILE = INCIDENT_DIR / "p0_escalations.json"
NOTIFY_RATE_FILE = INCIDENT_DIR / "notification_rate.json"
OPEN_SINCE_FILE = INCIDENT_DIR / "open_since.json"
RECOVERIES_LOG = INCIDENT_DIR / "recoveries.jsonl"
ACKS_FILE = INCIDENT_DIR / "acks.json"

DEFAULT_MODEL = "claude-sonnet-4-20250514"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class WatchdogConfig:
    cpu_threshold: float = 90.0
    mem_threshold: float = 90.0
    disk_threshold: float = 90.0
    disk_path: str = "/"
    poll_interval_seconds: int = 60
    consecutive_breaches_required: int = 3
    cooldown_minutes: int = 15
    watched_services: list[str] = field(default_factory=list)
    remediation_allowlist: dict[str, Any] = field(default_factory=lambda: {
        "restart_services": [],   # subset of watched_services allowed to be restarted
        "clean_log_dirs": [],     # dirs where old/large files may be deleted
        "max_log_age_days": 14,
    })
    auto_remediate: bool = False
    adaptive_thresholds: bool = False
    model: str = DEFAULT_MODEL
    # Recurring daily windows (UTC, matching metrics.timestamp) during which
    # breaches are still detected, written to the report, and indexed as
    # normal - only the outbound Discord/Slack/PagerDuty/webhook
    # notification is suppressed. Each entry:
    # {"start": "HH:MM", "end": "HH:MM", "days": ["mon", ...]} - "days" is
    # optional and defaults to every day. A window may wrap midnight
    # (start > end). See in_quiet_hours().
    quiet_hours: list[dict[str, Any]] = field(default_factory=list)
    # P0 escalation / re-notify: if a P0 incident's breach is still active
    # this many minutes after the last notification about it, send a
    # reminder (no new Claude call - it reuses the original diagnosis).
    # 0 disables it. Reminders respect quiet hours like any other page.
    # See check_p0_escalations().
    p0_renotify_minutes: int = 0
    # Maximum reminders per P0 incident; 0 means no cap (keep reminding
    # every p0_renotify_minutes until the breach recovers).
    p0_renotify_max: int = 0
    # Per-severity / per-category routing. A list of rules, checked in
    # order; the first rule that matches decides which channels an alert
    # goes to: {"severities": ["P0"], "categories": ["disk"], "channels":
    # ["slack", "pagerduty"]}. "severities"/"categories" are optional (omit
    # to match any). No rule matching means every configured channel - the
    # same as having no routing at all. See route_channels().
    notification_routing: list[dict[str, Any]] = field(default_factory=list)
    # Dead-man's switch: an HTTP GET to this URL after every completed
    # check (at most once per heartbeat_interval_seconds), for
    # healthchecks.io / Uptime Kuma "push" / Better Stack heartbeats - so
    # you find out when the watchdog itself stops, not just when the host
    # breaches. Empty disables it; HERMES_HEARTBEAT_URL is used if this is
    # empty. See send_heartbeat().
    heartbeat_url: str = ""
    heartbeat_interval_seconds: int = 300
    # "host" (default): psutil host-wide CPU/memory. "cgroup": this
    # process's own cgroup (v2 or v1) CPU/memory usage against its limits - what you
    # want when the watchdog runs inside a container and should watch that
    # container rather than the whole host. Disk is unaffected.
    metrics_source: str = "host"
    cgroup_root: str = "/sys/fs/cgroup"
    # Synthetic checks run on every poll (see monitor/checks.py). Each
    # http check: {url, name?, expect_status?, contains?, timeout_seconds?,
    # follow_redirects?}; each tcp check: {host, port, name?,
    # timeout_seconds?}. Any failure is an "endpoint" breach.
    http_checks: list[dict[str, Any]] = field(default_factory=list)
    tcp_checks: list[dict[str, Any]] = field(default_factory=list)
    # tls: {host, port? (443), name?, warn_days? (14), server_name?,
    # ca_file?, timeout_seconds?} - a failing/expiring certificate is a
    # "certificate" breach. dns: {hostname, expect?, name?} - a failure is an
    # "endpoint" breach like http/tcp.
    tls_checks: list[dict[str, Any]] = field(default_factory=list)
    dns_checks: list[dict[str, Any]] = field(default_factory=list)
    # Process names that must be running (matched against the process name
    # or the basename of argv[0]) - for hosts/containers without systemd.
    # Any missing process is a "process" breach.
    watched_processes: list[str] = field(default_factory=list)
    # Incident-storm protection: at most this many notifications in any
    # rolling hour (0 = unlimited, the default). Severities listed in
    # rate_limit_exempt_severities always go out (and still count). The
    # next notification that does go out says how many were held back.
    # Reports and the index are never affected. See _rate_limit_allows().
    max_notifications_per_hour: int = 0
    rate_limit_exempt_severities: list[str] = field(default_factory=lambda: ["P0"])
    # More filesystems to watch besides disk_path: "/var" (uses
    # disk_threshold) or {path: /data, threshold: 80}. Any of them over its
    # threshold is a "disk" breach.
    extra_disk_paths: list[Any] = field(default_factory=list)
    # Disk-full forecast (monitor/forecast.py): a "disk_forecast" breach
    # when a watched filesystem is predicted to be full within this many
    # hours, from a trend fitted over the last disk_forecast_window_hours.
    # 0 disables it.
    disk_forecast_hours: float = 0
    disk_forecast_window_hours: float = 6
    # Category -> runbook URL or short instruction, added to alerts, P0
    # reminders and reports. A "default" entry covers every other category.
    runbooks: dict[str, str] = field(default_factory=dict)
    # Send a "recovered after N min" notification when a breach that was
    # recorded as an incident goes back to normal (PagerDuty incidents are
    # resolved either way). Held during quiet hours and maintenance.
    notify_on_recovery: bool = False

    @classmethod
    def from_file(cls, path: str) -> WatchdogConfig:
        if not YAML_AVAILABLE:
            raise RuntimeError("pyyaml is required to load a config file (`pip install pyyaml`)")
        with open(path) as f:
            raw = yaml.safe_load(f) or {}
        cfg = cls()
        for k, v in raw.items():
            if hasattr(cfg, k):
                setattr(cfg, k, v)
        return cfg


def validate_config(path: str) -> tuple[list[str], list[str]]:
    """Checks a watchdog config YAML file for typos and invalid allow-list
    entries without starting the watchdog. Returns (errors, warnings) -
    errors mean the config can't be used safely as-is, warnings are things
    worth a second look but won't stop the watchdog from running.

    Kept as a pure function (no printing, no sys.exit) so it can be tested
    directly and reused by anything other than the CLI later."""
    errors: list[str] = []
    warnings: list[str] = []

    if not YAML_AVAILABLE:
        errors.append("pyyaml is required to validate a config file (`pip install pyyaml`)")
        return errors, warnings

    if not os.path.isfile(path):
        errors.append(f"Config file not found: {path}")
        return errors, warnings

    try:
        with open(path) as f:
            raw = yaml.safe_load(f) or {}
    except yaml.YAMLError as exc:
        errors.append(f"Invalid YAML syntax: {exc}")
        return errors, warnings

    if not isinstance(raw, dict):
        errors.append("Config file must contain a YAML mapping (key: value pairs) at the top level")
        return errors, warnings

    known_fields = {f.name for f in dataclasses.fields(WatchdogConfig)}
    for key in raw:
        if key not in known_fields:
            warnings.append(f"Unknown key '{key}' - not a recognized setting (typo?), it will be ignored")

    cfg = WatchdogConfig.from_file(path)

    for name in ("cpu_threshold", "mem_threshold", "disk_threshold"):
        value = getattr(cfg, name)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            errors.append(f"'{name}' must be a number, got {value!r}")
        elif not (0 <= value <= 100):
            errors.append(f"'{name}' should be between 0 and 100, got {value}")

    if not isinstance(cfg.poll_interval_seconds, int) or isinstance(cfg.poll_interval_seconds, bool) \
            or cfg.poll_interval_seconds <= 0:
        errors.append(f"'poll_interval_seconds' must be a positive integer, got {cfg.poll_interval_seconds!r}")

    if not isinstance(cfg.consecutive_breaches_required, int) or isinstance(cfg.consecutive_breaches_required, bool) \
            or cfg.consecutive_breaches_required < 1:
        errors.append(
            f"'consecutive_breaches_required' must be an integer >= 1, got {cfg.consecutive_breaches_required!r}"
        )

    if not isinstance(cfg.cooldown_minutes, int) or isinstance(cfg.cooldown_minutes, bool) \
            or cfg.cooldown_minutes < 0:
        errors.append(f"'cooldown_minutes' must be an integer >= 0, got {cfg.cooldown_minutes!r}")

    if not isinstance(cfg.disk_path, str) or not cfg.disk_path:
        errors.append(f"'disk_path' must be a non-empty string, got {cfg.disk_path!r}")
    elif not os.path.exists(cfg.disk_path):
        warnings.append(f"'disk_path' ({cfg.disk_path}) does not exist on this host")

    if not isinstance(cfg.watched_services, list) or not all(isinstance(s, str) for s in cfg.watched_services):
        errors.append("'watched_services' must be a list of strings")

    if not isinstance(cfg.remediation_allowlist, dict):
        errors.append("'remediation_allowlist' must be a mapping")
    else:
        restart_services = cfg.remediation_allowlist.get("restart_services", [])
        clean_log_dirs = cfg.remediation_allowlist.get("clean_log_dirs", [])
        max_log_age_days = cfg.remediation_allowlist.get("max_log_age_days", 14)

        if not isinstance(restart_services, list) or not all(isinstance(s, str) for s in restart_services):
            errors.append("'remediation_allowlist.restart_services' must be a list of strings")
        elif isinstance(cfg.watched_services, list):
            watched = set(cfg.watched_services)
            for svc in restart_services:
                if svc not in watched:
                    warnings.append(
                        f"'{svc}' is allow-listed to restart but not in 'watched_services' - "
                        "the watchdog won't detect it as failing, so this entry has no effect"
                    )

        if not isinstance(clean_log_dirs, list) or not all(isinstance(d, str) for d in clean_log_dirs):
            errors.append("'remediation_allowlist.clean_log_dirs' must be a list of strings")
        else:
            for d in clean_log_dirs:
                if not os.path.isdir(d):
                    warnings.append(f"'remediation_allowlist.clean_log_dirs' entry '{d}' does not exist on this host")

        if not isinstance(max_log_age_days, int) or isinstance(max_log_age_days, bool) or max_log_age_days < 0:
            errors.append(
                f"'remediation_allowlist.max_log_age_days' must be an integer >= 0, got {max_log_age_days!r}"
            )

    if cfg.auto_remediate and not isinstance(cfg.auto_remediate, bool):
        errors.append(f"'auto_remediate' must be a boolean, got {cfg.auto_remediate!r}")
    if not isinstance(cfg.model, str) or not cfg.model:
        errors.append(f"'model' must be a non-empty string, got {cfg.model!r}")

    if cfg.auto_remediate and not restart_services_and_clean_dirs_present(cfg):
        warnings.append(
            "'auto_remediate' is enabled but the allow-list has no 'restart_services' or "
            "'clean_log_dirs' entries - auto-remediation will never do anything"
        )

    for name in ("p0_renotify_minutes", "p0_renotify_max"):
        value = getattr(cfg, name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append(f"'{name}' must be an integer >= 0, got {value!r}")
    if (
        isinstance(cfg.p0_renotify_minutes, int) and not isinstance(cfg.p0_renotify_minutes, bool)
        and cfg.p0_renotify_minutes > 0
        and isinstance(cfg.poll_interval_seconds, int) and not isinstance(cfg.poll_interval_seconds, bool)
        and cfg.p0_renotify_minutes * 60 < cfg.poll_interval_seconds
    ):
        warnings.append(
            f"'p0_renotify_minutes' ({cfg.p0_renotify_minutes} min) is shorter than "
            f"'poll_interval_seconds' ({cfg.poll_interval_seconds}s) - reminders can only go out "
            "once per poll, so they will be sent less often than configured"
        )

    _validate_routing(cfg.notification_routing, errors, warnings)
    if not isinstance(cfg.max_notifications_per_hour, int) or isinstance(cfg.max_notifications_per_hour, bool) \
            or cfg.max_notifications_per_hour < 0:
        errors.append(
            f"'max_notifications_per_hour' must be an integer >= 0, got {cfg.max_notifications_per_hour!r}"
        )
    if not isinstance(cfg.rate_limit_exempt_severities, list) or not all(
        s in _ROUTING_SEVERITIES for s in cfg.rate_limit_exempt_severities
    ):
        errors.append(
            f"'rate_limit_exempt_severities' must be a list drawn from {list(_ROUTING_SEVERITIES)}, "
            f"got {cfg.rate_limit_exempt_severities!r}"
        )
    _validate_disks_and_extras(cfg, errors, warnings)
    endpoint_checks.validate_checks(
        cfg.http_checks, cfg.tcp_checks, cfg.watched_processes, errors, warnings,
        tls_checks=cfg.tls_checks, dns_checks=cfg.dns_checks,
    )

    if not isinstance(cfg.heartbeat_url, str):
        errors.append(f"'heartbeat_url' must be a string, got {cfg.heartbeat_url!r}")
    elif cfg.heartbeat_url and not cfg.heartbeat_url.startswith(("http://", "https://")):
        errors.append(f"'heartbeat_url' must start with http:// or https://, got {cfg.heartbeat_url!r}")
    if not isinstance(cfg.heartbeat_interval_seconds, int) or isinstance(cfg.heartbeat_interval_seconds, bool) \
            or cfg.heartbeat_interval_seconds < 0:
        errors.append(
            f"'heartbeat_interval_seconds' must be an integer >= 0, got {cfg.heartbeat_interval_seconds!r}"
        )

    if cfg.metrics_source not in METRICS_SOURCES:
        errors.append(f"'metrics_source' must be one of {list(METRICS_SOURCES)}, got {cfg.metrics_source!r}")
    elif cfg.metrics_source == "cgroup":
        root = Path(str(cfg.cgroup_root))
        if cgroup_version(root) is None:
            warnings.append(
                f"'metrics_source' is 'cgroup' but no readable cgroup v1/v2 hierarchy was found "
                f"under {root} on this host - the watchdog will fall back to host-wide metrics"
            )

    if not isinstance(cfg.quiet_hours, list):
        errors.append("'quiet_hours' must be a list of {start, end, days?} windows")
    else:
        for i, window in enumerate(cfg.quiet_hours):
            label = f"quiet_hours[{i}]"
            if not isinstance(window, dict):
                errors.append(f"'{label}' must be a mapping with 'start' and 'end' keys")
                continue
            for key in ("start", "end"):
                value = window.get(key)
                if not isinstance(value, str) or not _HHMM_RE.match(value):
                    errors.append(f"'{label}.{key}' must be a 24-hour \"HH:MM\" string, got {value!r}")
            days = window.get("days")
            if days is not None:
                if not isinstance(days, list) or not all(d in _WEEKDAY_ABBREVS for d in days):
                    errors.append(
                        f"'{label}.days' must be a list drawn from {_WEEKDAY_ABBREVS}, got {days!r}"
                    )

    return errors, warnings


def restart_services_and_clean_dirs_present(cfg: WatchdogConfig) -> bool:
    allowlist = cfg.remediation_allowlist if isinstance(cfg.remediation_allowlist, dict) else {}
    return bool(allowlist.get("restart_services")) or bool(allowlist.get("clean_log_dirs"))


METRICS_SOURCES = ("host", "cgroup")
_ROUTING_SEVERITIES = ("P0", "P1", "P2", "P3")
_ROUTING_CATEGORIES = ("cpu", "memory", "disk", "service", "network", "docker", "unknown")
_CATEGORY_ALIASES = {"mem": "memory"}
_ROUTING_RULE_KEYS = {"severities", "categories", "channels"}


def _normalize_category(category: Any) -> str:
    text = str(category).strip().lower()
    return _CATEGORY_ALIASES.get(text, text)


def _validate_routing(rules: Any, errors: list[str], warnings: list[str]) -> None:
    if not isinstance(rules, list):
        errors.append("'notification_routing' must be a list of {severities?, categories?, channels} rules")
        return
    catch_all_at: int | None = None
    for i, rule in enumerate(rules):
        label = f"notification_routing[{i}]"
        if not isinstance(rule, dict):
            errors.append(f"'{label}' must be a mapping with a 'channels' key")
            continue
        for key in rule:
            if key not in _ROUTING_RULE_KEYS:
                warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
        channels = rule.get("channels")
        if not isinstance(channels, list) or not all(isinstance(c, str) for c in channels):
            errors.append(f"'{label}.channels' must be a list drawn from {list(CHANNELS)}")
        else:
            unknown = [c for c in channels if c not in CHANNELS]
            if unknown:
                errors.append(f"'{label}.channels' has unknown channel(s) {unknown}; valid: {list(CHANNELS)}")
            if not channels:
                warnings.append(f"'{label}' routes matching incidents to no channels - they will never notify anyone")
        severities = rule.get("severities")
        if severities is not None and (
            not isinstance(severities, list) or not all(s in _ROUTING_SEVERITIES for s in severities)
        ):
            errors.append(f"'{label}.severities' must be a list drawn from {list(_ROUTING_SEVERITIES)}")
        categories = rule.get("categories")
        if categories is not None:
            if not isinstance(categories, list) or not all(isinstance(c, str) for c in categories):
                errors.append(f"'{label}.categories' must be a list of strings")
            else:
                for c in categories:
                    if _normalize_category(c) not in _ROUTING_CATEGORIES:
                        warnings.append(
                            f"'{label}.categories' entry '{c}' is not a category the watchdog produces "
                            f"({list(_ROUTING_CATEGORIES)}) - it will never match"
                        )
        if catch_all_at is not None:
            warnings.append(
                f"'{label}' can never match - 'notification_routing[{catch_all_at}]' above it "
                "has no severities/categories and matches everything"
            )
        elif not severities and not categories:
            catch_all_at = i


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def normalize_extra_disks(cfg: WatchdogConfig) -> list[dict[str, Any]]:
    """extra_disk_paths as [{"path", "threshold"}], skipping malformed
    entries and anything equal to disk_path."""
    out: list[dict[str, Any]] = []
    seen = {cfg.disk_path}
    for entry in cfg.extra_disk_paths if isinstance(cfg.extra_disk_paths, list) else []:
        if isinstance(entry, str):
            path, threshold = entry, cfg.disk_threshold
        elif isinstance(entry, dict) and isinstance(entry.get("path"), str):
            path = entry["path"]
            threshold = entry["threshold"] if _is_number(entry.get("threshold")) else cfg.disk_threshold
        else:
            continue
        if path and path not in seen:
            seen.add(path)
            out.append({"path": path, "threshold": float(threshold)})
    return out


def _validate_disks_and_extras(cfg: WatchdogConfig, errors: list[str], warnings: list[str]) -> None:
    if not isinstance(cfg.extra_disk_paths, list):
        errors.append("'extra_disk_paths' must be a list of paths or {path, threshold?} entries")
    else:
        for i, entry in enumerate(cfg.extra_disk_paths):
            label = f"extra_disk_paths[{i}]"
            path = entry if isinstance(entry, str) else (entry.get("path") if isinstance(entry, dict) else None)
            if not isinstance(path, str) or not path:
                errors.append(f"'{label}' must be a path or a mapping with a 'path' key")
                continue
            if isinstance(entry, dict):
                threshold = entry.get("threshold")
                if threshold is not None and (not _is_number(threshold) or not 0 < threshold <= 100):
                    errors.append(f"'{label}.threshold' must be a number between 0 and 100, got {threshold!r}")
                for key in entry:
                    if key not in {"path", "threshold"}:
                        warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
            if path == cfg.disk_path:
                warnings.append(f"'{label}' ({path}) is the same as 'disk_path' - it is only checked once")
            elif not os.path.exists(path):
                warnings.append(f"'{label}' ({path}) does not exist on this host")

    for name in ("disk_forecast_hours", "disk_forecast_window_hours"):
        value = getattr(cfg, name)
        if not _is_number(value) or value < 0 or (name == "disk_forecast_window_hours" and value == 0):
            errors.append(f"'{name}' must be a positive number{' or 0' if name == 'disk_forecast_hours' else ''}, "
                          f"got {value!r}")
    if _is_number(cfg.disk_forecast_hours) and cfg.disk_forecast_hours > 0 \
            and _is_number(cfg.disk_forecast_window_hours) and _is_number(cfg.poll_interval_seconds) \
            and cfg.disk_forecast_window_hours * 3600 < cfg.poll_interval_seconds * forecast.MIN_SAMPLES:
        warnings.append(
            f"'disk_forecast_window_hours' ({cfg.disk_forecast_window_hours}h) holds fewer than "
            f"{forecast.MIN_SAMPLES} polls at poll_interval_seconds={cfg.poll_interval_seconds} - "
            "the forecast will never have enough samples"
        )

    if not isinstance(cfg.runbooks, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v for k, v in cfg.runbooks.items()
    ):
        errors.append("'runbooks' must map category names to a runbook URL or text")
    else:
        for key in cfg.runbooks:
            if _normalize_category(key) not in _ROUTING_CATEGORIES and key != "default":
                warnings.append(
                    f"'runbooks' key '{key}' is not a category the watchdog produces "
                    f"({list(_ROUTING_CATEGORIES)} or 'default') - it will never be used"
                )
    if not isinstance(cfg.notify_on_recovery, bool):
        errors.append(f"'notify_on_recovery' must be true or false, got {cfg.notify_on_recovery!r}")


def runbook_for(cfg: WatchdogConfig, category: str) -> str:
    """The runbook configured for a category (or "default"), or ""."""
    runbooks = cfg.runbooks if isinstance(cfg.runbooks, dict) else {}
    wanted = _normalize_category(category)
    for key, value in runbooks.items():
        if isinstance(key, str) and _normalize_category(key) == wanted and isinstance(value, str):
            return value
    value = runbooks.get("default")
    return value if isinstance(value, str) else ""


def route_channels(cfg: WatchdogConfig, severity: str, category: str) -> list[str] | None:
    """Returns the channel names an alert of this severity/category should
    go to under `notification_routing`, or None for "every configured
    channel" (no routing configured, or no rule matched). The first
    matching rule wins. Malformed rules are skipped rather than raising,
    so a config typo can never stop an alert from going out at all."""
    rules = cfg.notification_routing if isinstance(cfg.notification_routing, list) else []
    wanted_category = _normalize_category(category)
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("channels"), list):
            continue
        severities = rule.get("severities")
        if severities and severity not in severities:
            continue
        categories = rule.get("categories")
        if categories and wanted_category not in {_normalize_category(c) for c in categories}:
            continue
        return [c for c in rule["channels"] if c in CHANNELS]
    return None


def suggest_threshold(category: str, cfg: WatchdogConfig) -> dict[str, Any] | None:
    """For a numeric-threshold category (cpu/mem/disk) that's flapping,
    suggests a concrete new threshold instead of just repeating the
    warning. Prefers a learned per-hour baseline (monitor/baseline.py,
    same math as --adaptive-thresholds) when trusted data exists for the
    current hour; otherwise falls back to a conservative static bump so
    there's still an actionable number even with no history yet. Returns
    None for non-numeric categories (e.g. 'service', 'network') where
    there's no single threshold to change."""
    if category not in ("cpu", "mem", "disk"):
        return None
    threshold_attr = f"{category}_threshold"
    current = getattr(cfg, threshold_attr, None)
    if not isinstance(current, (int, float)) or isinstance(current, bool):
        return None

    try:
        from monitor import baseline
        hour = datetime.now(timezone.utc).hour
        adaptive = baseline.get_adaptive_threshold(category, hour, current)
        if adaptive > current:
            return {
                "metric": category,
                "current_threshold": current,
                "suggested_threshold": round(adaptive, 1),
                "source": "baseline",
            }
    except Exception:
        pass

    # No trusted baseline yet - a conservative static bump, capped at 98,
    # so the suggestion is never itself an unreasonable "never alert" value.
    bumped = min(current + 5, 98.0)
    if bumped <= current:
        return None
    return {
        "metric": category,
        "current_threshold": current,
        "suggested_threshold": bumped,
        "source": "static-bump",
    }


_WEEKDAY_ABBREVS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def in_quiet_hours(timestamp: str, quiet_hours: list[dict[str, Any]]) -> bool:
    """Returns True if `timestamp` (ISO-8601) falls within any configured
    quiet-hours window - a recurring daily UTC time range (e.g. a known
    nightly batch job) during which breaches are still detected, reported,
    and indexed as normal, but the outbound notification is suppressed.
    Each window is {"start": "HH:MM", "end": "HH:MM", "days": [...]} -
    "days" is optional (defaults to every day; values are lowercase
    3-letter weekday abbreviations "mon".."sun"). A window that wraps
    midnight (start > end, e.g. 23:00-02:00) is handled correctly.
    Malformed windows are skipped rather than raising, so a typo in one
    entry can't take down the watchdog."""
    if not quiet_hours:
        return False
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        return False

    weekday = _WEEKDAY_ABBREVS[dt.weekday()]
    minutes_now = dt.hour * 60 + dt.minute

    for window in quiet_hours:
        if not isinstance(window, dict):
            continue
        try:
            start_h, start_m = (int(x) for x in str(window["start"]).split(":"))
            end_h, end_m = (int(x) for x in str(window["end"]).split(":"))
        except (KeyError, ValueError):
            continue

        days = window.get("days")
        if days and weekday not in days:
            continue

        start_min, end_min = start_h * 60 + start_m, end_h * 60 + end_m
        if start_min <= end_min:
            if start_min <= minutes_now < end_min:
                return True
        else:  # wraps midnight, e.g. 23:00 -> 02:00
            if minutes_now >= start_min or minutes_now < end_min:
                return True

    return False


# ---------------------------------------------------------------------------
# Metric collection (real, read-only - no shell exec required)
# ---------------------------------------------------------------------------

@dataclass
class Metrics:
    timestamp: str
    cpu_percent: float
    mem_percent: float
    disk_percent: float
    failed_services: list[str]
    # Names (with a short reason) of failed http/tcp checks, missing
    # watched processes, and the raw per-check results for /metrics.
    failed_checks: list[str] = field(default_factory=list)
    missing_processes: list[str] = field(default_factory=list)
    check_results: list[dict[str, Any]] = field(default_factory=list)
    # [{"path", "percent", "threshold"}] for extra_disk_paths, and
    # {path: hours until full or None} when the forecast is enabled.
    extra_disks: list[dict[str, Any]] = field(default_factory=list)
    disk_forecasts: dict[str, Any] = field(default_factory=dict)

    def breaches(self, cfg: WatchdogConfig) -> dict[str, bool]:
        cpu_threshold = cfg.cpu_threshold
        mem_threshold = cfg.mem_threshold
        disk_threshold = cfg.disk_threshold

        if cfg.adaptive_thresholds:
            # Never let a baseline/parsing problem break breach detection -
            # worst case, we silently fall back to the static thresholds.
            try:
                from monitor import baseline
                hour = datetime.fromisoformat(self.timestamp.replace("Z", "+00:00")).hour
                cpu_threshold = baseline.get_adaptive_threshold("cpu", hour, cfg.cpu_threshold)
                mem_threshold = baseline.get_adaptive_threshold("mem", hour, cfg.mem_threshold)
                disk_threshold = baseline.get_adaptive_threshold("disk", hour, cfg.disk_threshold)
            except Exception:
                pass

        return {
            "cpu": self.cpu_percent >= cpu_threshold,
            "mem": self.mem_percent >= mem_threshold,
            "disk": self.disk_percent >= disk_threshold
            or any(d["percent"] >= d["threshold"] for d in self.extra_disks if d.get("percent") is not None),
            "service": bool(self.failed_services),
            "endpoint": self._endpoint_breached(),
            "process": bool(self.missing_processes),
            "certificate": any(not r.get("ok") and r.get("type") == "tls" for r in self.check_results),
            "disk_forecast": _is_number(cfg.disk_forecast_hours) and cfg.disk_forecast_hours > 0 and any(
                _is_number(h) and h <= cfg.disk_forecast_hours for h in self.disk_forecasts.values()
            ),
        }

    def disk_summary(self, cfg: WatchdogConfig) -> str:
        """One line per watched filesystem, with the forecast if known."""
        rows = [(cfg.disk_path, self.disk_percent, cfg.disk_threshold)]
        rows += [(d["path"], d.get("percent"), d["threshold"]) for d in self.extra_disks]
        parts = []
        for path, percent, threshold in rows:
            text = f"{path} {percent:.1f}% (threshold {threshold:.0f}%)" if percent is not None \
                else f"{path} unavailable"
            hours = self.disk_forecasts.get(path)
            if _is_number(hours):
                text += f", full in ~{hours:.1f}h at the current rate"
            parts.append(text)
        return "; ".join(parts)

    def _endpoint_breached(self) -> bool:
        if not self.check_results:
            return bool(self.failed_checks)
        return any(not r.get("ok") and r.get("type") != "tls" for r in self.check_results)


def _read_cgroup_file(root: Path, name: str) -> str:
    return (root / name).read_text().strip()


def cgroup_version(root: Path) -> int | None:
    """2 for a unified cgroup v2 hierarchy, 1 for a legacy per-controller
    v1 hierarchy, None if neither is readable under `root`."""
    if (root / "cpu.stat").is_file() and (root / "memory.current").is_file():
        return 2
    if (root / "memory" / "memory.usage_in_bytes").is_file():
        return 1
    return None


def _v1_controller_dir(root: Path, controller: str) -> Path:
    # Distros mount cpu and cpuacct either separately or combined.
    for name in (controller, "cpu,cpuacct", "cpuacct,cpu"):
        if (root / name).is_dir():
            return root / name
    return root / controller


def _cgroup_cpu_usage_usec(root: Path) -> int:
    if cgroup_version(root) == 1:
        nanoseconds = int(_read_cgroup_file(_v1_controller_dir(root, "cpuacct"), "cpuacct.usage"))
        return nanoseconds // 1000
    for line in _read_cgroup_file(root, "cpu.stat").splitlines():
        key, _, value = line.partition(" ")
        if key == "usage_usec":
            return int(value)
    raise ValueError("cpu.stat has no usage_usec line")


def _cgroup_cpu_limit(root: Path) -> float:
    """Number of CPUs this cgroup may use (its CFS quota / period), or
    every CPU on the machine when unlimited or unreadable."""
    try:
        if cgroup_version(root) == 1:
            cpu_dir = _v1_controller_dir(root, "cpu")
            quota = int(_read_cgroup_file(cpu_dir, "cpu.cfs_quota_us"))
            period = int(_read_cgroup_file(cpu_dir, "cpu.cfs_period_us"))
            if quota > 0 and period > 0:
                return quota / period
        else:
            quota, _, period = _read_cgroup_file(root, "cpu.max").partition(" ")
            if quota != "max":
                limit = int(quota) / int(period or 100000)
                if limit > 0:
                    return limit
    except (OSError, ValueError):
        pass
    return float(os.cpu_count() or 1)


def read_cgroup_cpu_percent(
    root: Path, interval: float = 1.0, _sleep: Any = None, _monotonic: Any = None,
) -> float:
    """CPU usage of a cgroup (v2 or v1) as a percentage of its CPU limit,
    sampled over `interval` seconds (the same 1s psutil.cpu_percent uses).
    100% means the cgroup is using its whole quota. `_sleep`/`_monotonic`
    are injectable for tests."""
    sleep = _sleep or time.sleep
    monotonic = _monotonic or time.monotonic
    start_usage, start_t = _cgroup_cpu_usage_usec(root), monotonic()
    sleep(interval)
    end_usage, end_t = _cgroup_cpu_usage_usec(root), monotonic()
    elapsed_usec = max((end_t - start_t) * 1_000_000, 1.0)
    percent = (end_usage - start_usage) / (elapsed_usec * _cgroup_cpu_limit(root)) * 100
    return round(min(max(percent, 0.0), 100.0), 1)


def _host_memory_total() -> int:
    if PSUTIL_AVAILABLE:
        return int(psutil.virtual_memory().total)
    return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")


def read_cgroup_mem_percent(root: Path) -> float:
    """Memory usage of a cgroup (v2 or v1) as a percentage of its limit.
    Like `docker stats`, reclaimable page cache (inactive_file) is not
    counted as used. An unlimited cgroup (v2 "max", or v1's huge sentinel
    value) is measured against total host memory."""
    version = cgroup_version(root)
    if version == 1:
        mem_dir = root / "memory"
        current = int(_read_cgroup_file(mem_dir, "memory.usage_in_bytes"))
        stat_dir, inactive_key = mem_dir, "total_inactive_file"
        raw_limit = _read_cgroup_file(mem_dir, "memory.limit_in_bytes")
    else:
        current = int(_read_cgroup_file(root, "memory.current"))
        stat_dir, inactive_key = root, "inactive_file"
        raw_limit = _read_cgroup_file(root, "memory.max") if (root / "memory.max").exists() else "max"
    try:
        for line in _read_cgroup_file(stat_dir, "memory.stat").splitlines():
            key, _, value = line.partition(" ")
            if key == inactive_key:
                current = max(current - int(value), 0)
                break
    except (OSError, ValueError):
        pass
    host_total = _host_memory_total()
    limit = host_total if raw_limit == "max" else min(int(raw_limit), host_total)
    return round(current / limit * 100, 1) if limit > 0 else 0.0


_cgroup_fallback_warned = False


def collect_metrics(cfg: WatchdogConfig) -> Metrics:
    global _cgroup_fallback_warned
    if not PSUTIL_AVAILABLE:
        raise RuntimeError("psutil is required for the watchdog (`pip install psutil`)")

    cpu = mem = None
    if cfg.metrics_source == "cgroup":
        root = Path(cfg.cgroup_root)
        try:
            cpu = read_cgroup_cpu_percent(root)
            mem = read_cgroup_mem_percent(root)
        except (OSError, ValueError) as exc:
            cpu = mem = None
            if not _cgroup_fallback_warned:
                print(f"  !! cgroup metrics unavailable under {root} ({exc}) - using host-wide metrics")
                _cgroup_fallback_warned = True
    if cpu is None or mem is None:
        cpu = psutil.cpu_percent(interval=1)
        mem = psutil.virtual_memory().percent
    disk = psutil.disk_usage(cfg.disk_path).percent
    timestamp = datetime.now(timezone.utc).isoformat()

    extra_disks: list[dict[str, Any]] = []
    for entry in normalize_extra_disks(cfg):
        try:
            percent: float | None = psutil.disk_usage(entry["path"]).percent
        except (OSError, ValueError):
            percent = None  # unmounted / missing - reported, never a breach
        extra_disks.append({**entry, "percent": percent})

    disk_forecasts: dict[str, Any] = {}
    if _is_number(cfg.disk_forecast_hours) and cfg.disk_forecast_hours > 0:
        usage = {cfg.disk_path: disk}
        usage.update({d["path"]: d["percent"] for d in extra_disks if d["percent"] is not None})
        window = cfg.disk_forecast_window_hours if _is_number(cfg.disk_forecast_window_hours) else 6
        disk_forecasts = forecast.forecast(usage, timestamp, window)

    failed: list[str] = []
    if cfg.watched_services:
        for svc in cfg.watched_services:
            try:
                result = subprocess.run(
                    ["systemctl", "is-failed", svc],
                    capture_output=True, text=True, timeout=5,
                )
                if result.stdout.strip() == "failed":
                    failed.append(svc)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass  # systemd not available (e.g. macOS, containers) - skip gracefully

    check_results: list[dict[str, Any]] = []
    missing: list[str] = []
    try:
        check_results = endpoint_checks.run_checks(cfg.http_checks, cfg.tcp_checks, cfg.tls_checks, cfg.dns_checks)
    except Exception as exc:  # noqa: BLE001 - a broken check must not stop CPU/mem/disk monitoring
        print(f"  !! endpoint checks failed to run: {exc}")
    try:
        missing = endpoint_checks.find_missing_processes(cfg.watched_processes)
    except Exception as exc:  # noqa: BLE001
        print(f"  !! process checks failed to run: {exc}")

    return Metrics(
        timestamp=timestamp,
        cpu_percent=cpu,
        mem_percent=mem,
        disk_percent=disk,
        failed_services=failed,
        failed_checks=[f"{r['name']}: {r['detail']}" for r in check_results if not r["ok"]],
        missing_processes=missing,
        check_results=check_results,
        extra_disks=extra_disks,
        disk_forecasts=disk_forecasts,
    )


# ---------------------------------------------------------------------------
# Dead-man's switch heartbeat
# ---------------------------------------------------------------------------

_last_heartbeat_at = 0.0


def heartbeat_target(cfg: WatchdogConfig) -> str:
    url = cfg.heartbeat_url if isinstance(cfg.heartbeat_url, str) else ""
    return url or os.environ.get("HERMES_HEARTBEAT_URL", "")


def send_heartbeat(cfg: WatchdogConfig, force: bool = False, quiet: bool = False) -> bool:
    """Pings the configured heartbeat URL (an HTTP GET, no body, no data
    about the host) to say "the watchdog completed a check". Rate-limited
    to once per heartbeat_interval_seconds within one process. Returns
    True if a ping was sent successfully. Never raises - a heartbeat
    monitor being down must not affect monitoring itself."""
    global _last_heartbeat_at
    url = heartbeat_target(cfg)
    if not url or not url.startswith(("http://", "https://")):
        return False
    interval = cfg.heartbeat_interval_seconds if isinstance(cfg.heartbeat_interval_seconds, int) else 300
    now = time.monotonic()
    if not force and _last_heartbeat_at and now - _last_heartbeat_at < interval:
        return False
    _last_heartbeat_at = now
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": f"hermes-incident-commander/{__version__}"}, method="GET",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if not quiet:
            print(f"  !! Heartbeat to {url.split('?')[0]} failed: {exc}")
        return False


def _maybe_update_baseline(cfg: WatchdogConfig, metrics: Metrics) -> None:
    """Feeds this poll's sample into monitor/baseline.py's per-hour running
    stats, if `adaptive_thresholds` is enabled. Never lets a baseline
    problem interrupt monitoring."""
    if not cfg.adaptive_thresholds:
        return
    try:
        from monitor import baseline
        hour = datetime.fromisoformat(metrics.timestamp.replace("Z", "+00:00")).hour
        baseline.update_baseline(
            {"cpu": metrics.cpu_percent, "mem": metrics.mem_percent, "disk": metrics.disk_percent},
            hour,
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Claude-based triage (analysis only - no tool use, no shell access for the model)
# ---------------------------------------------------------------------------

TRIAGE_SYSTEM_PROMPT = """You are Hermes Incident Commander, an SRE assistant performing
remote triage from a metrics snapshot. You do NOT have direct shell access - you only see
the numbers provided. Respond with ONLY a JSON object (no markdown fences, no prose)
with exactly these keys:

{
  "severity": "P0" | "P1" | "P2" | "P3",
  "category": "cpu" | "memory" | "disk" | "service" | "network" | "docker",
  "root_cause_hypothesis": "<one or two sentences>",
  "recommended_actions": ["<short imperative action>", "..."],
  "report_markdown": "<a full post-incident report in markdown, following the standard
      Hermes Incident Commander template: Date, Severity, Duration, Impact, Timeline,
      Root Cause, Remediation Steps, Prevention, Metrics>"
}"""


def triage_with_claude(metrics: Metrics, breaches: dict[str, bool], cfg: WatchdogConfig) -> dict[str, Any]:
    if not ANTHROPIC_AVAILABLE:
        raise RuntimeError("anthropic SDK is required (`pip install anthropic`)")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError("Set ANTHROPIC_API_KEY to use Claude-based triage")

    client = anthropic.Anthropic(api_key=api_key)
    breached = [k for k, v in breaches.items() if v]

    user_prompt = (
        f"Metrics snapshot at {metrics.timestamp}:\n"
        f"- CPU usage: {metrics.cpu_percent:.1f}% (threshold {cfg.cpu_threshold:.0f}%)\n"
        f"- Memory usage: {metrics.mem_percent:.1f}% (threshold {cfg.mem_threshold:.0f}%)\n"
        f"- Disk usage: {metrics.disk_summary(cfg)}\n"
        f"- Failed systemd services: {metrics.failed_services or 'none'}\n"
        f"- Failed HTTP/TCP/TLS/DNS checks: {metrics.failed_checks or 'none'} "
        f"(use category \"network\" if these are the main problem; an expiring or invalid TLS "
        f"certificate is usually P2, P1 if it has already expired)\n"
        f"- Watched processes not running: {metrics.missing_processes or 'none'} "
        f"(use category \"service\" if these are the main problem)\n"
        f"- Breached thresholds (sustained for {cfg.consecutive_breaches_required} consecutive "
        f"checks): {breached}\n\n"
        f"Recommended actions may only reference these allow-listed operations - do not "
        f"invent others: restart one of {cfg.remediation_allowlist.get('restart_services', [])}, "
        f"or clean old files in one of {cfg.remediation_allowlist.get('clean_log_dirs', [])}.\n"
        f"Produce the JSON object now."
    )

    response = client.messages.create(
        model=cfg.model,
        max_tokens=1500,
        system=TRIAGE_SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    )

    text = "".join(b.text for b in response.content if b.type == "text").strip()
    for fence in ("```json", "```"):
        text = text.removeprefix(fence)
    text = text.removesuffix("```")
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Fall back to a minimal structured result rather than crashing the loop
        return {
            "severity": "P2",
            "category": "unknown",
            "root_cause_hypothesis": "Model response was not valid JSON; see raw_response.",
            "recommended_actions": [],
            "report_markdown": f"# Incident Report (fallback)\n\nRaw model response:\n\n{text}",
            "raw_response": text,
        }


_CATEGORY_BY_BREACH_KEY = {
    "service": "service", "process": "service", "endpoint": "network", "certificate": "network",
    "disk_forecast": "disk",
    "disk": "disk", "mem": "memory", "cpu": "cpu",
}
_FALLBACK_BREACH_ORDER = ("service", "process", "endpoint", "certificate", "disk", "disk_forecast", "mem", "cpu")


def fallback_diagnosis(metrics: Metrics, breaches: dict[str, bool], reason: str) -> dict[str, Any]:
    """A rule-based diagnosis used when Claude triage is unavailable (no
    API key, network/API error, rate limit). The incident is still
    recorded, indexed and paged - an outage of the triage model must never
    mean an outage of the alert itself. Severity is deliberately
    conservative: a failed watched service, a missing watched process or a
    failed endpoint check is P1, a resource threshold is P2. `recommended_actions` is always empty, so auto-remediation never
    runs on a fallback diagnosis."""
    breached = [k for k in _FALLBACK_BREACH_ORDER if breaches.get(k)]
    category = _CATEGORY_BY_BREACH_KEY.get(breached[0], "unknown") if breached else "unknown"
    severity = "P1" if {"service", "process", "endpoint"} & set(breached) else "P2"
    summary = (
        f"Thresholds breached: {', '.join(breached) or 'none'} "
        f"(cpu={metrics.cpu_percent:.1f}%, mem={metrics.mem_percent:.1f}%, "
        f"disk={metrics.disk_percent:.1f}%, failed services={metrics.failed_services or 'none'}"
        + (f", failed checks={metrics.failed_checks}" if metrics.failed_checks else "")
        + (f", missing processes={metrics.missing_processes}" if metrics.missing_processes else "")
        + ")."
    )
    return {
        "severity": severity,
        "category": category,
        "root_cause_hypothesis": f"Claude triage unavailable ({reason}). {summary}",
        "recommended_actions": [],
        "report_markdown": (
            f"# Incident Report (rule-based fallback)\n\n"
            f"**Date**: {metrics.timestamp}\n"
            f"**Severity**: {severity}\n\n"
            f"Claude triage was unavailable for this incident: {reason}\n\n"
            f"## Metrics\n"
            f"- CPU: {metrics.cpu_percent:.1f}%\n"
            f"- Memory: {metrics.mem_percent:.1f}%\n"
            f"- Disk: {metrics.disk_percent:.1f}%\n"
            f"- Failed services: {metrics.failed_services or 'none'}\n"
            f"- Failed endpoint checks: {metrics.failed_checks or 'none'}\n"
            f"- Missing processes: {metrics.missing_processes or 'none'}\n"
            f"- Breached: {', '.join(breached) or 'none'}\n\n"
            f"No automatic remediation is attempted on a fallback diagnosis."
        ),
        "triage_fallback": True,
    }


def safe_triage(metrics: Metrics, breaches: dict[str, bool], cfg: WatchdogConfig) -> dict[str, Any]:
    """triage_with_claude(), but never raises - see fallback_diagnosis()."""
    try:
        return triage_with_claude(metrics, breaches, cfg)
    except Exception as exc:  # noqa: BLE001 - any triage failure must degrade, not crash
        reason = f"{type(exc).__name__}: {exc}"[:300]
        print(f"  !! Claude triage failed ({reason}) - using rule-based fallback diagnosis")
        return fallback_diagnosis(metrics, breaches, reason)


# ---------------------------------------------------------------------------
# Safe, allow-listed remediation - NEVER arbitrary shell execution
# ---------------------------------------------------------------------------

def safe_remediate(diagnosis: dict[str, Any], cfg: WatchdogConfig, dry_run: bool = False) -> list[str]:
    """Execute only actions that match the allow-list. Returns a list of
    human-readable descriptions of what was actually done (or, in dry-run
    mode, what *would* be done - nothing is executed or deleted)."""
    performed: list[str] = []
    if not cfg.auto_remediate and not dry_run:
        return performed

    actions = diagnosis.get("recommended_actions", [])
    restart_allowed = set(cfg.remediation_allowlist.get("restart_services", []))
    clean_allowed = cfg.remediation_allowlist.get("clean_log_dirs", [])
    max_age_days = cfg.remediation_allowlist.get("max_log_age_days", 14)

    for action in actions:
        action_lower = action.lower()

        for svc in restart_allowed:
            if svc.lower() in action_lower and "restart" in action_lower:
                if dry_run:
                    performed.append(f"[DRY RUN] Would restart allow-listed service: {svc}")
                    continue
                try:
                    subprocess.run(["systemctl", "restart", svc], timeout=15, check=False)
                    performed.append(f"Restarted allow-listed service: {svc}")
                except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                    performed.append(f"Failed to restart {svc}: {exc}")

        for log_dir in clean_allowed:
            if log_dir in action or "clean" in action_lower or "log" in action_lower:
                removed = _clean_old_files(log_dir, max_age_days, dry_run=dry_run)
                if removed:
                    verb = "Would remove" if dry_run else "Removed"
                    prefix = "[DRY RUN] " if dry_run else ""
                    performed.append(
                        f"{prefix}{verb} {removed} file(s) older than {max_age_days}d from {log_dir}"
                    )

    return performed


def _clean_old_files(directory: str, max_age_days: int, dry_run: bool = False) -> int:
    path = Path(directory)
    if not path.exists() or not path.is_dir():
        return 0
    cutoff = time.time() - max_age_days * 86400
    matched = 0
    for f in path.glob("*.log*"):
        try:
            if f.is_file() and f.stat().st_mtime < cutoff:
                if not dry_run:
                    f.unlink()
                matched += 1
        except OSError:
            continue
    return matched


# ---------------------------------------------------------------------------
# PagerDuty open-incident tracking (so we know what to resolve, and when)
# ---------------------------------------------------------------------------

def _load_open_incidents() -> dict[str, str]:
    """Maps a breach key (cpu/mem/disk/service) to the PagerDuty dedup_key
    currently open for it. Persisted to disk so it survives across
    `--once` invocations from cron, not just within one `watch_forever`."""
    if not OPEN_INCIDENTS_FILE.exists():
        return {}
    try:
        return json.loads(OPEN_INCIDENTS_FILE.read_text()) or {}
    except (json.JSONDecodeError, OSError):
        return {}


def _save_open_incidents(open_incidents: dict[str, str]) -> None:
    INCIDENT_DIR.mkdir(parents=True, exist_ok=True)
    OPEN_INCIDENTS_FILE.write_text(json.dumps(open_incidents))


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_json_dict(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def _resolve_recovered_breaches(
    breaches: dict[str, bool],
    notifier: Notifier,
    quiet: bool = False,
    timestamp: str | None = None,
    cfg: WatchdogConfig | None = None,
) -> dict[str, str]:
    """Compares current breaches against the persisted open-incidents file
    and resolves any PagerDuty incident whose breach has recovered. Each
    recovery is also logged to recoveries.jsonl (with how long the breach
    lasted, when known) for the digest's time-to-recover figures, and -
    with `notify_on_recovery` - announced. Returns the (possibly updated)
    open-incidents mapping."""
    open_incidents = _load_open_incidents()
    recovered: dict[str, list[str]] = {}
    for key, is_breached in breaches.items():
        if not is_breached and key in open_incidents:
            dedup_key = open_incidents.pop(key)
            recovered.setdefault(dedup_key, []).append(key)
            if notifier.pagerduty_routing_key:
                notifier.resolve_pagerduty_event(dedup_key)
                if not quiet:
                    print(f"  -> PagerDuty incident resolved: {dedup_key}")
    if recovered:
        _save_open_incidents(open_incidents)
        try:
            _record_recoveries(recovered, open_incidents, notifier, timestamp, cfg, quiet)
        except Exception as exc:  # noqa: BLE001 - recovery bookkeeping must never stop monitoring
            if not quiet:
                print(f"  !! could not record recovery ({exc}) - monitoring continues")
    return open_incidents


def _record_recoveries(
    recovered: dict[str, list[str]],
    open_incidents: dict[str, str],
    notifier: Notifier,
    timestamp: str | None,
    cfg: WatchdogConfig | None,
    quiet: bool,
) -> None:
    open_since = _load_json_dict(OPEN_SINCE_FILE)
    acks = _load_json_dict(ACKS_FILE)
    resolved_at = timestamp or datetime.now(timezone.utc).isoformat()
    end = _parse_iso(resolved_at)
    still_open = set(open_incidents.values())

    with open(RECOVERIES_LOG, "a") as log:
        for dedup_key, keys in recovered.items():
            starts = [_parse_iso(open_since.pop(k, "")) for k in keys]
            starts = [t for t in starts if t is not None]
            opened = min(starts) if starts else None
            duration = round((end - opened).total_seconds() / 60, 1) if opened and end else None
            category = _CATEGORY_BY_BREACH_KEY.get(keys[0], keys[0])
            log.write(json.dumps({
                "timestamp": resolved_at,
                "dedup_key": dedup_key,
                "keys": sorted(keys),
                "category": category,
                "opened_at": opened.isoformat() if opened else None,
                "duration_minutes": duration,
            }) + "\n")
            record_recovery()
            if dedup_key not in still_open:
                acks.pop(dedup_key, None)
            if cfg is not None and cfg.notify_on_recovery is True:
                _notify_recovery(cfg, notifier, category, keys, opened, duration, resolved_at, quiet)

    _save_json_dict(OPEN_SINCE_FILE, open_since)
    _save_json_dict(ACKS_FILE, acks)


def _notify_recovery(
    cfg: WatchdogConfig,
    notifier: Notifier,
    category: str,
    keys: list[str],
    opened: datetime | None,
    duration: float | None,
    resolved_at: str,
    quiet: bool,
) -> None:
    """The optional "back to normal" message. Never pages PagerDuty (the
    PagerDuty incident is resolved separately), follows routing, and is
    skipped - not queued - during quiet hours, maintenance, or when the
    rate limit is reached."""
    if not notifier.configured:
        return
    if in_quiet_hours(resolved_at, cfg.quiet_hours) or _maintenance_at(resolved_at) is not None:
        return
    routed = route_channels(cfg, "P3", category)
    channels = [c for c in (routed if routed is not None else list(CHANNELS)) if c != "pagerduty"]
    if not channels:
        return
    allowed, _ = _rate_limit_allows(cfg, "P3", resolved_at)
    if not allowed:
        record_suppressed_notification("rate_limit")
        return
    lasted = f" after {duration:.0f} min" if duration is not None else ""
    since = f" (since {opened.isoformat()})" if opened else ""
    detail = f"{', '.join(sorted(keys))} back to normal{lasted}{since}."
    notifier.send(detail, title=f"✅ RECOVERED - {category}", channels=channels)
    if not quiet:
        print(f"  -> Recovery notification sent: {category}{lasted}")


def _record_open_incident(
    breached_keys: list[str], open_incidents: dict[str, str], timestamp: str | None = None,
) -> str:
    """Registers a new PagerDuty dedup_key for the given breach keys and
    persists it (plus when each key started, for time-to-recover). Returns
    the dedup_key to pass to notifier.send_alert()."""
    dedup_key = "hermes-ic-" + "-".join(sorted(breached_keys))
    for key in breached_keys:
        open_incidents[key] = dedup_key
    _save_open_incidents(open_incidents)
    if timestamp:
        try:
            open_since = _load_json_dict(OPEN_SINCE_FILE)
            for key in breached_keys:
                open_since.setdefault(key, timestamp)
            _save_json_dict(OPEN_SINCE_FILE, open_since)
        except OSError:  # best effort: only time-to-recover depends on it
            pass
    return dedup_key


def _load_pending_quiet_notices(path: Path | None = None) -> dict[str, Any]:
    """Tracks categories whose notification was suppressed because a
    breach started inside a quiet-hours window, so a single "still
    ongoing" notification can be sent on the first poll after the window
    closes rather than staying silent indefinitely. `path` is resolved
    fresh on every call (not bound at import time) so it can be
    monkeypatched in tests."""
    path = path if path is not None else PENDING_QUIET_FILE
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _save_pending_quiet_notices(data: dict[str, Any], path: Path | None = None) -> None:
    path = path if path is not None else PENDING_QUIET_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


# ---------------------------------------------------------------------------
# P0 escalation / re-notify tracking
# ---------------------------------------------------------------------------

def _load_escalations(path: Path | None = None) -> dict[str, Any]:
    """Maps a PagerDuty-style dedup_key to the state of an open P0 incident
    that may need reminder notifications: {"keys", "category",
    "first_seen", "last_notified", "reminders", "report"}. `path` is
    resolved fresh on every call so it can be monkeypatched in tests."""
    path = path if path is not None else ESCALATION_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _save_escalations(data: dict[str, Any], path: Path | None = None) -> None:
    path = path if path is not None else ESCALATION_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def _parse_iso(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _track_p0_escalation(
    cfg: WatchdogConfig,
    dedup_key: str,
    breach_keys: list[str],
    category: str,
    timestamp: str,
    notified: bool,
    report_path: Path,
) -> None:
    """Starts (or refreshes) escalation tracking for a P0 incident. A
    brand-new entry keeps its `first_seen`; `last_notified` only moves
    forward when a notification actually went out, so a suppressed page
    (quiet hours, flapping throttle) still becomes eligible for a reminder
    once the suppression ends. No-op when p0_renotify_minutes is 0."""
    if not isinstance(cfg.p0_renotify_minutes, int) or cfg.p0_renotify_minutes <= 0:
        return
    try:
        state = _load_escalations()
        entry = state.get(dedup_key)
        if entry is None:
            entry = {
                "keys": sorted(breach_keys),
                "category": category,
                "first_seen": timestamp,
                "last_notified": timestamp if notified else None,
                "reminders": 0,
                "report": str(report_path),
            }
        else:
            entry["keys"] = sorted(set(entry.get("keys", [])) | set(breach_keys))
            entry["report"] = str(report_path)
            if notified:
                entry["last_notified"] = timestamp
        state[dedup_key] = entry
        _save_escalations(state)
        set_open_p0_escalations(len(state))
    except Exception:  # noqa: BLE001, S110 - never let escalation bookkeeping take down the watchdog
        pass


def _maintenance_at(timestamp: str) -> dict[str, Any] | None:
    """The maintenance window active at `timestamp`, if any. Also
    publishes hermes_watchdog_in_maintenance. Never raises."""
    try:
        window = maintenance.active_window(timestamp)
    except Exception:  # noqa: BLE001 - an unreadable state file must not stop monitoring
        window = None
    set_in_maintenance(window is not None)
    return window


def check_p0_escalations(
    metrics: Metrics,
    breaches: dict[str, bool],
    cfg: WatchdogConfig,
    notifier: Notifier,
    quiet: bool = False,
) -> list[str]:
    """Sends a reminder for every tracked P0 incident whose breach is still
    active and whose last notification is at least `p0_renotify_minutes`
    old, and forgets incidents whose breach has recovered. Reminders reuse
    the original diagnosis - no Claude call - and are suppressed (but not
    lost) inside quiet hours. Returns a description of each reminder sent.

    Called on every poll, after any new incident for that poll has been
    handled, so a poll that already paged normally never also sends a
    duplicate reminder."""
    sent: list[str] = []
    state = _load_escalations()
    if not state:
        set_open_p0_escalations(0)
        return sent

    now = _parse_iso(metrics.timestamp)
    changed = False
    acks = _load_json_dict(ACKS_FILE)

    for dedup_key in list(state):
        entry = state[dedup_key]
        keys = entry.get("keys", []) if isinstance(entry, dict) else []
        if not keys or not any(breaches.get(k) for k in keys):
            state.pop(dedup_key)  # recovered (or malformed) - stop tracking
            changed = True
            continue

        renotify_minutes = cfg.p0_renotify_minutes
        if not isinstance(renotify_minutes, int) or renotify_minutes <= 0 or now is None:
            continue
        if not notifier.configured or in_quiet_hours(metrics.timestamp, cfg.quiet_hours) \
                or _maintenance_at(metrics.timestamp) is not None:
            continue
        max_reminders = cfg.p0_renotify_max if isinstance(cfg.p0_renotify_max, int) else 0
        reminders = int(entry.get("reminders", 0))
        if max_reminders > 0 and reminders >= max_reminders:
            continue

        reference = _parse_iso(entry.get("last_notified") or entry.get("first_seen", ""))
        if reference is None or (now - reference).total_seconds() < renotify_minutes * 60:
            continue

        category = entry.get("category", "incident")
        if dedup_key in acks:
            continue  # acknowledged with `hermes-ic ack` - no more reminders
        channels = route_channels(cfg, "P0", category)
        if channels == []:
            continue
        allowed, rate_note = _rate_limit_allows(cfg, "P0", metrics.timestamp)
        if not allowed:
            record_suppressed_notification("rate_limit")
            continue

        first_seen = _parse_iso(entry.get("first_seen", ""))
        open_minutes = (now - first_seen).total_seconds() / 60 if first_seen else 0.0
        reminders += 1
        cap = f"/{max_reminders}" if max_reminders > 0 else ""
        notifier.send_alert(
            severity="P0",
            title_text=f"{category} still unresolved (reminder {reminders}{cap})",
            detail=rate_note + (
                f"P0 still unresolved after {open_minutes:.0f} min "
                f"(first seen {entry.get('first_seen', 'unknown')}).\n"
                f"Breached: {', '.join(keys)}\n"
                f"Report: {entry.get('report', 'n/a')}"
                + (f"\nRunbook: {runbook_for(cfg, category)}" if runbook_for(cfg, category) else "")
                + "\nAcknowledge with `hermes-ic ack " + dedup_key + "` to stop these reminders."
            ),
            dedup_key=dedup_key,
            channels=channels,
        )
        entry["reminders"] = reminders
        entry["last_notified"] = metrics.timestamp
        changed = True
        description = f"P0 reminder {reminders}{cap} sent for {dedup_key} ({open_minutes:.0f} min open)"
        sent.append(description)
        if not quiet:
            print(f"  -> {description}")

    if changed:
        _save_escalations(state)
    set_open_p0_escalations(len(state))
    return sent


# ---------------------------------------------------------------------------
# Notification rate limiting (incident-storm protection)
# ---------------------------------------------------------------------------

def _load_rate_state(path: Path | None = None) -> dict[str, Any]:
    path = path if path is not None else NOTIFY_RATE_FILE
    if not path.exists():
        return {"sent": [], "suppressed": 0, "suppressed_since": None}
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {"sent": [], "suppressed": 0, "suppressed_since": None}
    if not isinstance(data, dict):
        return {"sent": [], "suppressed": 0, "suppressed_since": None}
    data.setdefault("sent", [])
    data.setdefault("suppressed", 0)
    data.setdefault("suppressed_since", None)
    return data


def _save_rate_state(data: dict[str, Any], path: Path | None = None) -> None:
    path = path if path is not None else NOTIFY_RATE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def _rate_limit_allows(cfg: WatchdogConfig, severity: str, timestamp: str) -> tuple[bool, str]:
    """Decides whether a notification that is otherwise about to be sent
    may go out under `max_notifications_per_hour`, and records it if so.
    Returns (allowed, note): `note` is non-empty when earlier
    notifications were held back and this one should say so.

    Fails open: if the limit is off, the timestamp can't be parsed, or the
    state file can't be written, the notification is allowed - a
    bookkeeping problem must never be the reason a page is lost."""
    limit = cfg.max_notifications_per_hour
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        return True, ""
    now = _parse_iso(timestamp)
    if now is None:
        return True, ""
    try:
        state = _load_rate_state()
        cutoff = now.timestamp() - 3600
        sent = []
        for ts in state["sent"]:
            dt = _parse_iso(ts)
            if dt is not None and dt.timestamp() > cutoff:
                sent.append(ts)
        exempt = severity in (cfg.rate_limit_exempt_severities or [])
        if not exempt and len(sent) >= limit:
            state["sent"] = sent
            state["suppressed"] = int(state.get("suppressed") or 0) + 1
            state["suppressed_since"] = state.get("suppressed_since") or timestamp
            _save_rate_state(state)
            return False, ""
        note = ""
        if state.get("suppressed"):
            note = (
                f"{state['suppressed']} other notification(s) were held back by "
                f"max_notifications_per_hour={limit} since {state.get('suppressed_since')} - "
                "every incident is still in the reports and the dashboard.\n"
            )
        sent.append(timestamp)
        _save_rate_state({"sent": sent, "suppressed": 0, "suppressed_since": None})
        return True, note
    except Exception:  # noqa: BLE001 - fail open, see docstring
        return True, ""


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def write_incident(
    metrics: Metrics,
    diagnosis: dict[str, Any],
    performed_actions: list[str],
    flap_info: dict[str, Any] | None = None,
    cfg: WatchdogConfig | None = None,
) -> Path:
    INCIDENT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    category = diagnosis.get("category", "unknown")
    slug = f"{ts}-{category}"
    report_path = INCIDENT_DIR / f"{slug}.md"

    # Best-effort flapping check: never let this block writing the report.
    # A caller that already ran flapping.record_and_check() for this same
    # incident (run_once does, so it can also throttle notifications) can
    # pass the result in via `flap_info` instead of it being recorded twice.
    if flap_info is None:
        flap_info = {"is_flapping": False, "count": 1, "window_minutes": 0, "flap_threshold": 3}
        try:
            from monitor import flapping
            flap_info = flapping.record_and_check(category, metrics.timestamp)
        except Exception:
            pass

    def _ordinal(n: int) -> str:
        if 10 <= n % 100 <= 20:
            suffix = "th"
        else:
            suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
        return f"{n}{suffix}"

    body = diagnosis.get("report_markdown", "").strip()
    if flap_info["is_flapping"]:
        suggestion_line = ""
        if cfg is not None:
            suggestion = suggest_threshold(category, cfg)
            if suggestion is not None:
                basis = (
                    "your observed load at this hour" if suggestion["source"] == "baseline"
                    else "a conservative bump - not enough baseline history yet to be more precise"
                )
                suggestion_line = (
                    f"> 💡 **Suggested fix**: raise `{suggestion['metric']}_threshold` from "
                    f"{suggestion['current_threshold']:g} to {suggestion['suggested_threshold']:g} "
                    f"in your config ({basis}), or enable `--adaptive-thresholds` so this "
                    f"adjusts automatically.\n\n"
                )
        body = (
            f"> ⚠️ **FLAPPING DETECTED**: this is the {_ordinal(flap_info['count'])} `{category}` "
            f"incident in the last {flap_info['window_minutes']} minutes. This usually means "
            f"either the root cause isn't actually being fixed, or the threshold for this "
            f"metric is tuned too tight for normal load (see `--adaptive-thresholds` in "
            f"README.md).\n\n"
        ) + suggestion_line + body
    if performed_actions:
        body += "\n\n## Auto-Remediation Performed\n" + "\n".join(f"- {a}" for a in performed_actions)
    else:
        body += "\n\n## Auto-Remediation Performed\nNone (observe-only mode, or nothing matched the allow-list)."

    runbook = runbook_for(cfg, category) if cfg is not None else ""
    if runbook:
        body += f"\n\n## Runbook\n{runbook}"

    report_path.write_text(body + "\n")

    if flap_info["is_flapping"]:
        print(
            f"  ⚠️  FLAPPING: {flap_info['count']} '{category}' incidents in the last "
            f"{flap_info['window_minutes']} min - see {report_path.name}"
        )

    # Structured JSONL record - consumed by monitor/dashboard.py
    with open(HISTORY_LOG, "a") as f:
        f.write(json.dumps({
            "timestamp": metrics.timestamp,
            "severity": diagnosis.get("severity", "P3"),
            "category": category,
            "cpu_percent": metrics.cpu_percent,
            "mem_percent": metrics.mem_percent,
            "disk_percent": metrics.disk_percent,
            "root_cause": diagnosis.get("root_cause_hypothesis", ""),
            "auto_remediated": bool(performed_actions),
            "actions": performed_actions,
            "report_file": str(report_path.name),
            "flapping": flap_info["is_flapping"],
            "failed_checks": metrics.failed_checks,
            "missing_processes": metrics.missing_processes,
        }) + "\n")

    # Best-effort: keep the local search index (monitor/incident_db.py) in
    # sync so "have we seen this before?" works without a separate cron job.
    # Never let a search-index problem take down the watchdog itself.
    try:
        from monitor import incident_db
        incident_db.sync()
    except Exception:
        pass

    return report_path


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def handle_incident(
    cfg: WatchdogConfig,
    notifier: Notifier,
    metrics: Metrics,
    breaches: dict[str, bool],
    alert_keys: list[str],
    open_incidents: dict[str, str],
    diagnosis: dict[str, Any],
    quiet: bool = False,
    dry_run: bool = False,
) -> Path:
    """Everything that happens once a breach has been triaged: allow-listed
    remediation, flapping bookkeeping, the report, PagerDuty dedup
    tracking, quiet-hours / flapping notification suppression, the
    "still ongoing after quiet hours" notice, and P0 escalation tracking.

    Shared by run_once() (cron / --once) and watch_forever() (the systemd
    service) so both modes behave identically. Before 2.9.0 only run_once()
    applied quiet hours and the flapping throttle, which meant the
    long-running service silently ignored them."""
    severity = diagnosis.get("severity", "P2")
    category = diagnosis.get("category", "unknown")

    performed = safe_remediate(diagnosis, cfg, dry_run=dry_run)

    # Computed once here (rather than inside write_incident) so both the
    # report text and the notification-throttling decision below see the
    # exact same count for this incident.
    flap_info = {"is_flapping": False, "count": 1, "window_minutes": 0, "flap_threshold": 3}
    try:
        from monitor import flapping
        flap_info = flapping.record_and_check(category, metrics.timestamp)
    except Exception:
        pass

    report_path = write_incident(metrics, diagnosis, performed, flap_info=flap_info, cfg=cfg)
    record_incident(severity)

    if dry_run:
        # Don't page anyone or open a PagerDuty incident for a test run - just
        # show what would have happened. The report is still written so you
        # can review Claude's full diagnosis.
        if not quiet:
            print("  [DRY RUN] No notification sent, no PagerDuty incident opened.")
            for action in performed:
                print(f"  {action}")
        return report_path

    dedup_key = _record_open_incident(alert_keys, open_incidents, metrics.timestamp)

    # Two independent reasons to still write the report and index the
    # incident, but not send an outbound notification: (1) a category that
    # already crossed the flapping threshold and was alerted on once - no
    # need to re-page for every additional repeat in the same window - and
    # (2) a configured quiet-hours window (e.g. a known nightly batch job).
    # Either one suppresses the page; the report and history.jsonl always
    # record every occurrence regardless.
    in_quiet_window = in_quiet_hours(metrics.timestamp, cfg.quiet_hours)
    maintenance_window = _maintenance_at(metrics.timestamp)
    # A maintenance window behaves like quiet hours for everything below,
    # including the "still ongoing" notice once it ends.
    is_currently_quiet = in_quiet_window or maintenance_window is not None
    update_latest_metrics(metrics, breaches, is_flapping=flap_info["is_flapping"], in_quiet_hours=in_quiet_window)

    suppress_reason: str | None = None
    suppress_kind: str | None = None
    if flap_info["is_flapping"] and flap_info["count"] > flap_info["flap_threshold"]:
        suppress_reason = (
            f"still flapping: {flap_info['count']} '{category}' "
            f"incidents in the last {flap_info['window_minutes']} min, already alerted once"
        )
        suppress_kind = "flapping"
    elif maintenance_window is not None:
        reason = maintenance_window.get("reason")
        suppress_reason = f"inside a maintenance window until {maintenance_window['until']}" + (
            f" ({reason})" if reason else ""
        )
        suppress_kind = "maintenance"
    elif in_quiet_window:
        suppress_reason = "inside a configured quiet-hours window"
        suppress_kind = "quiet_hours"

    # If we're still inside quiet hours, remember when this category first
    # started breaching so a "still ongoing" notification can go out the
    # moment the window closes, instead of staying silent until some
    # unrelated later poll happens to notice. If we've just come out of
    # quiet hours and this category was pending, this is that moment.
    pending_quiet = _load_pending_quiet_notices()
    resuming_after_quiet_hours = False
    since = ""
    if is_currently_quiet:
        pending_quiet.setdefault(category, {"since": metrics.timestamp})
        _save_pending_quiet_notices(pending_quiet)
    elif category in pending_quiet:
        resuming_after_quiet_hours = True
        since = pending_quiet.pop(category, {}).get("since", "an earlier quiet-hours window")
        _save_pending_quiet_notices(pending_quiet)

    channels = route_channels(cfg, severity, category)
    if suppress_reason is None and channels == []:
        suppress_reason = f"notification_routing sends {severity} '{category}' incidents to no channels"
        suppress_kind = "routing"

    rate_note = ""
    if suppress_reason is None and notifier.configured:
        allowed, rate_note = _rate_limit_allows(cfg, severity, metrics.timestamp)
        if not allowed:
            suppress_reason = (
                f"max_notifications_per_hour={cfg.max_notifications_per_hour} reached "
                "(incident storm protection)"
            )
            suppress_kind = "rate_limit"

    notified = False
    if notifier.configured and suppress_reason is None:
        detail = (
            f"{diagnosis.get('root_cause_hypothesis', 'See report for details.')}\n"
            f"Report: {report_path}"
            + (f"\nAuto-remediated: {', '.join(performed)}" if performed else "")
        )
        if resuming_after_quiet_hours:
            detail = (
                f"Ongoing since {since} (suppressed during quiet hours / maintenance - "
                f"this is the first notification now that the window has closed).\n"
            ) + detail
        runbook = runbook_for(cfg, category)
        if runbook:
            detail += f"\nRunbook: {runbook}"
        detail = rate_note + detail
        notifier.send_alert(
            severity=severity,
            title_text=category,
            detail=detail,
            dedup_key=dedup_key,
            channels=channels,
        )
        notified = True
    elif notifier.configured:
        record_suppressed_notification(suppress_kind or "other")
        if not quiet:
            print(f"  -> Notification suppressed ({suppress_reason} - see report)")

    if severity == "P0":
        _track_p0_escalation(
            cfg, dedup_key, alert_keys, category, metrics.timestamp, notified, report_path,
        )

    return report_path


def run_once(cfg: WatchdogConfig, notifier: Notifier, quiet: bool = False, dry_run: bool = False) -> Path | None:
    """Run a single check. Returns the incident report path if one was triggered."""
    metrics = collect_metrics(cfg)
    breaches = metrics.breaches(cfg)
    breached_any = any(breaches.values())
    update_latest_metrics(metrics, breaches)
    _maybe_update_baseline(cfg, metrics)
    _maintenance_at(metrics.timestamp)

    open_incidents = _resolve_recovered_breaches(breaches, notifier, quiet=quiet, timestamp=metrics.timestamp, cfg=cfg)

    if not quiet:
        print(
            f"[{metrics.timestamp}] cpu={metrics.cpu_percent:.1f}% "
            f"mem={metrics.mem_percent:.1f}% disk={metrics.disk_percent:.1f}% "
            f"failed_services={metrics.failed_services or 'none'} "
            + "".join(f"disk[{d['path']}]={d['percent']:.1f}% " for d in metrics.extra_disks
                      if d.get("percent") is not None)
            + (f"failed_checks={metrics.failed_checks} " if metrics.failed_checks else "")
            + (f"missing_processes={metrics.missing_processes} " if metrics.missing_processes else "")
            + f"breach={breached_any}"
        )

    if not breached_any:
        if not dry_run:
            check_p0_escalations(metrics, breaches, cfg, notifier, quiet=quiet)
            send_heartbeat(cfg, quiet=quiet)
        return None

    diagnosis = safe_triage(metrics, breaches, cfg)
    breached_keys = sorted(k for k, v in breaches.items() if v)
    report_path = handle_incident(
        cfg, notifier, metrics, breaches, breached_keys, open_incidents, diagnosis,
        quiet=quiet, dry_run=dry_run,
    )
    if not dry_run:
        check_p0_escalations(metrics, breaches, cfg, notifier, quiet=quiet)
        send_heartbeat(cfg, quiet=quiet)
    return report_path


def watch_forever(cfg: WatchdogConfig, notifier: Notifier, max_iterations: int | None = None) -> None:
    consecutive: dict[str, int] = {}
    last_incident_at: dict[str, float] = {}
    iterations = 0

    print(f"Hermes Watchdog {__version__} started. Observe-only" if not cfg.auto_remediate else
          f"Hermes Watchdog {__version__} started. Auto-remediation ENABLED (allow-listed actions only)")

    while True:
        metrics = collect_metrics(cfg)
        breaches = metrics.breaches(cfg)
        update_latest_metrics(metrics, breaches)
        _maybe_update_baseline(cfg, metrics)
        _maintenance_at(metrics.timestamp)

        print(
            f"[{metrics.timestamp}] cpu={metrics.cpu_percent:.1f}% "
            f"mem={metrics.mem_percent:.1f}% disk={metrics.disk_percent:.1f}% "
            f"failed_services={metrics.failed_services or 'none'}"
        )

        open_incidents = _resolve_recovered_breaches(breaches, notifier, timestamp=metrics.timestamp, cfg=cfg)

        fired_keys: list[str] = []
        for key, is_breached in breaches.items():
            if is_breached:
                consecutive[key] = consecutive.get(key, 0) + 1
            else:
                consecutive[key] = 0

            if consecutive[key] >= cfg.consecutive_breaches_required:
                now = time.time()
                cooled_down = now - last_incident_at.get(key, 0) > cfg.cooldown_minutes * 60
                if cooled_down:
                    fired_keys.append(key)
                    last_incident_at[key] = now
                    consecutive[key] = 0

        if fired_keys:
            diagnosis = safe_triage(metrics, breaches, cfg)
            report_path = handle_incident(
                cfg, notifier, metrics, breaches, fired_keys, open_incidents, diagnosis,
            )
            print(f"  -> Incident written: {report_path}")

        # Runs on every poll, not just ones that fired: the cooldown above
        # deliberately stops a still-breaching P0 from re-triggering, and
        # this is what makes sure it doesn't go quiet for the whole cooldown.
        check_p0_escalations(metrics, breaches, cfg, notifier)
        send_heartbeat(cfg)

        iterations += 1
        if max_iterations is not None and iterations >= max_iterations:
            break
        time.sleep(cfg.poll_interval_seconds)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# `hermes-ic ack` - acknowledge an open incident
# ---------------------------------------------------------------------------

def list_open_incidents() -> list[dict[str, Any]]:
    """Every open incident (grouped by dedup_key) with its breach keys,
    when it started, whether it's a tracked P0, and whether it has been
    acknowledged."""
    open_incidents = _load_open_incidents()
    open_since = _load_json_dict(OPEN_SINCE_FILE)
    acks = _load_json_dict(ACKS_FILE)
    escalations = _load_escalations()
    grouped: dict[str, list[str]] = {}
    for key, dedup_key in open_incidents.items():
        grouped.setdefault(dedup_key, []).append(key)
    for dedup_key in escalations:
        grouped.setdefault(dedup_key, list(escalations[dedup_key].get("keys", [])))
    rows = []
    for dedup_key, keys in sorted(grouped.items()):
        starts = [t for t in (open_since.get(k) for k in keys) if t]
        esc = escalations.get(dedup_key, {})
        rows.append({
            "dedup_key": dedup_key,
            "keys": sorted(keys),
            "category": _CATEGORY_BY_BREACH_KEY.get(min(keys), min(keys)) if keys else "unknown",
            "since": min(starts) if starts else esc.get("first_seen"),
            "p0": bool(esc),
            "reminders": esc.get("reminders", 0),
            "acknowledged": acks.get(dedup_key),
        })
    return rows


def acknowledge(target: str, note: str = "", notifier: Notifier | None = None) -> dict[str, Any]:
    """Acknowledges the open incident matching `target` - its dedup_key
    (e.g. hermes-ic-cpu), a breach key (cpu, disk, endpoint ...) or a
    category (memory, network ...). Stops P0 reminders for it and, when
    PagerDuty is configured, acknowledges the PagerDuty incident too. The
    acknowledgement is cleared automatically when the incident recovers.
    Raises ValueError if nothing (or more than one incident) matches."""
    rows = list_open_incidents()
    wanted = target.strip()
    matches = [r for r in rows if wanted == r["dedup_key"] or wanted in r["keys"]]
    if not matches:
        matches = [r for r in rows if _normalize_category(wanted) == _normalize_category(r["category"])]
    if not matches:
        raise ValueError(f"no open incident matches '{target}' - run `hermes-ic ack` to list them")
    if len(matches) > 1:
        raise ValueError(
            f"'{target}' matches several open incidents ({', '.join(r['dedup_key'] for r in matches)}) - "
            "pass the exact dedup key"
        )
    dedup_key = matches[0]["dedup_key"]
    record = {
        "at": datetime.now(timezone.utc).isoformat(),
        "by": _current_user(),
        "note": note,
    }
    acks = _load_json_dict(ACKS_FILE)
    acks[dedup_key] = record
    _save_json_dict(ACKS_FILE, acks)
    pd = notifier.acknowledge_pagerduty_event(dedup_key) if notifier is not None else None
    return {"dedup_key": dedup_key, **record, "pagerduty": (pd.ok if pd is not None else None)}


def _current_user() -> str:
    try:
        import getpass
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - purely informational
        return "unknown"


def ack_main(argv: list[str] | None = None) -> int:
    """`hermes-ic ack` (list open incidents) / `hermes-ic ack TARGET [--note ...]`."""
    parser = argparse.ArgumentParser(
        prog="hermes-ic ack",
        description="List open incidents, or acknowledge one: stops its P0 reminders and acknowledges "
                    "it in PagerDuty. Cleared automatically when the incident recovers.",
    )
    parser.add_argument("target", nargs="?", help="dedup key (hermes-ic-cpu), breach key (cpu) or category")
    parser.add_argument("--note", default="", help="why / who is on it - stored with the acknowledgement")
    args = parser.parse_args(argv)

    if not args.target:
        rows = list_open_incidents()
        if not rows:
            print("No open incidents.")
            return 0
        for r in rows:
            ack = r["acknowledged"]
            state = f"ACKED by {ack.get('by', '?')} at {ack.get('at', '?')[:16]}" if ack else "not acknowledged"
            p0 = f", P0 reminders sent: {r['reminders']}" if r["p0"] else ""
            print(f"{r['dedup_key']:<28} {','.join(r['keys']):<18} since {(r['since'] or '?')[:16]}  {state}{p0}")
        return 0
    try:
        result = acknowledge(args.target, args.note, Notifier())
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    pd = {True: " PagerDuty incident acknowledged.", False: " PagerDuty acknowledge FAILED.", None: ""}
    print(f"Acknowledged {result['dedup_key']} - no more P0 reminders for it.{pd[result['pagerduty']]}")
    return 0 if result["pagerduty"] is not False else 1


def print_check_results(cfg: WatchdogConfig) -> int:
    """`--test-checks`: runs every configured check once and prints a
    table. Returns the process exit code: 0 if all passed (or none are
    configured), 1 if any failed. Read-only - nothing is recorded."""
    results = endpoint_checks.run_checks(cfg.http_checks, cfg.tcp_checks, cfg.tls_checks, cfg.dns_checks)
    missing = endpoint_checks.find_missing_processes(cfg.watched_processes) if cfg.watched_processes else []
    rows = [(r["type"], r["name"], r["ok"], r["latency_seconds"], r["detail"]) for r in results]
    rows += [("process", p, p not in missing, None, "running" if p not in missing else "not running")
             for p in (cfg.watched_processes if isinstance(cfg.watched_processes, list) else [])]
    if not rows:
        print("No checks configured (http_checks, tcp_checks, tls_checks, dns_checks, watched_processes).")
        return 0
    name_width = min(max(len(str(r[1])) for r in rows), 48)
    for kind, name, ok, latency, detail in rows:
        timing = f"{latency * 1000:7.0f} ms" if latency is not None else " " * 10
        print(f"{'PASS' if ok else 'FAIL'}  {kind:<7} {str(name)[:name_width]:<{name_width}}  {timing}  {detail}")
    failed = sum(1 for r in rows if not r[2])
    print(f"\n{len(rows) - failed}/{len(rows)} check(s) passed.")
    return 1 if failed else 0


def example_config_path() -> Path | None:
    """Location of the annotated example config. It sits next to this
    module both in a git checkout and in an installed wheel (it's declared
    as package data in pyproject.toml), so pip users get it too."""
    path = Path(__file__).resolve().parent / "watchdog_config.example.yaml"
    return path if path.is_file() else None


def main() -> None:
    parser = argparse.ArgumentParser(description="Hermes Incident Commander - Standalone Watchdog")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", help="Path to a YAML config file")
    parser.add_argument("--once", action="store_true", help="Run a single check and exit (good for cron)")
    parser.add_argument("--auto-remediate", action="store_true", help="Opt in to safe, allow-listed auto-fixes")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Run a single check and show what --auto-remediate WOULD do, without doing it "
             "(nothing is restarted or deleted). Implies --once.",
    )
    parser.add_argument(
        "--metrics-port", type=int, default=None,
        help="Serve Prometheus-format metrics on this port at /metrics (binds 127.0.0.1 "
             "unless --metrics-host says otherwise)",
    )
    parser.add_argument(
        "--metrics-host", default="127.0.0.1",
        help="Address for the /metrics server (default 127.0.0.1). Only change this inside a "
             "container (use 0.0.0.0 there and publish the port to 127.0.0.1 on the host) or "
             "behind a firewall - /metrics is read-only but unauthenticated.",
    )
    parser.add_argument(
        "--adaptive-thresholds", action="store_true",
        help="Learn a per-hour-of-day baseline and raise thresholds during normally-busy "
             "hours instead of using one static threshold all day (can only raise the bar, "
             "never lower it below your configured threshold; see monitor/baseline.py).",
    )
    parser.add_argument(
        "--show-baseline", action="store_true",
        help="Print the learned per-hour-of-day baseline (cpu/mem/disk) and exit",
    )
    parser.add_argument(
        "--validate-config", action="store_true",
        help="Check the file passed to --config for typos and invalid allow-list entries, "
             "print what it would resolve to, and exit without starting the watchdog",
    )
    parser.add_argument(
        "--test-checks", action="store_true",
        help="Run every configured HTTP/TCP/TLS/DNS check and watched-process check once, print "
             "the results, and exit (1 if any failed). No incident, notification or report.",
    )
    parser.add_argument(
        "--print-example-config", action="store_true",
        help="Print the annotated example config (shipped inside the package) and exit - "
             "e.g. `hermes-ic-watchdog --print-example-config > watchdog.yaml`",
    )
    parser.add_argument(
        "--metrics-source", choices=list(METRICS_SOURCES), default=None,
        help="'host' (default): host-wide CPU/memory. 'cgroup': this container's own cgroup (v1 or v2) "
             "CPU/memory usage against its limits.",
    )
    parser.add_argument(
        "--heartbeat-url", default=None,
        help="Dead-man's switch: GET this URL after every completed check (at most once per "
             "heartbeat_interval_seconds), e.g. a healthchecks.io or Uptime Kuma push URL. "
             "Also read from HERMES_HEARTBEAT_URL.",
    )
    parser.add_argument("--cpu-threshold", type=float, default=None)
    parser.add_argument("--mem-threshold", type=float, default=None)
    parser.add_argument("--disk-threshold", type=float, default=None)
    parser.add_argument("--disk-path", type=str, default=None)
    parser.add_argument("--interval", type=int, default=None, help="Poll interval in seconds")
    parser.add_argument("--no-notify", action="store_true", help="Disable all notifications (Discord, Slack, Teams, PagerDuty, webhook)")
    args = parser.parse_args()

    if args.print_example_config:
        example = example_config_path()
        if example is None:
            print("Error: the example config is missing from this installation.", file=sys.stderr)
            sys.exit(1)
        sys.stdout.write(example.read_text())
        return

    if args.show_baseline:
        from monitor import baseline
        summary = baseline.hour_summary()
        if not summary:
            print("No baseline data yet. Run with --adaptive-thresholds to start collecting it.")
        for metric, hours in summary.items():
            print(f"{metric}:")
            for hour_key, stats in hours.items():
                trust = "trusted" if stats["trusted"] else "not enough data yet"
                print(f"  {int(hour_key):02d}:00  n={stats['n']:<4} mean={stats['mean']:<6} stddev={stats['stddev']:<6} ({trust})")
        return

    if args.validate_config:
        if not args.config:
            print("Error: --validate-config requires --config PATH", file=sys.stderr)
            sys.exit(1)
        errors, warnings = validate_config(args.config)
        if not errors and not warnings:
            print(f"{args.config}: OK, no issues found.")
        for w in warnings:
            print(f"WARNING: {w}")
        for e in errors:
            print(f"ERROR: {e}")
        if not errors:
            cfg = WatchdogConfig.from_file(args.config)
            print("\nResolved config:")
            for f in dataclasses.fields(WatchdogConfig):
                print(f"  {f.name}: {getattr(cfg, f.name)!r}")
        sys.exit(1 if errors else 0)

    cfg = WatchdogConfig.from_file(args.config) if args.config else WatchdogConfig()

    if args.test_checks:
        sys.exit(print_check_results(cfg))
    if args.auto_remediate:
        cfg.auto_remediate = True
    if args.adaptive_thresholds:
        cfg.adaptive_thresholds = True
    if args.cpu_threshold is not None:
        cfg.cpu_threshold = args.cpu_threshold
    if args.mem_threshold is not None:
        cfg.mem_threshold = args.mem_threshold
    if args.disk_threshold is not None:
        cfg.disk_threshold = args.disk_threshold
    if args.disk_path is not None:
        cfg.disk_path = args.disk_path
    if args.interval is not None:
        cfg.poll_interval_seconds = args.interval
    if args.metrics_source is not None:
        cfg.metrics_source = args.metrics_source
    if args.heartbeat_url is not None:
        cfg.heartbeat_url = args.heartbeat_url

    notifier = Notifier() if not args.no_notify else Notifier(discord_webhook_url="", slack_webhook_url="")

    if not PSUTIL_AVAILABLE:
        print("Error: psutil is required. Install with: pip install psutil", file=sys.stderr)
        sys.exit(1)

    if not os.environ.get("ANTHROPIC_API_KEY") and not args.dry_run:
        print(
            "Note: ANTHROPIC_API_KEY is not set - incidents will still be detected, recorded and "
            "notified, but with a rule-based diagnosis instead of Claude triage."
        )

    if args.metrics_port:
        start_metrics_server(args.metrics_port, host=args.metrics_host)
        print(f"Prometheus metrics available at http://{args.metrics_host}:{args.metrics_port}/metrics")

    if args.dry_run:
        print("Running in DRY RUN mode: showing what --auto-remediate would do, changing nothing.")
        report = run_once(cfg, notifier, dry_run=True)
        print(f"Incident triggered: {report}" if report else "No breach detected - all clear.")
    elif args.once:
        report = run_once(cfg, notifier)
        print(f"Incident triggered: {report}" if report else "No breach detected - all clear.")
    else:
        try:
            watch_forever(cfg, notifier)
        except KeyboardInterrupt:
            print("\nWatchdog stopped.")


if __name__ == "__main__":
    main()
