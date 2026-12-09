"""
Hermes Incident Commander - Standalone Monitoring Toolkit
===========================================================
This package lets Incident Commander run as a real, always-on watchdog on a
Linux host WITHOUT requiring a full Hermes Agent installation. All you need
is an ANTHROPIC_API_KEY.

Modules:
    watchdog             - polls real system metrics (psutil) and triggers
                            Claude-based triage + safe, allow-listed
                            auto-remediation.
    notifier             - sends Discord / Slack / Microsoft Teams /
                            PagerDuty / generic-webhook alerts.
    dashboard            - renders a single self-contained HTML incident
                            dashboard.
    prometheus_exporter  - optional /metrics endpoint for existing
                            Prometheus/Grafana stacks.
    incident_db          - SQLite incident index: search, stats, digest,
                            prune.
    cli                  - the `hermes-ic` umbrella command.
    checks               - HTTP / TCP / TLS / DNS / process checks.
    maintenance          - on-demand maintenance windows.
    forecast             - disk-full forecast from recent usage samples.
"""

# Single source of truth for the runtime version string (`--version`, the
# Prometheus build_info metric). Must match `version` in pyproject.toml -
# tests/test_monitor.py::TestVersion enforces that.
__version__ = "2.14.0"

__all__ = ["__version__", "checks", "cli", "dashboard", "forecast", "incident_db", "maintenance", "notifier", "prometheus_exporter", "watchdog"]
