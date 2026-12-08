"""Shared pytest configuration.

Every module under monitor/ keeps its state in ~/.hermes/incidents by
default. This autouse fixture points all of those paths at a fresh
temporary directory for every test, so no test - including one that forgets
to patch a path itself - can ever read from or write to the real home
directory of whoever runs the suite. Tests that patch paths themselves
still work: their monkeypatch calls simply run after this one.
"""

from __future__ import annotations

import pytest

_STATE_FILES = {
    "monitor.watchdog": {
        "HISTORY_LOG": "history.jsonl",
        "OPEN_INCIDENTS_FILE": "open_pagerduty_incidents.json",
        "PENDING_QUIET_FILE": "pending_quiet_notifications.json",
        "ESCALATION_FILE": "p0_escalations.json",
        "NOTIFY_RATE_FILE": "notification_rate.json",
        "OPEN_SINCE_FILE": "open_since.json",
        "RECOVERIES_LOG": "recoveries.jsonl",
        "ACKS_FILE": "acks.json",
    },
    "monitor.incident_db": {"HISTORY_LOG": "history.jsonl", "DB_PATH": "incidents.db"},
    "monitor.dashboard": {"HISTORY_LOG": "history.jsonl"},
    "monitor.baseline": {"BASELINE_FILE": "baseline.json"},
    "monitor.flapping": {"FREQUENCY_FILE": "incident_frequency.json"},
    "monitor.forecast": {"DISK_HISTORY_FILE": "disk_history.json"},
    "monitor.maintenance": {"MAINTENANCE_FILE": "maintenance.json"},
}


@pytest.fixture(autouse=True)
def _isolate_hermes_state(tmp_path_factory, monkeypatch):
    import importlib

    state_dir = tmp_path_factory.mktemp("hermes-state")
    for module_name, files in _STATE_FILES.items():
        try:
            module = importlib.import_module(module_name)
        except ImportError:  # e.g. an optional dependency missing - nothing to isolate
            continue
        if hasattr(module, "INCIDENT_DIR"):
            monkeypatch.setattr(module, "INCIDENT_DIR", state_dir)
        for attr, filename in files.items():
            if hasattr(module, attr):
                monkeypatch.setattr(module, attr, state_dir / filename)
    yield
