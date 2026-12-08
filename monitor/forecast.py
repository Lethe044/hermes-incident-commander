"""
Hermes Incident Commander - Disk-Full Forecast
================================================
Predicts when a filesystem will be full from the watchdog's own recent
disk-usage samples, so you hear "/var will be full in ~9 hours" while
there's still time to act - instead of only "/var is at 90%".

How it works: every poll records (time, percent used) per path in a small
JSON file. The forecast fits a least-squares line through the samples in
the last `window_hours` and extrapolates it to 100%. It deliberately says
nothing until it has enough evidence:

    - at least MIN_SAMPLES samples in the window,
    - spanning at least a quarter of the window (min. 20 minutes),
    - and usage actually growing (slope above MIN_SLOPE_PERCENT_PER_HOUR).

A disk that is flat, shrinking or too noisy to call produces no forecast
(None), never a false alarm. Standard library only.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

INCIDENT_DIR = Path.home() / ".hermes" / "incidents"
DISK_HISTORY_FILE = INCIDENT_DIR / "disk_history.json"

MIN_SAMPLES = 5
MIN_SPAN_MINUTES = 20
MIN_SLOPE_PERCENT_PER_HOUR = 0.05
# Samples older than this many windows are dropped when saving, so the file
# stays small no matter how long the watchdog runs.
KEEP_WINDOWS = 2
MAX_SAMPLES_PER_PATH = 2000


def _path(path: Path | None) -> Path:
    # Resolved at call time so tests can monkeypatch DISK_HISTORY_FILE.
    return path if path is not None else DISK_HISTORY_FILE


def _epoch(timestamp: Any) -> float | None:
    try:
        dt = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def load_history(path: Path | None = None) -> dict[str, list[list[float]]]:
    p = _path(path)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    clean: dict[str, list[list[float]]] = {}
    for disk, samples in data.items():
        if isinstance(samples, list):
            clean[str(disk)] = [
                [float(s[0]), float(s[1])] for s in samples
                if isinstance(s, list) and len(s) == 2
                and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in s)
            ]
    return clean


def record_samples(
    usage: dict[str, float], timestamp: str, window_hours: float, path: Path | None = None,
) -> dict[str, list[list[float]]]:
    """Appends one sample per disk path and prunes old ones. Returns the
    updated history. Unparseable timestamps are ignored."""
    now = _epoch(timestamp)
    history = load_history(path)
    if now is None:
        return history
    cutoff = now - max(window_hours, 0.1) * 3600 * KEEP_WINDOWS
    for disk, percent in usage.items():
        samples = [s for s in history.get(disk, []) if cutoff <= s[0] <= now]
        samples.append([now, float(percent)])
        history[disk] = samples[-MAX_SAMPLES_PER_PATH:]
    # Forget paths that are no longer measured.
    history = {d: s for d, s in history.items() if d in usage}
    p = _path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(history))
    return history


def hours_until_full(samples: list[list[float]], now: float, window_hours: float) -> float | None:
    """Least-squares fit of percent-used over time for the samples in the
    last `window_hours`, extrapolated to 100%. None when there isn't enough
    evidence of growth (see module docstring). 0.0 if already full."""
    window = [s for s in samples if now - window_hours * 3600 <= s[0] <= now]
    if len(window) < MIN_SAMPLES:
        return None
    span_minutes = (window[-1][0] - window[0][0]) / 60
    if span_minutes < max(MIN_SPAN_MINUTES, window_hours * 60 / 4):
        return None
    n = len(window)
    xs = [(s[0] - now) / 3600 for s in window]  # hours, relative to now (<= 0)
    ys = [s[1] for s in window]
    mean_x, mean_y = sum(xs) / n, sum(ys) / n
    var_x = sum((x - mean_x) ** 2 for x in xs)
    if var_x == 0:
        return None
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / var_x  # % per hour
    if slope < MIN_SLOPE_PERCENT_PER_HOUR:
        return None
    current = mean_y + slope * (0 - mean_x)  # fitted value at "now"
    if current >= 100:
        return 0.0
    return round((100 - current) / slope, 1)


def forecast(
    usage: dict[str, float], timestamp: str, window_hours: float, path: Path | None = None,
) -> dict[str, float | None]:
    """Records this poll's usage and returns {path: hours_until_full or
    None} for every path in `usage`. Never raises: on any problem with the
    history file, every forecast is simply None."""
    try:
        history = record_samples(usage, timestamp, window_hours, path)
        now = _epoch(timestamp)
        if now is None:
            return {disk: None for disk in usage}
        return {disk: hours_until_full(history.get(disk, []), now, window_hours) for disk in usage}
    except Exception:  # noqa: BLE001 - a forecast problem must never affect monitoring
        return {disk: None for disk in usage}
