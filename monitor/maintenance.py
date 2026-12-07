"""
Hermes Incident Commander - Maintenance Mode
==============================================
An on-demand, time-boxed "don't page anyone right now" switch for planned
work (a deploy, a migration, a reboot), complementing the recurring
`quiet_hours` in the watchdog config:

    hermes-ic maintenance start --minutes 45 --reason "db migration"
    hermes-ic maintenance status
    hermes-ic maintenance extend --minutes 15
    hermes-ic maintenance end

While a window is active the watchdog keeps detecting, triaging, writing
reports and indexing incidents exactly as usual - only outbound
notifications (and P0 reminders) are held, the same way quiet hours hold
them. When the window ends, a category that is still breaching gets a
"still ongoing" notification, as after quiet hours.

Every window has an end time (at most MAX_MINUTES away) so a forgotten
window can never silence the watchdog indefinitely.

State is one small JSON file next to the incident reports
(~/.hermes/incidents/maintenance.json), so run this as the same user as
the watchdog (e.g. with sudo for the systemd service, or
`docker exec <container> hermes-ic maintenance ...`). Standard library
only.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

INCIDENT_DIR = Path.home() / ".hermes" / "incidents"
MAINTENANCE_FILE = INCIDENT_DIR / "maintenance.json"
MAX_MINUTES = 7 * 24 * 60  # one week


def _path(path: Path | None) -> Path:
    # Resolved at call time so tests can monkeypatch MAINTENANCE_FILE.
    return path if path is not None else MAINTENANCE_FILE


def _parse(ts: Any) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _now(now: datetime | None) -> datetime:
    return now if now is not None else datetime.now(timezone.utc)


def _who() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - purely informational
        return "unknown"


def read_window(path: Path | None = None) -> dict[str, Any] | None:
    """The stored window (active or not), or None if there is none or the
    file is unreadable/malformed."""
    p = _path(path)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict) or _parse(data.get("until")) is None:
        return None
    return data


def active_window(timestamp: Any = None, path: Path | None = None) -> dict[str, Any] | None:
    """The window in effect at `timestamp` (an ISO string or datetime;
    default: now), or None. A window whose end time has passed is simply
    not active - it never needs cleaning up to stop working."""
    window = read_window(path)
    if window is None:
        return None
    if isinstance(timestamp, datetime):
        at = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
    elif timestamp is None:
        at = datetime.now(timezone.utc)
    else:
        at = _parse(timestamp)
        if at is None:
            return None
    start = _parse(window.get("started")) or datetime.min.replace(tzinfo=timezone.utc)
    until = _parse(window["until"])
    return window if until is not None and start <= at < until else None


def start(minutes: int, reason: str = "", now: datetime | None = None, path: Path | None = None) -> dict[str, Any]:
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= MAX_MINUTES:
        raise ValueError(f"minutes must be between 1 and {MAX_MINUTES} (one week), got {minutes!r}")
    begin = _now(now)
    window = {
        "started": begin.isoformat(),
        "until": (begin + timedelta(minutes=minutes)).isoformat(),
        "reason": reason or "",
        "by": _who(),
    }
    p = _path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(window))
    return window


def extend(minutes: int, now: datetime | None = None, path: Path | None = None) -> dict[str, Any]:
    """Pushes the end of the active window back by `minutes`. The total
    remaining time is still capped at MAX_MINUTES."""
    at = _now(now)
    window = active_window(at, path)
    if window is None:
        raise ValueError("no maintenance window is active - use `start`")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < 1:
        raise ValueError(f"minutes must be a positive integer, got {minutes!r}")
    new_until = min(_parse(window["until"]) + timedelta(minutes=minutes), at + timedelta(minutes=MAX_MINUTES))
    window["until"] = new_until.isoformat()
    _path(path).write_text(json.dumps(window))
    return window


def end(now: datetime | None = None, path: Path | None = None) -> bool:
    """Ends the window immediately. Returns True if one was active."""
    at = _now(now)
    was_active = active_window(at, path) is not None
    p = _path(path)
    if p.exists():
        try:
            p.unlink()
        except OSError:
            window = read_window(path) or {}
            window["until"] = at.isoformat()
            p.write_text(json.dumps(window))
    return was_active


def describe(window: dict[str, Any] | None, now: datetime | None = None) -> str:
    if window is None:
        return "No maintenance window is active."
    at = _now(now)
    until = _parse(window["until"])
    remaining = max(int((until - at).total_seconds() // 60), 0) if until else 0
    reason = f" - {window['reason']}" if window.get("reason") else ""
    return (
        f"Maintenance window ACTIVE until {window['until']} ({remaining} min left){reason} "
        f"(started {window.get('started', '?')} by {window.get('by', '?')}). "
        "Incidents are still detected and recorded; notifications are held."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hermes-ic maintenance",
        description="Hold watchdog notifications during planned work. Incidents are still recorded.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    p_start = sub.add_parser("start", help="start a window (replaces any active one)")
    p_start.add_argument("--minutes", type=int, required=True, help=f"length, 1-{MAX_MINUTES}")
    p_start.add_argument("--reason", default="", help="shown in status and logs, e.g. 'deploy v1.4'")
    p_extend = sub.add_parser("extend", help="push the end of the active window back")
    p_extend.add_argument("--minutes", type=int, required=True)
    sub.add_parser("status", help="show the active window, if any (exit 0 if active, 3 if not)")
    sub.add_parser("end", help="end the active window now")
    args = parser.parse_args(argv)

    try:
        if args.action == "start":
            print(describe(start(args.minutes, args.reason)))
        elif args.action == "extend":
            print(describe(extend(args.minutes)))
        elif args.action == "end":
            print("Maintenance window ended." if end() else "No maintenance window was active.")
        else:
            window = active_window()
            print(describe(window))
            return 0 if window else 3
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: could not update {MAINTENANCE_FILE}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
