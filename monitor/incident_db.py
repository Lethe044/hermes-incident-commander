#!/usr/bin/env python3
"""
Hermes Incident Commander - Incident Search (SQLite)
========================================================
Builds a local, file-based SQLite database (~/.hermes/incidents/incidents.db)
from history.jsonl and its linked *.md reports, with a full-text index over
the root cause and report body, so "have we seen this before?" works for the
standalone watchdog too - not just inside a full Hermes install.

Uses only the Python standard library (sqlite3). No new dependency.

If the local SQLite build doesn't have the FTS5 extension compiled in (rare,
but happens on some minimal Python builds), this falls back automatically to
a plain table with a `LIKE`-based search - slower and less relevant-ranked,
but still correct and dependency-free.

Usage:
    python -m monitor.incident_db --sync              # (re)build the index from history.jsonl
    python -m monitor.incident_db --search "nginx"     # full-text search
    python -m monitor.incident_db --search "disk full" --limit 5
    python -m monitor.incident_db --search "nginx" --format json
    python -m monitor.incident_db --search "nginx" --format csv > incidents.csv
    python -m monitor.incident_db --stats              # summary: counts, rate, busiest category
    python -m monitor.incident_db --stats --format json
    python -m monitor.incident_db --stats --format csv > stats.csv
    python -m monitor.incident_db --prune --older-than-days 90           # dry run
    python -m monitor.incident_db --prune --older-than-days 90 --yes     # actually remove
    python -m monitor.incident_db --prune --older-than-days 90 --archive /backup/incidents --yes
    python -m monitor.incident_db --digest                 # last 7 days vs the 7 before
    python -m monitor.incident_db --digest --days 1 --format markdown
    python -m monitor.incident_db --digest --send          # post it to the configured channels
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

RESULT_FIELDS = [
    "timestamp", "severity", "category", "root_cause", "report_file", "auto_remediated",
]

INCIDENT_DIR = Path.home() / ".hermes" / "incidents"
HISTORY_LOG = INCIDENT_DIR / "history.jsonl"
DB_PATH = INCIDENT_DIR / "incidents.db"

_BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    severity TEXT,
    category TEXT,
    root_cause TEXT,
    report_file TEXT UNIQUE,
    auto_remediated INTEGER,
    report_body TEXT
);
"""

_FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS incidents_fts USING fts5(
    root_cause, report_body, content='incidents', content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS incidents_ai AFTER INSERT ON incidents BEGIN
  INSERT INTO incidents_fts(rowid, root_cause, report_body)
  VALUES (new.id, new.root_cause, new.report_body);
END;

CREATE TRIGGER IF NOT EXISTS incidents_ad AFTER DELETE ON incidents BEGIN
  INSERT INTO incidents_fts(incidents_fts, rowid, root_cause, report_body)
  VALUES ('delete', old.id, old.root_cause, old.report_body);
END;

CREATE TRIGGER IF NOT EXISTS incidents_au AFTER UPDATE ON incidents BEGIN
  INSERT INTO incidents_fts(incidents_fts, rowid, root_cause, report_body)
  VALUES ('delete', old.id, old.root_cause, old.report_body);
  INSERT INTO incidents_fts(rowid, root_cause, report_body)
  VALUES (new.id, new.root_cause, new.report_body);
END;
"""


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Opens (creating if needed) the incidents database and ensures the
    schema exists.

    `db_path` defaults to the *current* value of `DB_PATH` (resolved each
    call, not bound at import time) so tests can monkeypatch
    `incident_db.DB_PATH` and have it actually take effect; a
    `Path = DB_PATH` default argument would silently ignore that patch and
    keep connecting to the original path."""
    db_path = db_path if db_path is not None else DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(_BASE_SCHEMA)
    try:
        conn.executescript(_FTS_SCHEMA)
    except sqlite3.OperationalError:
        # e.g. "no such module: fts5" on a minimal SQLite build - degrade
        # gracefully to LIKE-based search rather than crashing. _fts_available()
        # re-checks by inspecting sqlite_master, so nothing else needs to know.
        pass
    return conn


def _fts_available(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents_fts'"
    ).fetchone()
    return row is not None


def _load_report_body(report_file: str) -> str:
    if not report_file:
        return ""
    path = INCIDENT_DIR / report_file
    if path.exists():
        try:
            return path.read_text(errors="ignore")
        except OSError:
            return ""
    return ""


def sync(conn: sqlite3.Connection | None = None) -> int:
    """(Re)builds the incidents table from history.jsonl. Upserts by
    report_file so re-running is idempotent (safe to call after every
    incident, or on a cron job). Returns the number of records read."""
    own_conn = conn is None
    conn = conn or get_connection()
    if not HISTORY_LOG.exists():
        if own_conn:
            conn.close()
        return 0

    count = 0
    for i, line in enumerate(HISTORY_LOG.read_text().splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue

        report_file = rec.get("report_file") or f"unknown-{i}"
        body = _load_report_body(rec.get("report_file", ""))
        conn.execute(
            """
            INSERT INTO incidents (timestamp, severity, category, root_cause,
                                    report_file, auto_remediated, report_body)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(report_file) DO UPDATE SET
                timestamp=excluded.timestamp,
                severity=excluded.severity,
                category=excluded.category,
                root_cause=excluded.root_cause,
                auto_remediated=excluded.auto_remediated,
                report_body=excluded.report_body
            """,
            (
                rec.get("timestamp", ""),
                rec.get("severity", "unknown"),
                rec.get("category", "unknown"),
                rec.get("root_cause", ""),
                report_file,
                1 if rec.get("auto_remediated") else 0,
                body,
            ),
        )
        count += 1

    conn.commit()
    if own_conn:
        conn.close()
    return count


def _fts_query(raw: str) -> str:
    """Wraps every whitespace-separated term in its own FTS5 phrase so
    arbitrary punctuation in real incident text (hyphens, colons, etc.)
    can't break FTS5's query syntax. Terms are implicitly AND-ed."""
    terms = raw.split()
    if not terms:
        return '""'
    return " ".join('"' + t.replace('"', '""') + '"' for t in terms)


def search(
    query: str, limit: int = 10, conn: sqlite3.Connection | None = None
) -> list[dict[str, Any]]:
    """Searches root_cause + report_body for `query`. Uses FTS5 (ranked by
    relevance) when available, otherwise falls back to a `LIKE` scan over
    the same two columns."""
    own_conn = conn is None
    conn = conn or get_connection()
    conn.row_factory = sqlite3.Row
    fts_available = _fts_available(conn)

    if fts_available:
        rows = conn.execute(
            """
            SELECT incidents.timestamp, incidents.severity, incidents.category,
                   incidents.root_cause, incidents.report_file,
                   incidents.auto_remediated
            FROM incidents_fts
            JOIN incidents ON incidents.id = incidents_fts.rowid
            WHERE incidents_fts MATCH ?
            ORDER BY bm25(incidents_fts)
            LIMIT ?
            """,
            (_fts_query(query), limit),
        ).fetchall()
    else:
        like = f"%{query}%"
        rows = conn.execute(
            """
            SELECT timestamp, severity, category, root_cause, report_file,
                   auto_remediated
            FROM incidents
            WHERE root_cause LIKE ? OR report_body LIKE ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (like, like, limit),
        ).fetchall()

    results = [dict(r) for r in rows]
    if own_conn:
        conn.close()
    return results


def format_results(results: list[dict[str, Any]], fmt: str = "text") -> str:
    """Renders search results as `text` (the original human-readable
    two-line-per-incident format), `json` (a JSON array, one object per
    incident), or `csv` (a header row plus one row per incident) - so the
    same search() output can be piped into a report or another tool
    instead of only being printed for a human to read."""
    if fmt == "json":
        return json.dumps(results, indent=2)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=RESULT_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for r in results:
            writer.writerow(r)
        return buf.getvalue().rstrip("\n")

    if not results:
        return "No matching incidents found."
    lines = []
    for r in results:
        lines.append(f"[{r['severity']}] {r['timestamp']} ({r['category']}) - {r['root_cause'][:100]}")
        lines.append(f"    report: {r['report_file']}")
    return "\n".join(lines)


def _parse_ts(ts: str) -> datetime | None:
    """Parses an incident timestamp into an aware UTC datetime for age
    calculations. Timestamps come from more than one source (the
    watchdog's own ISO-8601 output, hand-parsed markdown reports) so this
    tolerates both naive and 'Z'-suffixed forms, and returns None rather
    than raising on anything it can't parse."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def compute_stats(conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    """Aggregates the incidents table into summary stats: totals, a
    breakdown by severity and category, the auto-remediation rate, how
    many incidents happened in the last 7/30 days, and the busiest
    category - so "how are we doing" doesn't require eyeballing raw
    search results."""
    own_conn = conn is None
    conn = conn or get_connection()
    conn.row_factory = sqlite3.Row

    total = conn.execute("SELECT COUNT(*) AS n FROM incidents").fetchone()["n"]

    by_severity: dict[str, int] = {}
    for row in conn.execute(
        "SELECT COALESCE(NULLIF(severity, ''), 'unknown') AS severity, COUNT(*) AS n "
        "FROM incidents GROUP BY severity"
    ):
        by_severity[row["severity"]] = row["n"]

    by_category: dict[str, int] = {}
    for row in conn.execute(
        "SELECT COALESCE(NULLIF(category, ''), 'unknown') AS category, COUNT(*) AS n "
        "FROM incidents GROUP BY category"
    ):
        by_category[row["category"]] = row["n"]

    auto_remediated = conn.execute(
        "SELECT COUNT(*) AS n FROM incidents WHERE auto_remediated = 1"
    ).fetchone()["n"]

    most_recent_row = conn.execute(
        "SELECT timestamp FROM incidents WHERE timestamp IS NOT NULL AND timestamp != '' "
        "ORDER BY timestamp DESC LIMIT 1"
    ).fetchone()
    most_recent = most_recent_row["timestamp"] if most_recent_row else None

    # Computed in Python rather than with SQLite's date() functions, since
    # timestamps aren't guaranteed to all be in a format SQLite understands.
    now = datetime.now(timezone.utc)
    last_7_days = last_30_days = 0
    for row in conn.execute("SELECT timestamp FROM incidents"):
        dt = _parse_ts(row["timestamp"])
        if dt is None:
            continue
        age_days = (now - dt).total_seconds() / 86400
        if age_days <= 7:
            last_7_days += 1
        if age_days <= 30:
            last_30_days += 1

    top_category = max(by_category, key=by_category.get) if by_category else None

    result = {
        "total": total,
        "by_severity": by_severity,
        "by_category": by_category,
        "auto_remediated": auto_remediated,
        "auto_remediated_rate": round(auto_remediated / total, 3) if total else 0.0,
        "last_7_days": last_7_days,
        "last_30_days": last_30_days,
        "most_recent_timestamp": most_recent,
        "top_category": top_category,
    }
    if own_conn:
        conn.close()
    return result


_SEVERITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def format_stats(stats: dict[str, Any], fmt: str = "text") -> str:
    """Renders compute_stats() output as `text` (a short human-readable
    summary), `json` (the raw dict), or `csv` (a flat dimension/key/value
    table - easy to chart in a spreadsheet) - mirrors format_results()'s
    output contract so --search and --stats behave consistently."""
    if fmt == "json":
        return json.dumps(stats, indent=2)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["dimension", "key", "value"])
        writer.writerow(["summary", "total", stats["total"]])
        writer.writerow(["summary", "auto_remediated", stats["auto_remediated"]])
        writer.writerow(["summary", "auto_remediated_rate", stats["auto_remediated_rate"]])
        writer.writerow(["summary", "last_7_days", stats["last_7_days"]])
        writer.writerow(["summary", "last_30_days", stats["last_30_days"]])
        writer.writerow(["summary", "most_recent_timestamp", stats["most_recent_timestamp"] or ""])
        writer.writerow(["summary", "top_category", stats["top_category"] or ""])
        for sev, n in stats["by_severity"].items():
            writer.writerow(["severity", sev, n])
        for cat, n in stats["by_category"].items():
            writer.writerow(["category", cat, n])
        return buf.getvalue().rstrip("\n")

    if stats["total"] == 0:
        return "No incidents recorded yet. Run --sync after the watchdog has written some history."

    lines = [
        f"Total incidents: {stats['total']}",
        f"Auto-remediated: {stats['auto_remediated']} ({stats['auto_remediated_rate'] * 100:.1f}%)",
        f"Last 7 days: {stats['last_7_days']}   Last 30 days: {stats['last_30_days']}",
    ]
    if stats["most_recent_timestamp"]:
        lines.append(f"Most recent: {stats['most_recent_timestamp']}")
    if stats["top_category"]:
        lines.append(
            f"Busiest category: {stats['top_category']} "
            f"({stats['by_category'][stats['top_category']]} incident(s))"
        )

    lines.append("")
    lines.append("By severity:")
    for sev in sorted(stats["by_severity"], key=lambda s: (_SEVERITY_ORDER.get(s, 99), s)):
        lines.append(f"  {sev}: {stats['by_severity'][sev]}")

    lines.append("")
    lines.append("By category:")
    for cat, n in sorted(stats["by_category"].items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"  {cat}: {n}")

    return "\n".join(lines)


def _window_rows(conn: sqlite3.Connection, start: datetime, end: datetime) -> list[dict[str, Any]]:
    rows = []
    for row in conn.execute(
        "SELECT timestamp, severity, category, root_cause, report_file, auto_remediated FROM incidents"
    ):
        dt = _parse_ts(row["timestamp"])
        if dt is not None and start <= dt < end:
            rows.append({**dict(row), "_dt": dt})
    return rows


def _recoveries_in_window(start: datetime, end: datetime) -> list[dict[str, Any]]:
    """Recoveries logged by the watchdog (recoveries.jsonl, next to
    history.jsonl) whose resolution falls inside [start, end). Missing or
    malformed lines are skipped."""
    path = INCIDENT_DIR / "recoveries.jsonl"
    if not path.exists():
        return []
    rows = []
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        dt = _parse_ts(rec.get("timestamp", ""))
        if dt is not None and start <= dt < end:
            rows.append(rec)
    return rows


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def compute_digest(
    days: int = 7, conn: sqlite3.Connection | None = None, now: datetime | None = None,
) -> dict[str, Any]:
    """Summarizes the last `days` days of incidents and compares them with
    the `days` days before that: totals and the change, breakdown by
    severity and category, how many were auto-remediated, the busiest hour
    of day (UTC), categories that keep coming back (3+ in the window), and
    the most recent incidents. Read-only. `now` is injectable for tests."""
    own_conn = conn is None
    conn = conn or get_connection()
    conn.row_factory = sqlite3.Row
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    previous_start = start - timedelta(days=days)

    current = _window_rows(conn, start, end)
    previous_total = len(_window_rows(conn, previous_start, start))

    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_hour: dict[int, int] = {}
    for r in current:
        sev = r["severity"] or "unknown"
        cat = r["category"] or "unknown"
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_category[cat] = by_category.get(cat, 0) + 1
        by_hour[r["_dt"].hour] = by_hour.get(r["_dt"].hour, 0) + 1

    busiest_hour = None
    if by_hour:
        hour = max(sorted(by_hour), key=lambda h: by_hour[h])
        busiest_hour = {"hour_utc": hour, "count": by_hour[hour]}

    recent = sorted(current, key=lambda r: r["_dt"], reverse=True)[:5]
    result = {
        "days": days,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "total": len(current),
        "previous_total": previous_total,
        "change": len(current) - previous_total,
        "by_severity": dict(sorted(by_severity.items(), key=lambda kv: (_SEVERITY_ORDER.get(kv[0], 99), kv[0]))),
        "by_category": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "auto_remediated": sum(1 for r in current if r["auto_remediated"]),
        "busiest_hour": busiest_hour,
        "recurring_categories": [c for c, n in sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0])) if n >= 3],
        "recent": [
            {k: r[k] for k in ("timestamp", "severity", "category", "root_cause", "report_file")}
            for r in recent
        ],
    }
    recoveries = _recoveries_in_window(start, end)
    durations = [
        (float(r["duration_minutes"]), r.get("category") or "unknown") for r in recoveries
        if isinstance(r.get("duration_minutes"), (int, float)) and not isinstance(r.get("duration_minutes"), bool)
    ]
    longest = max(durations, key=lambda d: d[0]) if durations else None
    result["recoveries"] = {
        "count": len(recoveries),
        "median_minutes": round(_median([d[0] for d in durations]), 1) if durations else None,
        "longest_minutes": round(longest[0], 1) if longest else None,
        "longest_category": longest[1] if longest else None,
    }
    if own_conn:
        conn.close()
    return result


def format_digest(digest: dict[str, Any], fmt: str = "text") -> str:
    """Renders compute_digest() output as `text` (plain, safe to post to
    any chat channel), `markdown` (for a file or wiki page), or `json`."""
    if fmt == "json":
        return json.dumps(digest, indent=2)

    md = fmt == "markdown"
    days = digest["days"]
    lines: list[str] = []
    if md:
        lines.append(f"# Incident digest - last {days} day(s)")
        lines.append("")
        lines.append(f"_{digest['start'][:16]} to {digest['end'][:16]} UTC_")
        lines.append("")

    if digest["total"] == 0:
        lines.append(
            f"No incidents in the last {days} day(s)"
            + (f" (down from {digest['previous_total']} the {days} day(s) before)." if digest["previous_total"] else ".")
        )
        return "\n".join(lines)

    change = digest["change"]
    trend = "no change" if change == 0 else (f"up {change}" if change > 0 else f"down {-change}")
    bullet = "- " if md else ""
    lines.append(
        f"{bullet}{digest['total']} incident(s) in the last {days} day(s) "
        f"({trend} vs the previous {days} day(s): {digest['previous_total']})"
    )
    sev = ", ".join(f"{k}: {v}" for k, v in digest["by_severity"].items())
    cat = ", ".join(f"{k}: {v}" for k, v in digest["by_category"].items())
    lines.append(f"{bullet}By severity: {sev}")
    lines.append(f"{bullet}By category: {cat}")
    lines.append(f"{bullet}Auto-remediated: {digest['auto_remediated']} of {digest['total']}")
    rec = digest.get("recoveries") or {}
    if rec.get("count"):
        timing = ""
        if rec.get("median_minutes") is not None:
            def minutes(value: float) -> str:
                return f"{value:.1f}" if value < 10 else f"{value:.0f}"
            timing = (
                f" - median time to recover {minutes(rec['median_minutes'])} min, "
                f"longest {minutes(rec['longest_minutes'])} min ({rec['longest_category']})"
            )
        lines.append(f"{bullet}Recovered: {rec['count']}{timing}")
    if digest["busiest_hour"]:
        bh = digest["busiest_hour"]
        lines.append(f"{bullet}Busiest hour: {bh['hour_utc']:02d}:00 UTC ({bh['count']} incident(s))")
    if digest["recurring_categories"]:
        lines.append(
            f"{bullet}Keeps coming back (3+ times): {', '.join(digest['recurring_categories'])} - "
            "worth a root-cause fix or a threshold review"
        )
    lines.append("")
    lines.append("## Most recent" if md else "Most recent:")
    for r in digest["recent"]:
        cause = (r["root_cause"] or "").replace("\n", " ")
        if len(cause) > 120:
            cause = cause[:117] + "..."
        lines.append(f"- {r['timestamp'][:16]} {r['severity']} {r['category']}: {cause}")
    return "\n".join(lines)


def find_prunable(older_than_days: int, conn: sqlite3.Connection | None = None) -> list[dict[str, Any]]:
    """Returns the incidents (timestamp + report_file) older than
    `older_than_days` - what --prune would remove. Read-only; actual
    deletion happens in prune(). Incidents whose timestamp can't be
    parsed are never included, so a malformed row is left alone rather
    than guessed about."""
    own_conn = conn is None
    conn = conn or get_connection()
    conn.row_factory = sqlite3.Row
    cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)

    result = []
    for row in conn.execute("SELECT timestamp, report_file FROM incidents"):
        dt = _parse_ts(row["timestamp"])
        if dt is not None and dt < cutoff:
            result.append({"timestamp": row["timestamp"], "report_file": row["report_file"]})

    if own_conn:
        conn.close()
    return sorted(result, key=lambda r: r["timestamp"])


def prune(
    older_than_days: int,
    yes: bool = False,
    archive_dir: str | Path | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Removes incidents older than `older_than_days`: their report .md
    file under INCIDENT_DIR (if it still exists), their row in the SQLite
    index, and their line in history.jsonl. Dry-run unless `yes=True` -
    either way, the returned dict says what would be/was removed, so a
    dry run can be reviewed before committing to `--yes`.

    If `archive_dir` is given, report files are moved there instead of
    deleted (the SQLite row and history.jsonl line are still removed
    either way - the index only ever tracks the active retention window;
    the archived file is the durable copy). `archive_dir` is created if
    needed.

    Keeps to the same safety standard as everything else here: this only
    ever deletes/moves informational report files and its own index/history
    rows - it never touches a watched service or anything on the
    remediation allow-list."""
    own_conn = conn is None
    conn = conn or get_connection()
    to_remove = find_prunable(older_than_days, conn=conn)

    result: dict[str, Any] = {
        "older_than_days": older_than_days,
        "count": len(to_remove),
        "report_files": [r["report_file"] for r in to_remove if r["report_file"]],
        "dry_run": not yes,
        "archived": archive_dir is not None,
    }

    if not yes:
        if own_conn:
            conn.close()
        return result

    archive_path = Path(archive_dir) if archive_dir is not None else None
    if archive_path is not None:
        archive_path.mkdir(parents=True, exist_ok=True)

    removed_files = 0
    archived_files = 0
    for r in to_remove:
        if not r["report_file"]:
            continue
        src = INCIDENT_DIR / r["report_file"]
        try:
            if archive_path is not None:
                shutil.move(str(src), str(archive_path / src.name))
                archived_files += 1
            else:
                src.unlink()
                removed_files += 1
        except FileNotFoundError:
            pass
        except OSError:
            pass
    result["report_files_removed"] = removed_files
    result["report_files_archived"] = archived_files

    remove_timestamps = {r["timestamp"] for r in to_remove}
    if remove_timestamps:
        conn.executemany(
            "DELETE FROM incidents WHERE timestamp = ?", [(t,) for t in remove_timestamps]
        )
        conn.commit()

    if HISTORY_LOG.exists() and remove_timestamps:
        kept_lines = []
        for line in HISTORY_LOG.read_text().splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                kept_lines.append(line)  # leave malformed lines alone rather than guess
                continue
            if rec.get("timestamp") not in remove_timestamps:
                kept_lines.append(line)
        HISTORY_LOG.write_text("\n".join(kept_lines) + ("\n" if kept_lines else ""))

    if own_conn:
        conn.close()
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hermes Incident Commander - local incident search (SQLite, no server)"
    )
    from monitor import __version__
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--sync", action="store_true", help="(Re)build the index from history.jsonl")
    parser.add_argument("--search", metavar="QUERY", help="Search past incidents")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument(
        "--stats", action="store_true",
        help="Print summary stats (totals, by severity/category, auto-remediation rate, "
             "last 7/30 days, busiest category)",
    )
    parser.add_argument(
        "--digest", action="store_true",
        help="Summarize the last --days days (vs the --days days before): totals, severity/"
             "category breakdown, busiest hour, recurring categories, most recent incidents",
    )
    parser.add_argument("--days", type=int, default=7, help="Window for --digest in days (default: 7)")
    parser.add_argument(
        "--send", action="store_true",
        help="With --digest, also post it to every configured notification channel "
             "(Discord/Slack/Teams/generic webhook - never PagerDuty)",
    )
    parser.add_argument(
        "--format", choices=["text", "json", "csv", "markdown"], default="text",
        help="Output format (default: text). --search/--stats: text/json/csv. "
             "--digest: text/json/markdown.",
    )
    parser.add_argument(
        "--prune", action="store_true",
        help="Remove incidents older than --older-than-days: their report file, "
             "SQLite row, and history.jsonl line. Dry-run unless --yes is also given.",
    )
    parser.add_argument(
        "--older-than-days", type=int, default=90,
        help="Age threshold in days for --prune (default: 90)",
    )
    parser.add_argument(
        "--yes", action="store_true",
        help="Actually perform the --prune deletion (otherwise it's a dry run that only prints "
             "what would be removed)",
    )
    parser.add_argument(
        "--archive", metavar="DIR",
        help="With --prune --yes, move report files to DIR instead of deleting them "
             "(the SQLite/history rows are removed either way)",
    )
    args = parser.parse_args()

    if not args.sync and not args.search and not args.stats and not args.prune and not args.digest:
        parser.print_help()
        return
    if args.send and not args.digest:
        parser.error("--send only works together with --digest")
    if args.days < 1:
        parser.error("--days must be at least 1")
    if args.format == "markdown" and (args.search or args.stats):
        parser.error("--format markdown is only supported for --digest")
    if args.format == "csv" and args.digest:
        parser.error("--format csv is not supported for --digest (use json or markdown)")

    conn = get_connection()
    try:
        if args.sync:
            n = sync(conn)
            print(f"Synced {n} incident(s) into {DB_PATH}")

        if args.search:
            results = search(args.search, limit=args.limit, conn=conn)
            output = format_results(results, fmt=args.format)
            if output:
                print(output)

        if args.stats:
            print(format_stats(compute_stats(conn), fmt=args.format))

        if args.digest:
            sync(conn)  # cheap and idempotent - make sure the digest sees every incident
            digest = compute_digest(args.days, conn=conn)
            print(format_digest(digest, fmt=args.format))
            if args.send:
                from monitor.notifier import Notifier
                notifier = Notifier()
                if not notifier.configured:
                    print("Error: --send needs at least one notification channel configured "
                          "(DISCORD_WEBHOOK_URL, SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL or GENERIC_WEBHOOK_URL).",
                          file=sys.stderr)
                    raise SystemExit(1)
                results = notifier.send_digest(format_digest(digest, fmt="text"), days=args.days)
                for r in results:
                    print(f"[{'OK' if r.ok else 'FAILED'}] {r.channel}: {r.detail}", file=sys.stderr)
                if not results:
                    print("Error: no non-PagerDuty channel configured to send the digest to.", file=sys.stderr)
                    raise SystemExit(1)
                if not all(r.ok for r in results):
                    raise SystemExit(1)

        if args.prune:
            result = prune(args.older_than_days, yes=args.yes, archive_dir=args.archive, conn=conn)
            if result["dry_run"]:
                action = f"archive to {args.archive}" if args.archive else "remove"
                print(
                    f"[DRY RUN] Would {action} {result['count']} incident(s) older than "
                    f"{args.older_than_days} days ({len(result['report_files'])} report "
                    f"file(s)). Re-run with --yes to actually do it."
                )
            elif result["archived"]:
                print(
                    f"Removed {result['count']} incident(s) older than {args.older_than_days} "
                    f"days from the index ({result['report_files_archived']} report file(s) "
                    f"moved to {args.archive})."
                )
            else:
                print(
                    f"Removed {result['count']} incident(s) older than {args.older_than_days} "
                    f"days ({result['report_files_removed']} report file(s) deleted)."
                )
    finally:
        conn.close()


if __name__ == "__main__":
    main()
