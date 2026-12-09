#!/usr/bin/env python3
"""Turn a coverage.py JSON report into a shields.io "endpoint" badge.

    python scripts/coverage_badge.py coverage.json site/badges/coverage.json

The docs workflow publishes the result with the documentation site, and the
README badge reads it through https://img.shields.io/endpoint - so the
badge needs no third-party coverage service or token. Standard library
only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def badge(percent: float) -> dict[str, object]:
    if percent >= 90:
        color = "brightgreen"
    elif percent >= 80:
        color = "green"
    elif percent >= 70:
        color = "yellowgreen"
    elif percent >= 60:
        color = "yellow"
    else:
        color = "red"
    return {"schemaVersion": 1, "label": "coverage", "message": f"{percent:.0f}%", "color": color}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    report = json.loads(Path(argv[0]).read_text())
    percent = float(report["totals"]["percent_covered"])
    out = Path(argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(badge(percent)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
