"""
Hermes Incident Commander - umbrella CLI
==========================================
One entry point with subcommands, alongside the existing per-tool
console scripts (hermes-ic-watchdog, hermes-ic-search, ...), which keep
working unchanged:

    hermes-ic watch [watchdog options]        # = hermes-ic-watchdog
    hermes-ic db [incident index options]     # = hermes-ic-search
    hermes-ic digest [--days N] [--send]      # = hermes-ic-search --digest ...
    hermes-ic dashboard [dashboard options]   # = hermes-ic-dashboard
    hermes-ic notify-test                     # = hermes-ic-notify-test
    hermes-ic maintenance start|extend|status|end   # hold notifications during planned work
    hermes-ic ack [TARGET] [--note ...]       # list / acknowledge open incidents
    hermes-ic version

Each subcommand hands its remaining arguments to the existing module's own
argparse-based main(), so `hermes-ic watch --help` shows exactly the same
options as `hermes-ic-watchdog --help`. Standard library only.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

USAGE = """usage: hermes-ic <command> [options]

Hermes Incident Commander - detect, diagnose and (allow-listed) remediate host incidents.

commands:
  watch         run the watchdog (observe-only unless --auto-remediate)
  db            search, summarize, digest or prune the local incident index
  digest        summary of recent incidents (same as: db --digest ...)
  dashboard     generate the offline HTML dashboard
  notify-test   send a test message to every configured notification channel
  maintenance   hold notifications during planned work: start | extend | status | end
  ack           list open incidents, or acknowledge one (stops P0 reminders, acks PagerDuty)
  version       print the version

Run `hermes-ic <command> --help` for that command's options."""


def _watch() -> None:
    from monitor.watchdog import main
    main()


def _db() -> None:
    from monitor.incident_db import main
    main()


def _dashboard() -> None:
    from monitor.dashboard import main
    main()


def _notify_test() -> None:
    from monitor.notifier import test_notify
    test_notify()


COMMANDS: dict[str, Callable[[], None]] = {
    "watch": _watch,
    "db": _db,
    "digest": _db,
    "dashboard": _dashboard,
    "notify-test": _notify_test,
    "maintenance": lambda: None,  # dispatched directly in main(), see below
    "ack": lambda: None,          # dispatched directly in main(), see below
}


def main(argv: list[str] | None = None) -> int:
    from monitor import __version__

    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    command, rest = args[0], args[1:]
    if command in ("version", "--version", "-V"):
        print(f"hermes-ic {__version__}")
        return 0
    if command not in COMMANDS:
        print(f"hermes-ic: unknown command '{command}'\n\n{USAGE}", file=sys.stderr)
        return 2
    if command == "digest":
        rest = ["--digest", *rest]
    if command in ("maintenance", "ack"):
        if command == "maintenance":
            from monitor.maintenance import main as sub_main
        else:
            from monitor.watchdog import ack_main as sub_main
        try:
            return sub_main(rest)
        except SystemExit as exc:  # argparse --help / usage errors
            code = exc.code
            return code if isinstance(code, int) else (0 if code is None else 1)

    saved_argv = sys.argv
    sys.argv = [f"hermes-ic {command}", *rest]
    try:
        COMMANDS[command]()
    except SystemExit as exc:  # argparse --help/errors and explicit exits
        code = exc.code
        return code if isinstance(code, int) else (0 if code is None else 1)
    finally:
        sys.argv = saved_argv
    return 0


def entry_point() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entry_point()
