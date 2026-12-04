# Roadmap

A living backlog of ideas for Hermes Incident Commander. Unlike
[CHANGELOG.md](CHANGELOG.md) (what shipped), this file is for what's next -
it's meant to be edited outside of releases, so the project always has
somewhere to grow into.

Items move from here into a release's `CHANGELOG.md` entry once they ship.
If you want to pick one up, open an issue first so two people don't build
the same thing - see [CONTRIBUTING.md](CONTRIBUTING.md).

## Under consideration

- **Multi-host watchdog** - one watchdog process polling several hosts over
  SSH instead of one process per host. Needs careful thought before it
  touches `SAFETY.md`'s threat model - remote command execution changes the
  risk profile even if remediation stays allow-listed.
- **Slash-command / webhook query into `incident_db.py`** - let a Slack or
  Discord bot answer "have we seen X before?" by querying the SQLite index
  directly, instead of requiring shell access to the host. Needs Slack/Discord
  signature verification designed carefully before it's exposed to the network.
- **Per-category notification routing** - e.g. send `disk` incidents only
  to Slack and P0s to PagerDuty + Teams, instead of every alert to every
  configured channel. Needs a config shape that stays readable and a
  `--validate-config` check for it.
- **Rename the top-level `monitor`/`demo`/`environments` packages** under a
  single `hermes_incident_commander` namespace. They're generic names to
  install into a shared site-packages now that the project is on PyPI.
  Breaking change for anyone importing them directly, so it needs a
  deprecation path (re-export shims for at least one minor release).
- **Container-aware metrics** - inside Docker, `psutil` reports host-wide
  CPU/memory from `/proc`. An option to read the container's own cgroup
  limits/usage instead would make the image useful for watching a single
  container, not just the host.
- **`hermes-ic` umbrella command** - one entry point with subcommands
  (`hermes-ic watch`, `hermes-ic search`, `hermes-ic dashboard`) alongside
  the existing `hermes-ic-*` scripts.

## Explicitly out of scope (for now)

- Anything that would give the watchdog's model arbitrary shell access.
  That's what `demo/demo_incident.py` and the RL environment are for, and
  they're sandbox-only by design - see `SAFETY.md`.
- A hosted/SaaS version of the dashboard. It's intentionally a single
  offline HTML file with no server; that's a feature, not a gap.

## How to propose something new

Open an issue with the `enhancement` label describing the problem it
solves (not just the feature). If it's accepted, it gets added here; once
someone's actively working on it, link the PR from the entry.
