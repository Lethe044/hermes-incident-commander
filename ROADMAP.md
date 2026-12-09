# Roadmap

A living backlog of ideas for Hermes Incident Commander. Unlike
[CHANGELOG.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/CHANGELOG.md) (what shipped), this file is for what's next -
it's meant to be edited outside of releases, so the project always has
somewhere to grow into.

Items move from here into a release's `CHANGELOG.md` entry once they ship.
If you want to pick one up, open an issue first so two people don't build
the same thing - see [CONTRIBUTING.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/CONTRIBUTING.md).

## Under consideration

- **Multi-host watchdog** - one watchdog process polling several hosts over
  SSH instead of one process per host. Needs careful thought before it
  touches `SAFETY.md`'s threat model - remote command execution changes the
  risk profile even if remediation stays allow-listed.
- **Slash-command / webhook query into `incident_db.py`** - let a Slack or
  Discord bot answer "have we seen X before?" by querying the SQLite index
  directly, instead of requiring shell access to the host. Needs Slack/Discord
  signature verification designed carefully before it's exposed to the network.
- **Rename the top-level `monitor`/`demo`/`environments` packages** under a
  single `hermes_incident_commander` namespace. They're generic names to
  install into a shared site-packages now that the project is on PyPI.
  Breaking change for anyone importing them directly, so it needs a
  deprecation path (re-export shims for at least one minor release).
- **Helm chart** - the DaemonSet in `deploy/kubernetes/` as a chart with
  values for thresholds, checks, routing and the Secret name, published
  alongside the image. Waiting on `helm lint`/`helm template` being part of
  CI, so the chart is tested like everything else.
- **Shared maintenance windows for multi-node setups** - today each
  watchdog keeps its own maintenance state; an optional shared location
  (e.g. a mounted file or a ConfigMap) would let one command cover a whole
  fleet.
- **Acknowledge from chat** - acknowledging a P0 straight from a Slack /
  Discord / Teams button instead of `hermes-ic ack`. Needs signed inbound
  webhooks, so it's grouped with the slash-command item above and won't be
  built without a careful design.
- **Inode usage** - most "disk full" outages that aren't about bytes are
  about inodes; add an inode-percentage threshold alongside each
  filesystem.

- **Pin the Docker base image by digest** - Scorecard's "Pinned
  Dependencies" check also looks at the `FROM` line. Dependabot can keep a
  digest-pinned `python:3.12-slim` current.
- **Branch protection / rulesets on `main`** - require the CI, Docker,
  Docs and CodeQL checks before merging (a repository setting, not code;
  also part of the Scorecard score).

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
