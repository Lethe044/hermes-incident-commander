# Hermes Incident Commander

![Hermes Incident Commander](assets/banner.svg)

**An observe-first incident watchdog for Linux hosts and containers.** It
watches CPU, memory, every filesystem you care about, systemd services,
processes, and the HTTP/TCP/TLS/DNS endpoints your users actually hit. When
something breaks it asks Claude for a root-cause diagnosis, writes an
incident report, pages the right people - and, only if you opt in, applies a
fix from an allow-list you wrote yourself.

![Terminal recording](assets/demo.svg)

## Why it exists

Classic monitoring tells you *that* a threshold was crossed. At 3 AM the
on-call engineer still has to work out *why*, decide whether it matters, and
remember which runbook applies. Hermes Incident Commander does that first
pass for you and hands over a written diagnosis instead of a bare number -
without ever giving a language model a shell on your production box.

## Highlights

<div class="grid cards" markdown>

- **Claude triage, never a shell** - the model only ever sees metrics and
  check results, and answers with a structured diagnosis. Remediation is
  limited to an allow-list (restart *this* service, clean *this* log
  directory) and is off by default. See the [security model](security.md).
- **Checks that match reality** - CPU/memory/disk thresholds with an
  optional learned baseline, multiple filesystems, a
  [disk-full forecast](monitoring.md#disk-full-forecast), systemd services,
  processes, and HTTP, TCP, TLS-expiry and DNS checks.
- **Alerts people don't mute** - Discord, Slack, Microsoft Teams,
  PagerDuty and any webhook, with routing, quiet hours, maintenance
  windows, flapping detection, a rate limit for incident storms, P0
  reminders, `hermes-ic ack`, recovery messages and runbook links.
- **A memory of every incident** - Markdown reports, a SQLite index with
  full-text search, a weekly digest with time-to-recover, and an offline
  HTML dashboard.
- **Fits your stack** - `pip install`, a hardened Docker image, a
  Kubernetes DaemonSet that passes the `restricted` Pod Security Standard,
  a one-command systemd installer, Prometheus metrics and a ready-made
  Grafana dashboard.

</div>

## Where to go next

- New here? Start with **[Getting started](getting-started.md)** - you can
  have a first check running in two minutes.
- Writing a config? The **[configuration reference](configuration.md)**
  lists every setting with its default.
- Putting it on a server? See **[Deployment](deployment.md)**.
- Curious about the agentic, fully autonomous mode built on Hermes Agent?
  See **[Hermes Agent mode](hermes.md)**.
