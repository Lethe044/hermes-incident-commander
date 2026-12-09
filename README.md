<p align="center">
  <a href="https://lethe044.github.io/hermes-incident-commander/">
    <img src="https://raw.githubusercontent.com/Lethe044/hermes-incident-commander/main/docs/assets/banner.svg" alt="Hermes Incident Commander - detect, diagnose and safely fix host incidents, with Claude on call" width="820">
  </a>
</p>

<p align="center">
  <a href="https://github.com/Lethe044/hermes-incident-commander/actions/workflows/ci.yml"><img src="https://github.com/Lethe044/hermes-incident-commander/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Lethe044/hermes-incident-commander/actions/workflows/docker.yml"><img src="https://github.com/Lethe044/hermes-incident-commander/actions/workflows/docker.yml/badge.svg" alt="Docker"></a>
  <a href="https://lethe044.github.io/hermes-incident-commander/"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Flethe044.github.io%2Fhermes-incident-commander%2Fbadges%2Fcoverage.json" alt="Coverage"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Lethe044/hermes-incident-commander"><img src="https://api.scorecard.dev/projects/github.com/Lethe044/hermes-incident-commander/badge" alt="OpenSSF Scorecard"></a>
  <br>
  <a href="https://pypi.org/project/hermes-incident-commander/"><img src="https://img.shields.io/pypi/v/hermes-incident-commander.svg?color=8957e5" alt="PyPI"></a>
  <a href="https://pypi.org/project/hermes-incident-commander/"><img src="https://img.shields.io/pypi/pyversions/hermes-incident-commander.svg" alt="Python versions"></a>
  <a href="https://pepy.tech/projects/hermes-incident-commander"><img src="https://static.pepy.tech/badge/hermes-incident-commander/month" alt="Downloads per month"></a>
  <a href="https://lethe044.github.io/hermes-incident-commander/"><img src="https://img.shields.io/badge/docs-online-2f81f7.svg" alt="Documentation"></a>
  <a href="https://github.com/Lethe044/hermes-incident-commander/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT license"></a>
</p>

<p align="center">
  <b>An observe-first incident watchdog for Linux hosts and containers.</b><br>
  It notices when something breaks, asks Claude <i>why</i>, writes the incident up, pages the right people -<br>
  and only fixes things you explicitly allowed. The model never gets a shell.
</p>

<p align="center">
  <a href="https://lethe044.github.io/hermes-incident-commander/getting-started/">Getting started</a> ·
  <a href="https://lethe044.github.io/hermes-incident-commander/">Documentation</a> ·
  <a href="https://lethe044.github.io/hermes-incident-commander/configuration/">Configuration</a> ·
  <a href="https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md">Security model</a> ·
  <a href="https://github.com/Lethe044/hermes-incident-commander/blob/main/CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Lethe044/hermes-incident-commander/main/docs/assets/demo.svg" alt="Terminal recording: --test-checks finds a failing endpoint, --once records an incident, hermes-ic ack acknowledges it" width="820">
</p>
<p align="center"><sub>Recorded from real runs against a local test service (home directory shortened to <code>~</code>).</sub></p>

---

## Why

Classic monitoring tells you *that* a threshold was crossed. At 3 AM someone
still has to work out *why*, decide whether it matters, and find the right
runbook. Hermes Incident Commander does that first pass for you: you get a
written diagnosis with a severity and a likely root cause, not just a red
graph - and it never hands a language model a shell on your production box
to get there.

## Features

<table>
<tr>
<td width="50%" valign="top">

**🔍 Watches what actually breaks**
- CPU, memory and any number of filesystems, with optional learned thresholds
- **Disk-full forecast**: "/var will be full in ~9 h"
- systemd services and plain processes
- HTTP, TCP, **TLS certificate expiry** and DNS checks
- Container-aware (cgroup v1/v2) metrics

</td>
<td width="50%" valign="top">

**🧠 Diagnoses, safely**
- Claude triage: severity, category, root cause, recommended actions
- Rule-based fallback when there's no API key or the API is down
- Auto-remediation is **off by default** and limited to an allow-list
- `--dry-run` shows exactly what would happen

</td>
</tr>
<tr>
<td valign="top">

**📣 Alerts people don't mute**
- Slack, Discord, Microsoft Teams, PagerDuty, any webhook
- Routing by severity and category
- Quiet hours, maintenance windows, flapping detection, incident-storm rate limit
- P0 reminders, `hermes-ic ack`, recovery messages, runbook links
- Dead-man's switch heartbeat

</td>
<td valign="top">

**📚 Remembers every incident**
- Markdown reports and a SQLite index with full-text search
- Weekly digest with time-to-recover
- Offline HTML dashboard
- Prometheus `/metrics` and a ready-made Grafana dashboard

</td>
</tr>
</table>

## Quick start

```bash
pip install hermes-incident-commander
export ANTHROPIC_API_KEY=sk-ant-...        # optional - without it you get a rule-based diagnosis
hermes-ic watch --once                     # one check, observe-only
```

Then write a config, check it, and run it for real:

```bash
hermes-ic watch --print-example-config > watchdog.yaml
hermes-ic watch --config watchdog.yaml --validate-config
hermes-ic watch --config watchdog.yaml --test-checks
hermes-ic watch --config watchdog.yaml
```

<details>
<summary><b>Docker</b></summary>

```bash
docker run -d --name hermes-watchdog \
  --read-only --tmpfs /tmp --cap-drop ALL \
  --env-file .env \
  -v hermes-data:/home/hermes/.hermes -v /:/host:ro \
  -p 127.0.0.1:9877:9877 \
  ghcr.io/lethe044/hermes-incident-commander:latest \
  --metrics-host 0.0.0.0 --metrics-port 9877 --disk-path /host
```

</details>

<details>
<summary><b>Kubernetes</b></summary>

```bash
kubectl apply -f https://raw.githubusercontent.com/Lethe044/hermes-incident-commander/main/deploy/kubernetes/hermes-watchdog.yaml
kubectl -n hermes-incident-commander create secret generic hermes-watchdog-env --from-env-file=.env
```

A DaemonSet that passes the `restricted` Pod Security Standard. See
[deploy/kubernetes](https://github.com/Lethe044/hermes-incident-commander/tree/main/deploy/kubernetes).

</details>

<details>
<summary><b>systemd</b></summary>

```bash
git clone https://github.com/Lethe044/hermes-incident-commander && cd hermes-incident-commander
./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml          # dry run
sudo ./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml --yes
```

</details>

## A config that pays for itself

```yaml
disk_threshold: 85
extra_disk_paths: [/var]
disk_forecast_hours: 24              # warn a day before a disk fills up

watched_services: [nginx, postgresql]
http_checks:
  - name: shop
    url: https://shop.example.com/health
    contains: '"status":"ok"'
tls_checks:
  - host: shop.example.com
    warn_days: 21

notification_routing:
  - severities: [P0]
    channels: [pagerduty, slack]
  - channels: [slack]
quiet_hours:
  - {start: "02:00", end: "03:00"}   # the nightly batch job
p0_renotify_minutes: 30
notify_on_recovery: true
runbooks:
  default: https://wiki.example.com/runbooks/on-call
```

Every setting is in the [configuration reference](https://lethe044.github.io/hermes-incident-commander/configuration/).

## How it works

```mermaid
flowchart LR
    P[Poll: metrics + checks] --> B{Breach?}
    B -- no --> R[Recovered? resolve, log time-to-recover]
    B -- "yes, N polls in a row" --> T[Claude triage<br/>or rule-based fallback]
    T --> A{Auto-remediate<br/>enabled?}
    A -- "yes, and on the allow-list" --> F[Restart that service /<br/>clean that log dir]
    A -- no --> W
    F --> W[Report + SQLite index]
    W --> N{Quiet hours, maintenance,<br/>flapping, rate limit?}
    N -- no --> S[Route to Slack, Teams,<br/>PagerDuty, ...]
    N -- yes --> H[Held, counted in /metrics]
```

## Safety model

| | Standalone watchdog (this README) | [Hermes Agent mode](https://lethe044.github.io/hermes-incident-commander/hermes/) |
| --- | --- | --- |
| What the model sees | metrics and check results | a terminal |
| What it can do | recommend; fixes only from your allow-list | anything a shell can do |
| Default | observe-only | sandbox only |
| Where to run it | production hosts | disposable VMs / containers |

Details, including the Docker and Kubernetes hardening and the release
supply chain (PyPI attestations, signed images, SBOMs), are in
[SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md).
Found a vulnerability? See [SECURITY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SECURITY.md).

## How it fits with other tools

Hermes Incident Commander is not a replacement for a metrics platform.

| You want... | Reach for |
| --- | --- |
| Long-term metrics for a fleet, PromQL, dashboards | Prometheus + Grafana (the watchdog exports to them) |
| Uptime checks with a public status page | Uptime Kuma, Better Stack, ... |
| Per-second, zero-config host metrics | Netdata |
| **A written diagnosis and a safe first response on each host, with incident history** | **Hermes Incident Commander** |

Most people run it alongside one of the others.

## Hermes Agent mode

The project began as an entry for the NousResearch
[Hermes Agent](https://hermes-agent.nousresearch.com) hackathon. The
original, fully agentic mode - where Hermes investigates with real shell
tools, fixes the problem, and writes a prevention skill - is still here, with
a demo and an [Atropos](https://github.com/NousResearch/atropos) RL training
environment. Run it only in a sandbox. See
[Hermes Agent mode](https://lethe044.github.io/hermes-incident-commander/hermes/).

## Contributing

Bug reports, new checks and notifier integrations are welcome - see
[CONTRIBUTING.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/CONTRIBUTING.md)
and the [roadmap](https://github.com/Lethe044/hermes-incident-commander/blob/main/ROADMAP.md).
Every change runs a 400+ test suite on Python 3.10-3.13, a Docker image
smoke test, a Kubernetes manifest check, CodeQL and a strict docs build.
Please follow the [code of conduct](https://github.com/Lethe044/hermes-incident-commander/blob/main/CODE_OF_CONDUCT.md).

## Star history

<a href="https://star-history.com/#Lethe044/hermes-incident-commander&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Lethe044/hermes-incident-commander&type=Date&theme=dark" />
    <img alt="Star history chart" src="https://api.star-history.com/svg?repos=Lethe044/hermes-incident-commander&type=Date" width="600" />
  </picture>
</a>

## License

[MIT](https://github.com/Lethe044/hermes-incident-commander/blob/main/LICENSE)
