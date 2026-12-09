# Security policy

Hermes Incident Commander runs on production hosts and can, if you opt in,
restart services and delete old log files. We take reports about it
seriously.

## Supported versions

Security fixes go into the latest minor release. Please upgrade before
reporting, if you can.

| Version | Supported |
| --- | --- |
| latest 2.x release | ✅ |
| older releases | ❌ |

## Reporting a vulnerability

**Please don't open a public issue for security problems.**

Report privately through GitHub:
[**Report a vulnerability**](https://github.com/Lethe044/hermes-incident-commander/security/advisories/new)
(Security tab, "Report a vulnerability"). Include:

- what an attacker could do, and what they need first (local user, network
  access to `/metrics`, control of a webhook endpoint, ...);
- the version, how it's deployed (pip, Docker, Kubernetes, systemd), and
  the relevant part of the config;
- steps to reproduce, or a proof of concept.

You can expect an acknowledgement within a few days, and we'll keep you
posted while we work on a fix. Once a fix is released we'll publish a
GitHub Security Advisory and credit you, unless you'd rather stay anonymous.

## What counts

Especially interesting:

- any way to make the standalone watchdog run a command, restart a service
  or delete a file **outside the configured allow-list**;
- any way for the model's output, a check response, a config value or a
  webhook response to reach a shell;
- secrets (API keys, webhook URLs, PagerDuty keys) ending up somewhere they
  shouldn't - logs, reports, `/metrics`, the unit file;
- anything that weakens the published container image or Kubernetes
  manifest below what [SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md) promises.

Out of scope: the demo, the Hermes Agent skill and the RL environment give
the model a shell **by design** and must only run in a sandbox - that is
documented, not a vulnerability. The same goes for `/metrics` being
unauthenticated when you bind it to a public address yourself.

## Verifying releases

Release packages on PyPI carry attestations from this repository's publish
workflow, and release container images are signed with cosign and ship an
SBOM and build provenance. See
[Verifying what you run](https://lethe044.github.io/hermes-incident-commander/deployment/#verifying-what-you-run).

The full threat model is in
[SAFETY.md](https://github.com/Lethe044/hermes-incident-commander/blob/main/SAFETY.md).
