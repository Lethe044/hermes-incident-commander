# Safe auto-remediation

Out of the box the watchdog **only observes**: it detects, diagnoses,
writes reports and sends alerts. It never gives the model a shell, and it
never acts on its own unless you opt in.

## Opting in

Remediation needs two things: `auto_remediate: true` (or
`--auto-remediate`) **and** an allow-list that names exactly what may be
touched.

```yaml
auto_remediate: true
watched_services: [nginx]
remediation_allowlist:
  restart_services: [nginx]          # list it in watched_services too (--validate-config warns otherwise)
  clean_log_dirs: [/var/log/myapp]   # only files older than max_log_age_days
  max_log_age_days: 14
```

Claude's diagnosis can *recommend* an action, but the watchdog only carries
it out if it matches the allow-list exactly - restart *this* service, clean
*this* directory. Anything else is reported, not done. A
[fallback diagnosis](alerting.md#when-claude-is-unavailable) never triggers
remediation, and neither do P0 reminders.

## Preview first

```bash
hermes-ic watch --config watchdog.yaml --dry-run
```

`--dry-run` runs one check and prints exactly what would be restarted or
deleted (prefixed `[DRY RUN]`) without doing it, notifying anyone, or
opening a PagerDuty incident. Use it to validate a new allow-list before
turning `--auto-remediate` on for real, and run `--validate-config` to
catch allow-list entries that can never match - for example a
`restart_services` entry that isn't in `watched_services`.

## What remediation can never do

- Run arbitrary commands, or anything the model suggests outside the
  allow-list.
- Restart a service that isn't listed, or delete files outside the listed
  directories or newer than `max_log_age_days`.
- Act inside a container on the host's systemd services - there is no
  systemd in there; use the [systemd installer](deployment.md#systemd) for
  that.

The full threat model is in the [security model](security.md).
