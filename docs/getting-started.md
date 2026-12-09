# Getting started

The watchdog runs on any Linux host (and macOS, minus systemd features) with
Python 3.10 or newer. It works without an API key - you get a rule-based
diagnosis instead of Claude triage - so you can try everything first and add
`ANTHROPIC_API_KEY` later.

## 1. Install

=== "pip"

    ```bash
    pip install hermes-incident-commander
    hermes-ic version
    ```

=== "Docker"

    ```bash
    docker run -d --name hermes-watchdog \
      -e ANTHROPIC_API_KEY=sk-ant-... \
      -v hermes-data:/home/hermes/.hermes \
      -v /:/host:ro \
      -p 127.0.0.1:9877:9877 \
      ghcr.io/lethe044/hermes-incident-commander:latest \
      --metrics-host 0.0.0.0 --metrics-port 9877 --disk-path /host
    ```

    See [Deployment](deployment.md#docker) for what a container can and
    can't see.

=== "From source"

    ```bash
    git clone https://github.com/Lethe044/hermes-incident-commander
    cd hermes-incident-commander
    pip install -e .
    ```

## 2. Run a first check

```bash
export ANTHROPIC_API_KEY=sk-ant-...   # optional
hermes-ic watch --once
```

`--once` runs a single check and exits. Nothing is restarted or deleted:
the watchdog is observe-only unless you explicitly turn on
[auto-remediation](remediation.md).

## 3. Write a config

```bash
hermes-ic watch --print-example-config > watchdog.yaml
```

The example is fully commented. A small, realistic starting point:

```yaml
cpu_threshold: 90
mem_threshold: 90
disk_threshold: 85
extra_disk_paths: [/var]
disk_forecast_hours: 24

watched_services: [nginx, postgresql]

http_checks:
  - name: shop
    url: https://shop.example.com/health
    contains: '"status":"ok"'
tls_checks:
  - host: shop.example.com
    warn_days: 21

runbooks:
  default: https://wiki.example.com/runbooks/on-call
```

Every setting is described in the [configuration reference](configuration.md).

## 4. Check the config before trusting it

```bash
hermes-ic watch --config watchdog.yaml --validate-config   # typos, bad values, unreachable rules
hermes-ic watch --config watchdog.yaml --test-checks       # run every check once, record nothing
```

`--test-checks` prints a table like this and exits 1 if anything failed:

```text
PASS  http    shop            3 ms  HTTP 200
FAIL  http    checkout        1 ms  HTTP 503 (expected 2xx/3xx)
FAIL  tcp     postgres        1 ms  connection failed: [Errno 111] Connection refused
PASS  dns     shop-dns        0 ms  resolves to 127.0.0.1
PASS  process gunicorn               running

3/5 check(s) passed.
```

## 5. Get notified

Set any subset of these and the watchdog alerts every configured channel
(narrow it down later with [routing](alerting.md#routing)):

```bash
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
export DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
export TEAMS_WEBHOOK_URL=https://...
export PAGERDUTY_ROUTING_KEY=...
export GENERIC_WEBHOOK_URL=https://...

hermes-ic notify-test     # sends a test message to each one
```

## 6. Run it for real

```bash
hermes-ic watch --config watchdog.yaml          # in the foreground

# or as a systemd service, from a clone of the repository:
sudo cp watchdog.yaml /etc/hermes/watchdog.yaml
./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml         # dry run: shows the unit it would write
sudo ./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml --yes
```

Flags the installer doesn't know are passed straight to the watchdog, so
use an absolute `--config` path. The [Deployment](deployment.md) page
covers systemd, Docker and Kubernetes in detail.

## 7. Look back

```bash
hermes-ic digest                   # what happened this week, vs last week
hermes-ic db --search nginx        # have we seen this before?
hermes-ic dashboard --open         # offline HTML dashboard
```
