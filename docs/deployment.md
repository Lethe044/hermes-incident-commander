# Deployment

Three supported ways to run the watchdog permanently. All of them are
observe-only unless you configure [auto-remediation](remediation.md).

## systemd

`scripts/install-watchdog.sh` installs the watchdog as a systemd service
that starts on boot and restarts if it crashes. It is a **dry run by
default** - it prints the exact unit file and commands - and nothing changes
until you pass `--yes`.

```bash
./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml           # dry run
sudo ./scripts/install-watchdog.sh --config /etc/hermes/watchdog.yaml --yes
sudo ./scripts/install-watchdog.sh --yes --auto-remediate --adaptive-thresholds
sudo ./scripts/install-watchdog.sh --yes --with-prune-timer --prune-older-than-days 90
sudo ./scripts/install-watchdog.sh --yes --with-digest-timer --digest-days 7
sudo ./scripts/install-watchdog.sh --uninstall --yes                       # remove everything it installed
```

- Your `ANTHROPIC_API_KEY`, webhook URLs, PagerDuty key and heartbeat URL
  are copied from your environment into a root-only (`chmod 600`)
  EnvironmentFile, never into the unit file, which is often world-readable.
- Flags the installer doesn't recognise are passed to the watchdog
  unchanged (`--config`, `--cpu-threshold`, `--metrics-port`, ...). Use
  absolute paths.
- `--with-prune-timer` adds a daily retention job; `--with-digest-timer`
  posts the [weekly digest](incidents.md#weekly-digest) every Monday at
  09:00.
- It refuses to install with `--yes` when systemd isn't running as PID 1
  (for example inside a container), instead of failing halfway.

## Docker

The image `ghcr.io/lethe044/hermes-incident-commander` (multi-arch: amd64
and arm64) runs `hermes-ic-watchdog` as an unprivileged user (uid 10001),
serves `/metrics` on port 9877, and has a `HEALTHCHECK` that fails if the
poll loop stalls. It works with a read-only root filesystem and every
capability dropped.

```bash
docker run -d --name hermes-watchdog \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  --env-file .env \
  -v hermes-data:/home/hermes/.hermes \
  -v /:/host:ro \
  -p 127.0.0.1:9877:9877 \
  ghcr.io/lethe044/hermes-incident-commander:latest \
  --metrics-host 0.0.0.0 --metrics-port 9877 --disk-path /host
```

[`docker-compose.example.yml`](https://github.com/Lethe044/hermes-incident-commander/blob/main/docker-compose.example.yml)
is the same setup for Compose. What a container can and can't see:

- **CPU and memory** come from `/proc`, which reports host-wide numbers -
  or, with `--metrics-source cgroup`, the container's own usage against its
  `--cpus` / `--memory` limits.
- **Disk** needs the host filesystem mounted read-only (`-v /:/host:ro`)
  and `--disk-path /host`; otherwise you measure the container's own
  overlay filesystem.
- **systemd services** can't be watched or restarted from inside a
  container. Leave `watched_services` and `restart_services` empty there and
  use the systemd installer for that.
- **Never** mount `/var/run/docker.sock` into it. Nothing here needs it, and
  it would turn a read-only monitor into something that can control the
  host.

Maintenance windows and acknowledgements work through `docker exec`:

```bash
docker exec hermes-watchdog hermes-ic maintenance start --minutes 30 --reason deploy
docker exec hermes-watchdog hermes-ic ack
```

## Kubernetes

[`deploy/kubernetes/hermes-watchdog.yaml`](https://github.com/Lethe044/hermes-incident-commander/blob/main/deploy/kubernetes/hermes-watchdog.yaml)
runs one observe-only watchdog per node as a DaemonSet, configured through
a ConfigMap, with secrets from an optional `hermes-watchdog-env` Secret:

```bash
kubectl apply -f deploy/kubernetes/hermes-watchdog.yaml
kubectl -n hermes-incident-commander create secret generic hermes-watchdog-env --from-env-file=.env
kubectl -n hermes-incident-commander rollout restart daemonset/hermes-watchdog
```

Its namespace enforces the `restricted` Pod Security Standard and the pod
complies: non-root, read-only root filesystem, all capabilities dropped, no
`hostPath`, no service-account token. It watches node-wide CPU and memory,
the node's container storage, and any HTTP/TCP/TLS/DNS checks you add -
in-cluster Services included. The manifest is validated in CI against
Kubernetes 1.27 and 1.30 schemas. Details, including per-node maintenance
windows, are in
[`deploy/kubernetes/README.md`](https://github.com/Lethe044/hermes-incident-commander/blob/main/deploy/kubernetes/README.md).

## Verifying what you run

Release images and packages carry supply-chain metadata you can check:

- **PyPI** - every release is uploaded with Trusted Publishing and carries a
  [PEP 740](https://peps.python.org/pep-0740/) attestation tying it to this
  repository's `publish.yml` workflow; PyPI shows it under "Verified
  details" on the project page.
- **Docker** - release images are signed keylessly with
  [cosign](https://github.com/sigstore/cosign) by the release workflow:

```bash
cosign verify ghcr.io/lethe044/hermes-incident-commander:latest \
  --certificate-identity-regexp '^https://github.com/Lethe044/hermes-incident-commander/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Images also ship an SBOM and build provenance attestation
(`docker buildx imagetools inspect ... --format '{{ json .SBOM }}'`).
Signing, SBOMs and provenance apply to releases from 2.14.0 on.
