# Kubernetes

`hermes-watchdog.yaml` runs the watchdog as a **DaemonSet** - one
observe-only watchdog per node - in its own namespace.

```bash
kubectl apply -f deploy/kubernetes/hermes-watchdog.yaml
kubectl -n hermes-incident-commander create secret generic hermes-watchdog-env \
  --from-env-file=.env
kubectl -n hermes-incident-commander rollout restart daemonset/hermes-watchdog   # pick up the secret
kubectl -n hermes-incident-commander logs -l app.kubernetes.io/component=watchdog -f
```

The secret is optional: without `ANTHROPIC_API_KEY` incidents still get a
rule-based diagnosis, and without webhook variables they're only written to
reports and `/metrics`. See `.env.example` for every supported variable.

## What it watches

| Signal | Source inside the pod |
| --- | --- |
| CPU / memory | `/proc` - node-wide numbers (set `metrics_source: cgroup` to watch the pod's own limits instead) |
| Disk | the pod's root filesystem - i.e. the node's container storage, which is what fills up when images and logs pile up |
| HTTP / TCP checks | anything the pod can reach, including in-cluster Services |
| systemd services, auto-remediation | not available - by design, see below |

Edit the `hermes-watchdog-config` ConfigMap to set thresholds, checks,
routing, quiet hours and so on (validate locally first with
`hermes-ic watch --config watchdog.yaml --validate-config`), then
`kubectl rollout restart` the DaemonSet.

## Maintenance windows

Maintenance state is per pod (it lives in the pod's `emptyDir`), so start
a window on every node's watchdog:

```bash
for pod in $(kubectl -n hermes-incident-commander get pods -l app.kubernetes.io/component=watchdog -o name); do
  kubectl -n hermes-incident-commander exec "$pod" -- hermes-ic maintenance start --minutes 30 --reason "cluster upgrade"
done
```

The same goes for `hermes-ic ack` (acknowledging a P0 stops its reminders
on that node's watchdog): `kubectl exec` into the pod that paged you, as
shown in the alert's `Report:` line.

## Security

The namespace enforces the Kubernetes
[`restricted` Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
and the pod meets it: non-root (uid 10001), read-only root filesystem, no
privilege escalation, all Linux capabilities dropped, `RuntimeDefault`
seccomp, no service-account token (it never talks to the Kubernetes API),
no `hostPath`, no host PID/network namespaces. It cannot restart pods,
delete files on the node, or change anything in the cluster.

`/metrics` listens on port 9877 inside the pod network and is
unauthenticated (read-only numbers). If your cluster isn't otherwise
segmented, add a `NetworkPolicy` that only lets your Prometheus reach it.

## Keeping incident history across pod rescheduling

Reports and the SQLite index live in an `emptyDir`, which survives container
restarts but not the pod moving to another node. Webhook notifications and
the weekly digest are the durable record in that setup. If you want reports
kept on each node instead, replace the `data` volume with a `hostPath`
(for example `/var/lib/hermes-incident-commander`, owned by uid 10001) -
note that `hostPath` volumes are not allowed under `restricted`, so you'd
have to relax the namespace's `pod-security.kubernetes.io/enforce` label to
`privileged` for that. Don't do that just for convenience.

## Upgrading

The image tag in `hermes-watchdog.yaml` is pinned to the release it shipped
with (a test keeps it in sync with the package version). Bump it, or switch
to `:latest` with `imagePullPolicy: Always` if you prefer to track releases.
