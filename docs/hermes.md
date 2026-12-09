# Hermes Agent mode

The project started as an entry for the NousResearch
[Hermes Agent](https://hermes-agent.nousresearch.com) hackathon
("Show us what Hermes Agent can do"). That original, fully agentic mode is
still here, next to the standalone watchdog the rest of this documentation
describes.

!!! danger "Different safety model"
    In Hermes Agent mode, the demo, and the RL training environment, the
    model gets **full terminal access**. Only run them in a disposable
    sandbox, VM or container. The standalone watchdog never gives the model
    a shell. See the [security model](security.md).

## What the agent does

With the `incident-commander` skill installed, Hermes Agent runs the whole
loop itself: it gathers vitals, classifies severity, investigates the root
cause with shell tools, applies the safest fix it can find, verifies it,
writes a post-incident report, and can write a new skill file so the same
kind of incident is handled faster next time.

```mermaid
flowchart TD
    DETECT["Detect: CPU, memory, disk, services"] --> TRIAGE["Triage: P0-P3"]
    TRIAGE --> DIAGNOSE["Diagnose: logs, processes"]
    DIAGNOSE --> REMEDIATE["Remediate: safest fix first"]
    REMEDIATE --> VERIFY["Verify: before vs after"]
    VERIFY --> LEARN["Learn: report, prevention skill, memory"]
    CRON["Cron: health checks, daily briefing"] -->|triggers| DETECT
    TRIAGE -->|P0/P1 alert| GATEWAY["Gateway: Telegram, Discord, Slack"]
    VERIFY -->|resolved| GATEWAY
```

| Hermes feature | How the skill uses it |
| --- | --- |
| Persistent memory | Keeps notes about the host: what failed before and which fixes worked |
| Skill creation | After a novel incident, writes a prevention playbook as a new `SKILL.md` |
| Cron scheduler | Periodic health checks and a daily briefing |
| Gateway | Sends P0/P1 alerts, resolution notices and briefings to chat |
| Subagents | Investigates several services in parallel on multi-service hosts |
| Session search | Looks up whether a similar incident happened before |

How much the agent improves over time depends on the model and on how
many incidents it sees; the project doesn't make a quantitative claim about
it.

## Try the demo

```bash
pip install anthropic rich
export ANTHROPIC_API_KEY=sk-ant-...
python demo/demo_incident.py --scenario disk-full-logs
python demo/demo_incident.py --scenario svc-crash-nginx
python demo/demo_incident.py --scenario cpu-runaway-process
```

![Illustrative demo output](assets/demo-terminal-example.svg)

*Illustrative example assembled from real transcript shapes, not a captured
live session; turn count, timings and tool calls vary from run to run.*

## Full Hermes setup

```bash
curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash
hermes setup
hermes gateway setup                      # connect Telegram/Discord for alerts
cp -r skills/incident-commander ~/.hermes/skills/
```

The step-by-step guide is in [Full Hermes setup](SETUP.md).

## RL training environment

`environments/incident_env.py` is an [Atropos](https://github.com/NousResearch/atropos)
environment for training models on SRE tasks.

```bash
pip install atroposlib
python environments/incident_env.py process --config environments/incident_config.yaml   # SFT data
python environments/incident_env.py serve --config environments/incident_config.yaml     # RL (needs vLLM)
python environments/incident_env.py --smoke-test                                         # no dependencies
```

The reward combines several signals of a good incident response:

| Component | Weight |
| --- | --- |
| Resolution: was the incident fixed? | 50% |
| Root-cause explanation | 15% |
| Post-incident report | 15% |
| Prevention skill created | 10% |
| Response speed | 5% |
| Tool efficiency | 5% |

### Scenarios

| ID | Severity | Category | Description |
| --- | --- | --- | --- |
| `svc-crash-nginx` | P0 | service | nginx crashed, website unreachable |
| `disk-full-logs` | P1 | disk | 95% disk usage from exploded log files |
| `memory-leak-process` | P1 | memory | A process steadily eating memory |
| `docker-container-crash` | P1 | docker | Container stuck in a restart loop |
| `k8s-pod-crashloop` | P1 | kubernetes | Pod stuck in CrashLoopBackOff |
| `ecs-task-crashloop` | P1 | ecs | ECS task stuck in a deploy/rollback loop |
| `network-unreachable` | P1 | network | Upstream dependency unreachable, timeouts spiking |
| `cpu-runaway-process` | P2 | cpu | 95% CPU from a runaway computation |
| `failed-systemd-unit` | P2 | service | Custom worker service in a failed state |
| `lambda-timeout-spike` | P2 | lambda | Lambda function timing out on cold starts |
