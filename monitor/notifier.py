"""
Hermes Incident Commander - Notifier
=====================================
Zero-dependency Discord / Slack / Microsoft Teams / PagerDuty
notifications. Uses only the Python standard library (urllib) so it never
adds a new pip dependency.

Configure via environment variables (recommended - never commit webhook
URLs or routing keys to source control):

    export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
    export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
    export TEAMS_WEBHOOK_URL="https://outlook.office.com/webhook/..."
    export PAGERDUTY_ROUTING_KEY="..."   # PagerDuty Events API v2 integration key
    export GENERIC_WEBHOOK_URL="..."     # any endpoint that accepts a JSON POST

Teams sends a MessageCard (the classic incoming-webhook connector format)
by default, colored by severity (red/orange/yellow/blue for P0-P3). If your
Teams channel uses the newer Workflows ("Post to a channel when a webhook
request is received") webhook, which expects an Adaptive Card instead, set:

    export TEAMS_WEBHOOK_FORMAT=adaptive    # default: messagecard

An unrecognized TEAMS_WEBHOOK_FORMAT value falls back to messagecard.

The generic webhook is for anything without first-class support here
(Opsgenie, a custom internal tool, etc.) -
by default it POSTs a small, stable JSON body ({"source", "title",
"message", "severity"} - "severity" omitted when not applicable) rather
than trying to match any one platform's expected schema. If a target
needs a different shape, set GENERIC_WEBHOOK_TEMPLATE to a JSON string
using {source}/{title}/{message}/{severity} placeholders - each one
substitutes a full, already-JSON-escaped string value (via json.dumps),
so a placeholder must stand alone as a value, not be concatenated inside
a larger string:

    export GENERIC_WEBHOOK_TEMPLATE='{"text": {message}, "priority": {severity}}'

A malformed template (bad JSON after substitution, an unknown placeholder)
falls back to the default shape rather than silently dropping the alert.

Usage:
    from monitor.notifier import Notifier

    notifier = Notifier()
    notifier.send_p0_alert(service="nginx", impact="Website unreachable")
    notifier.send_resolution(duration_minutes=4.2, root_cause="OOM-killed worker")
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"

# Maps this project's severity scale to PagerDuty's fixed event severities.
PAGERDUTY_SEVERITY_MAP = {
    "P0": "critical",
    "P1": "error",
    "P2": "warning",
    "P3": "info",
}

# themeColor for a Teams MessageCard, by severity - red/orange/yellow/blue,
# matching the color coding already used elsewhere (e.g. the dashboard's
# severity bar chart).
_TEAMS_COLOR_BY_SEVERITY = {
    "P0": "D73A49",
    "P1": "F0883E",
    "P2": "D4A72C",
    "P3": "58A6FF",
}

# Adaptive Cards can't take arbitrary hex colors - TextBlock.color is one
# of a fixed set of semantic names - so this is the closest equivalent of
# the MessageCard palette above.
_ADAPTIVE_COLOR_BY_SEVERITY = {
    "P0": "Attention",
    "P1": "Attention",
    "P2": "Warning",
    "P3": "Accent",
}

TEAMS_FORMATS = ("messagecard", "adaptive")

# Channel names accepted by `channels=` on send()/send_alert() and by the
# watchdog's `notification_routing` config.
CHANNELS = ("discord", "slack", "teams", "pagerduty", "generic")


@dataclass
class NotifyResult:
    channel: str
    ok: bool
    detail: str = ""


class Notifier:
    """Sends alerts to whichever channels are configured. Silently no-ops
    (but still returns a result you can log) if nothing is configured, so
    it's always safe to call - no need to sprinkle `if configured:` checks
    through calling code."""

    def __init__(
        self,
        discord_webhook_url: str | None = None,
        slack_webhook_url: str | None = None,
        teams_webhook_url: str | None = None,
        pagerduty_routing_key: str | None = None,
        generic_webhook_url: str | None = None,
        generic_webhook_template: str | None = None,
        teams_webhook_format: str | None = None,
        timeout: int = 10,
        max_retries: int = 2,
        backoff_seconds: float = 0.5,
    ):
        self.discord_webhook_url = discord_webhook_url or os.environ.get("DISCORD_WEBHOOK_URL")
        self.slack_webhook_url = slack_webhook_url or os.environ.get("SLACK_WEBHOOK_URL")
        self.teams_webhook_url = teams_webhook_url or os.environ.get("TEAMS_WEBHOOK_URL")
        self.pagerduty_routing_key = pagerduty_routing_key or os.environ.get("PAGERDUTY_ROUTING_KEY")
        self.generic_webhook_url = generic_webhook_url or os.environ.get("GENERIC_WEBHOOK_URL")
        self.generic_webhook_template = generic_webhook_template or os.environ.get(
            "GENERIC_WEBHOOK_TEMPLATE"
        )
        teams_format = (
            teams_webhook_format or os.environ.get("TEAMS_WEBHOOK_FORMAT") or "messagecard"
        ).strip().lower()
        self.teams_webhook_format = teams_format if teams_format in TEAMS_FORMATS else "messagecard"
        self.timeout = timeout
        # A transient blip (DNS hiccup, 502 from Discord, a dropped
        # connection) shouldn't mean a real P0 page never goes out. Retries
        # only kick in for retryable failures - see _post_json.
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds

    @property
    def configured(self) -> bool:
        return bool(
            self.discord_webhook_url or self.slack_webhook_url or self.teams_webhook_url
            or self.pagerduty_routing_key or self.generic_webhook_url
        )

    @property
    def configured_channels(self) -> list[str]:
        """Names (from CHANNELS) of every channel that has a URL/key set."""
        present = {
            "discord": self.discord_webhook_url,
            "slack": self.slack_webhook_url,
            "teams": self.teams_webhook_url,
            "pagerduty": self.pagerduty_routing_key,
            "generic": self.generic_webhook_url,
        }
        return [name for name in CHANNELS if present[name]]

    # -- low level -----------------------------------------------------

    def _post_json(self, url: str, payload: dict) -> NotifyResult:
        """POSTs `payload` as JSON to `url`, retrying transient failures
        (timeouts, connection errors, HTTP 429/5xx) with exponential
        backoff. Non-retryable client errors (4xx other than 429) fail
        fast - retrying a bad payload or bad auth token would never
        succeed and would only delay reporting the failure."""
        data = json.dumps(payload).encode("utf-8")
        channel = url.split("/")[2]
        attempts = self.max_retries + 1
        last_detail = ""

        for attempt in range(attempts):
            try:
                req = urllib.request.Request(
                    url, data=data, headers={"Content-Type": "application/json"}, method="POST"
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    detail = f"HTTP {resp.status}"
                    if attempt:
                        detail += f" (succeeded after {attempt} retr{'y' if attempt == 1 else 'ies'})"
                    return NotifyResult(channel=channel, ok=True, detail=detail)
            except urllib.error.HTTPError as exc:
                last_detail = f"HTTP {exc.code}"
                if exc.code != 429 and exc.code < 500:
                    return NotifyResult(
                        channel=channel, ok=False,
                        detail=f"{last_detail} (not retrying a client error)",
                    )
            except urllib.error.URLError as exc:
                last_detail = str(getattr(exc, "reason", exc))

            if attempt < attempts - 1:
                time.sleep(self.backoff_seconds * (2 ** attempt))

        return NotifyResult(
            channel=channel, ok=False,
            detail=f"{last_detail} (gave up after {attempts} attempt{'s' if attempts != 1 else ''})",
        )

    def send(
        self,
        message: str,
        title: str | None = None,
        severity: str | None = None,
        channels: list[str] | None = None,
    ) -> list[NotifyResult]:
        """Send a plain-text style message to every configured channel.
        `severity` is optional and only included in the generic webhook
        payload (Discord/Slack render it via `title` instead).

        `channels`, if given, restricts delivery to those channel names
        (see CHANNELS) - e.g. ["slack"] - and is how the watchdog's
        `notification_routing` is applied. None (the default) means every
        configured channel; an empty list sends nothing. PagerDuty is not
        a send() channel (it's an event API, see send_pagerduty_event)."""
        results: list[NotifyResult] = []
        allowed = set(CHANNELS) if channels is None else set(channels)

        if self.discord_webhook_url and "discord" in allowed:
            content = f"**{title}**\n{message}" if title else message
            results.append(self._post_json(self.discord_webhook_url, {"content": content[:1900]}))

        if self.slack_webhook_url and "slack" in allowed:
            text = f"*{title}*\n{message}" if title else message
            results.append(self._post_json(self.slack_webhook_url, {"text": text[:3800]}))

        if self.teams_webhook_url and "teams" in allowed:
            results.append(self._post_json(
                self.teams_webhook_url, self._render_teams_payload(title, message, severity)
            ))

        if self.generic_webhook_url and "generic" in allowed:
            payload = self._render_generic_webhook_payload(title, message, severity)
            results.append(self._post_json(self.generic_webhook_url, payload))

        return results

    def _render_teams_payload(
        self, title: str | None, message: str, severity: str | None
    ) -> dict[str, Any]:
        """Builds the Teams body in the configured format: a classic
        MessageCard (incoming-webhook connectors) or an Adaptive Card
        wrapped in the {"type": "message", "attachments": [...]} envelope
        that Teams Workflows webhooks expect."""
        heading = title or "Hermes Incident Commander"
        if self.teams_webhook_format == "adaptive":
            body: list[dict[str, Any]] = [
                {
                    "type": "TextBlock",
                    "text": heading,
                    "weight": "Bolder",
                    "size": "Medium",
                    "wrap": True,
                    "color": _ADAPTIVE_COLOR_BY_SEVERITY.get(severity or "", "Default"),
                },
                {"type": "TextBlock", "text": message, "wrap": True},
            ]
            facts = [{"title": "Source", "value": "hermes-incident-commander"}]
            if severity:
                facts.insert(0, {"title": "Severity", "value": severity})
            body.append({"type": "FactSet", "facts": facts})
            return {
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": body,
                    },
                }],
            }

        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": heading,
            "themeColor": _TEAMS_COLOR_BY_SEVERITY.get(severity or "", "808080"),
            "title": heading,
            "text": message,
        }

    def _render_generic_webhook_payload(
        self, title: str | None, message: str, severity: str | None
    ) -> dict[str, Any]:
        """Builds the generic-webhook JSON body: the default fixed shape,
        or - if GENERIC_WEBHOOK_TEMPLATE is set - that template with
        {source}/{title}/{message}/{severity} substituted in. Uses plain
        string replacement rather than str.format(), specifically so the
        template's own JSON braces (`{"text": ...}`) don't need escaping -
        only the four placeholder tokens are ever touched. Each
        placeholder is substituted as a full JSON-escaped string (via
        json.dumps), so newlines or quotes inside `message` can't produce
        invalid JSON - a placeholder must stand alone as a value
        ('"text": {message}'), not be concatenated inside a larger string
        ('"text": "prefix {message}"' would not render to valid JSON).
        Falls back to the default shape (rather than dropping the
        notification) if the template doesn't render to valid JSON."""
        default_payload: dict[str, Any] = {
            "source": "hermes-incident-commander",
            "title": title or "Hermes Incident Commander",
            "message": message,
        }
        if severity:
            default_payload["severity"] = severity

        if not self.generic_webhook_template:
            return default_payload

        rendered = self.generic_webhook_template
        for placeholder, value in (
            ("{source}", json.dumps("hermes-incident-commander")),
            ("{title}", json.dumps(title or "Hermes Incident Commander")),
            ("{message}", json.dumps(message)),
            ("{severity}", json.dumps(severity or "")),
        ):
            rendered = rendered.replace(placeholder, value)

        try:
            payload = json.loads(rendered)
            if not isinstance(payload, dict):
                return default_payload
            return payload
        except ValueError:
            return default_payload

    # -- PagerDuty (Events API v2) --------------------------------------

    def send_pagerduty_event(
        self,
        summary: str,
        severity: str = "error",
        source: str = "hermes-incident-commander",
        dedup_key: str | None = None,
        custom_details: dict | None = None,
    ) -> NotifyResult | None:
        """Trigger a PagerDuty alert via the Events API v2. Returns None (not
        a failure) if no routing key is configured, matching the no-op
        behaviour of `send()`. `dedup_key` lets you group repeated triggers
        into a single PagerDuty incident (and is required to resolve one via
        `resolve_pagerduty_event`)."""
        if not self.pagerduty_routing_key:
            return None

        pd_severity = severity if severity in PAGERDUTY_SEVERITY_MAP.values() else "error"
        payload: dict = {
            "routing_key": self.pagerduty_routing_key,
            "event_action": "trigger",
            "payload": {
                "summary": summary[:1024],
                "severity": pd_severity,
                "source": source,
                "custom_details": custom_details or {},
            },
        }
        if dedup_key:
            payload["dedup_key"] = dedup_key

        return self._post_json(PAGERDUTY_EVENTS_URL, payload)

    def resolve_pagerduty_event(self, dedup_key: str) -> NotifyResult | None:
        """Resolve a previously triggered PagerDuty incident by its dedup_key."""
        if not self.pagerduty_routing_key:
            return None
        payload = {
            "routing_key": self.pagerduty_routing_key,
            "event_action": "resolve",
            "dedup_key": dedup_key,
        }
        return self._post_json(PAGERDUTY_EVENTS_URL, payload)

    def acknowledge_pagerduty_event(self, dedup_key: str) -> NotifyResult | None:
        """Acknowledge a triggered PagerDuty incident by its dedup_key (stops
        PagerDuty's own escalation without resolving it)."""
        if not self.pagerduty_routing_key:
            return None
        payload = {
            "routing_key": self.pagerduty_routing_key,
            "event_action": "acknowledge",
            "dedup_key": dedup_key,
        }
        return self._post_json(PAGERDUTY_EVENTS_URL, payload)

    # -- convenience templates (mirrors README notification templates) -

    def send_p0_alert(self, service: str, impact: str) -> list[NotifyResult]:
        results = self.send(
            f"Service: {service}\nImpact: {impact}\n"
            f"Hermes is investigating. Updates will follow.",
            title="🚨 P0 INCIDENT DECLARED",
        )
        pd_result = self.send_pagerduty_event(
            summary=f"[P0] {service}: {impact}"[:1024],
            severity=PAGERDUTY_SEVERITY_MAP["P0"],
            custom_details={"service": service, "impact": impact},
        )
        if pd_result:
            results.append(pd_result)
        return results

    def send_alert(
        self,
        severity: str,
        title_text: str,
        detail: str,
        dedup_key: str | None = None,
        channels: list[str] | None = None,
    ) -> list[NotifyResult]:
        """Sends an incident alert to every configured channel, or only to
        `channels` if given (see send()). PagerDuty is included only when
        `channels` is None or contains "pagerduty"."""
        emoji = {"P0": "🚨", "P1": "🔴", "P2": "🟠", "P3": "🟡"}.get(severity, "ℹ️")
        results = self.send(
            detail, title=f"{emoji} {severity} - {title_text}", severity=severity, channels=channels,
        )
        if channels is not None and "pagerduty" not in channels:
            return results

        pd_result = self.send_pagerduty_event(
            summary=f"[{severity}] {title_text}: {detail.splitlines()[0]}"[:1024],
            severity=PAGERDUTY_SEVERITY_MAP.get(severity, "error"),
            dedup_key=dedup_key,
            custom_details={"severity": severity, "title": title_text, "detail": detail},
        )
        if pd_result:
            results.append(pd_result)
        return results

    def send_resolution(self, duration_minutes: float, root_cause: str, report_path: str = "") -> list[NotifyResult]:
        msg = f"Duration: {duration_minutes:.1f} min\nRoot cause: {root_cause}"
        if report_path:
            msg += f"\nFull report: {report_path}"
        return self.send(msg, title="✅ INCIDENT RESOLVED")

    def send_daily_briefing(self, summary: str) -> list[NotifyResult]:
        return self.send(summary, title="📋 Daily Incident Briefing")

    def send_digest(self, summary: str, days: int, channels: list[str] | None = None) -> list[NotifyResult]:
        """Sends an incident digest (see `incident_db.py --digest --send`).
        Never pages PagerDuty - a digest is a report, not an incident."""
        allowed = [c for c in (channels if channels is not None else CHANNELS) if c != "pagerduty"]
        return self.send(summary, title=f"📋 Incident digest - last {days} day(s)", channels=allowed)


def test_notify() -> None:
    """CLI helper: `python -m monitor.notifier` sends a test message to every
    configured channel so you can verify your setup before relying on it."""
    notifier = Notifier()
    if not notifier.configured:
        print(
            "No channels configured. Set DISCORD_WEBHOOK_URL, SLACK_WEBHOOK_URL, "
            "TEAMS_WEBHOOK_URL, PAGERDUTY_ROUTING_KEY, and/or GENERIC_WEBHOOK_URL."
        )
        return
    results = notifier.send(
        "This is a test notification from Hermes Incident Commander.",
        title="🧪 Test Alert",
    )
    if notifier.pagerduty_routing_key:
        pd_result = notifier.send_pagerduty_event(
            summary="Hermes Incident Commander test alert",
            severity="info",
            dedup_key="hermes-ic-test-notify",
        )
        if pd_result:
            results.append(pd_result)
    for r in results:
        status = "OK" if r.ok else "FAILED"
        print(f"[{status}] {r.channel}: {r.detail}")


if __name__ == "__main__":
    test_notify()
