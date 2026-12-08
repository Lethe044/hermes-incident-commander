"""
Hermes Incident Commander - Monitor Package Test Suite
=========================================================
Covers monitor/notifier.py, monitor/watchdog.py, and monitor/dashboard.py.
No real network calls or real system mutation happen in these tests -
HTTP calls are mocked and filesystem operations are confined to tmp_path.

Run with:
    pytest tests/test_monitor.py -v
"""

from __future__ import annotations

import json
import sys
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from monitor.dashboard import bar_svg, category_svg, load_from_jsonl, render_html, trend_svg
from monitor.notifier import Notifier
from monitor.watchdog import (
    Metrics,
    WatchdogConfig,
    _clean_old_files,
    in_quiet_hours,
    run_once,
    safe_remediate,
    suggest_threshold,
    validate_config,
    write_incident,
)

# ---------------------------------------------------------------------------
# Notifier
# ---------------------------------------------------------------------------

class TestNotifier:

    def test_not_configured_by_default(self, monkeypatch):
        monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
        monkeypatch.delenv("TEAMS_WEBHOOK_URL", raising=False)
        monkeypatch.delenv("PAGERDUTY_ROUTING_KEY", raising=False)
        monkeypatch.delenv("GENERIC_WEBHOOK_URL", raising=False)
        notifier = Notifier()
        assert notifier.configured is False

    def test_configured_via_env(self, monkeypatch):
        monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/x/y")
        notifier = Notifier()
        assert notifier.configured is True

    def test_send_noop_when_unconfigured(self):
        notifier = Notifier(discord_webhook_url=None, slack_webhook_url=None)
        results = notifier.send("hello", title="Test")
        assert results == []

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_posts_to_discord(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 204
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/123/abc")
        results = notifier.send("hello world", title="Test Alert")

        assert len(results) == 1
        assert results[0].ok is True
        mock_urlopen.assert_called_once()

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_teams_configured_via_env(self, mock_urlopen, monkeypatch):
        monkeypatch.setenv("TEAMS_WEBHOOK_URL", "https://outlook.office.com/webhook/abc")
        notifier = Notifier()
        assert notifier.configured is True

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_posts_messagecard_to_teams(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(teams_webhook_url="https://outlook.office.com/webhook/abc")
        results = notifier.send("disk full", title="P1 - disk", severity="P1")

        assert len(results) == 1
        assert results[0].ok is True
        sent_request = mock_urlopen.call_args[0][0]
        payload = json.loads(sent_request.data.decode("utf-8"))
        assert payload["@type"] == "MessageCard"
        assert payload["title"] == "P1 - disk"
        assert payload["text"] == "disk full"
        assert payload["themeColor"] == "F0883E"  # P1 color

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_teams_color_varies_by_severity(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(teams_webhook_url="https://outlook.office.com/webhook/abc")
        notifier.send("msg", severity="P0")
        payload = json.loads(mock_urlopen.call_args[0][0].data.decode("utf-8"))
        assert payload["themeColor"] == "D73A49"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_teams_unknown_severity_uses_gray(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(teams_webhook_url="https://outlook.office.com/webhook/abc")
        notifier.send("msg", severity=None)
        payload = json.loads(mock_urlopen.call_args[0][0].data.decode("utf-8"))
        assert payload["themeColor"] == "808080"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_alert_reaches_teams_alongside_other_channels(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(
            discord_webhook_url="https://discord.com/api/webhooks/1/2",
            teams_webhook_url="https://outlook.office.com/webhook/abc",
        )
        results = notifier.send_alert(severity="P0", title_text="disk", detail="disk full")
        assert len(results) == 2
        assert all(r.ok for r in results)

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_p0_alert_formats_message(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/services/x")
        results = notifier.send_p0_alert(service="nginx", impact="Website down")
        assert len(results) == 1
        assert results[0].ok is True

    @patch("monitor.notifier.urllib.request.urlopen", side_effect=Exception("boom"))
    def test_send_handles_network_errors_gracefully(self, mock_urlopen):
        # A raw Exception isn't caught (only URLError is) - but URLError must be
        import urllib.error
        with patch("monitor.notifier.urllib.request.urlopen", side_effect=urllib.error.URLError("no route")):
            notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/1/2", max_retries=0)
            results = notifier.send("hi")
            assert len(results) == 1
            assert results[0].ok is False

    def test_generic_webhook_configured_via_env(self, monkeypatch):
        monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
        monkeypatch.delenv("PAGERDUTY_ROUTING_KEY", raising=False)
        monkeypatch.setenv("GENERIC_WEBHOOK_URL", "https://example.com/hook")
        notifier = Notifier()
        assert notifier.configured is True

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_generic_webhook_posts_json_payload(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(generic_webhook_url="https://example.com/hook")
        results = notifier.send("something happened", title="Test Title", severity="P1")

        assert len(results) == 1
        assert results[0].ok is True
        sent_request = mock_urlopen.call_args[0][0]
        payload = json.loads(sent_request.data.decode("utf-8"))
        assert payload["title"] == "Test Title"
        assert payload["message"] == "something happened"
        assert payload["severity"] == "P1"
        assert payload["source"] == "hermes-incident-commander"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_generic_webhook_omits_severity_when_not_given(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(generic_webhook_url="https://example.com/hook")
        notifier.send("plain message")
        sent_request = mock_urlopen.call_args[0][0]
        payload = json.loads(sent_request.data.decode("utf-8"))
        assert "severity" not in payload

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_alert_reaches_all_configured_channels_including_generic(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(
            discord_webhook_url="https://discord.com/api/webhooks/1/2",
            generic_webhook_url="https://example.com/hook",
        )
        results = notifier.send_alert(severity="P1", title_text="disk", detail="disk full")
        # discord + generic webhook (no PagerDuty key configured)
        assert len(results) == 2
        assert all(r.ok for r in results)

    def test_generic_webhook_template_configured_via_env(self, monkeypatch):
        monkeypatch.setenv("GENERIC_WEBHOOK_TEMPLATE", '{"text": {message}}')
        notifier = Notifier(generic_webhook_url="https://example.com/hook")
        assert notifier.generic_webhook_template == '{"text": {message}}'

    def test_generic_webhook_template_renders_custom_shape(self):
        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template='{"text": {message}, "priority": {severity}}',
        )
        payload = notifier._render_generic_webhook_payload("Title", "hello world", "P1")
        assert payload == {"text": "hello world", "priority": "P1"}

    def test_generic_webhook_template_escapes_special_characters_in_values(self):
        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template='{"text": {message}}',
        )
        payload = notifier._render_generic_webhook_payload("T", 'line1\nline2 "quoted"', "P2")
        assert payload == {"text": 'line1\nline2 "quoted"'}

    def test_generic_webhook_template_supports_nested_json_without_escaping_braces(self):
        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template='{"nested": {"inner": {message}}}',
        )
        payload = notifier._render_generic_webhook_payload("T", "hi", "P2")
        assert payload == {"nested": {"inner": "hi"}}

    def test_generic_webhook_malformed_template_falls_back_to_default_shape(self):
        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template="not valid json {message}",
        )
        payload = notifier._render_generic_webhook_payload("Title", "hello", "P1")
        assert payload["source"] == "hermes-incident-commander"
        assert payload["title"] == "Title"
        assert payload["message"] == "hello"
        assert payload["severity"] == "P1"

    def test_generic_webhook_template_that_renders_to_a_list_falls_back(self):
        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template="[{message}]",
        )
        payload = notifier._render_generic_webhook_payload("T", "hello", "P1")
        assert payload["message"] == "hello"  # default shape, not a bare list

    def test_no_template_uses_default_shape(self):
        notifier = Notifier(generic_webhook_url="https://example.com/hook")
        payload = notifier._render_generic_webhook_payload("Title", "msg", "P1")
        assert payload == {
            "source": "hermes-incident-commander", "title": "Title",
            "message": "msg", "severity": "P1",
        }

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_uses_rendered_template_over_the_wire(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(
            generic_webhook_url="https://example.com/hook",
            generic_webhook_template='{"text": {message}}',
        )
        notifier.send("hello", title="Title")
        sent_request = mock_urlopen.call_args[0][0]
        payload = json.loads(sent_request.data.decode("utf-8"))
        assert payload == {"text": "hello"}


# ---------------------------------------------------------------------------
# Notifier - retry / backoff
# ---------------------------------------------------------------------------

class TestNotifierRetry:

    @patch("monitor.notifier.time.sleep")
    @patch("monitor.notifier.urllib.request.urlopen")
    def test_retries_on_transient_url_error_then_succeeds(self, mock_urlopen, mock_sleep):
        import urllib.error
        mock_resp = MagicMock()
        mock_resp.status = 204
        # first call fails (transient), second call succeeds
        mock_urlopen.side_effect = [urllib.error.URLError("timed out"), MagicMock(__enter__=MagicMock(return_value=mock_resp), __exit__=MagicMock(return_value=False))]

        notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/1/2", max_retries=2, backoff_seconds=0.5)
        results = notifier.send("hi")

        assert len(results) == 1
        assert results[0].ok is True
        assert "after 1 retry" in results[0].detail
        assert mock_urlopen.call_count == 2
        mock_sleep.assert_called_once_with(0.5)  # backoff_seconds * 2**0

    @patch("monitor.notifier.time.sleep")
    @patch("monitor.notifier.urllib.request.urlopen")
    def test_exhausts_retries_and_reports_failure(self, mock_urlopen, mock_sleep):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError("no route to host")

        notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/1/2", max_retries=2, backoff_seconds=0.1)
        results = notifier.send("hi")

        assert len(results) == 1
        assert results[0].ok is False
        assert "gave up after 3 attempts" in results[0].detail
        assert mock_urlopen.call_count == 3  # 1 initial + 2 retries
        # exponential backoff: 0.1 * 2**0, then 0.1 * 2**1
        assert [c.args[0] for c in mock_sleep.call_args_list] == [0.1, 0.2]

    @patch("monitor.notifier.time.sleep")
    @patch("monitor.notifier.urllib.request.urlopen")
    def test_does_not_retry_client_errors(self, mock_urlopen, mock_sleep):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://discord.com/api/webhooks/1/2", 401, "Unauthorized", {}, None
        )

        notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/1/2", max_retries=2)
        results = notifier.send("hi")

        assert len(results) == 1
        assert results[0].ok is False
        assert "not retrying a client error" in results[0].detail
        assert mock_urlopen.call_count == 1  # no retries for a 401
        mock_sleep.assert_not_called()

    @patch("monitor.notifier.time.sleep")
    @patch("monitor.notifier.urllib.request.urlopen")
    def test_retries_on_429_and_5xx(self, mock_urlopen, mock_sleep):
        import urllib.error
        mock_resp = MagicMock()
        mock_resp.status = 200
        success = MagicMock(__enter__=MagicMock(return_value=mock_resp), __exit__=MagicMock(return_value=False))
        mock_urlopen.side_effect = [
            urllib.error.HTTPError("https://x", 503, "Service Unavailable", {}, None),
            urllib.error.HTTPError("https://x", 429, "Too Many Requests", {}, None),
            success,
        ]

        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/services/x", max_retries=2, backoff_seconds=0.01)
        results = notifier.send("hi")

        assert len(results) == 1
        assert results[0].ok is True
        assert mock_urlopen.call_count == 3

    @patch("monitor.notifier.time.sleep")
    @patch("monitor.notifier.urllib.request.urlopen")
    def test_zero_retries_means_single_attempt(self, mock_urlopen, mock_sleep):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError("down")

        notifier = Notifier(discord_webhook_url="https://discord.com/api/webhooks/1/2", max_retries=0)
        results = notifier.send("hi")

        assert mock_urlopen.call_count == 1
        assert "gave up after 1 attempt" in results[0].detail
        mock_sleep.assert_not_called()


# ---------------------------------------------------------------------------
# Notifier - PagerDuty
# ---------------------------------------------------------------------------

class TestPagerDuty:

    def test_not_configured_by_default(self, monkeypatch):
        monkeypatch.delenv("PAGERDUTY_ROUTING_KEY", raising=False)
        notifier = Notifier()
        assert notifier.configured is False
        assert notifier.pagerduty_routing_key is None

    def test_configured_via_env(self, monkeypatch):
        monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "R0UTING-KEY")
        notifier = Notifier()
        assert notifier.configured is True

    def test_send_pagerduty_event_noop_when_unconfigured(self):
        notifier = Notifier(pagerduty_routing_key=None)
        assert notifier.send_pagerduty_event("summary") is None

    def test_resolve_pagerduty_event_noop_when_unconfigured(self):
        notifier = Notifier(pagerduty_routing_key=None)
        assert notifier.resolve_pagerduty_event("dedup-1") is None

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_pagerduty_event_posts_trigger(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        result = notifier.send_pagerduty_event(
            summary="Disk 95% full", severity="critical", dedup_key="disk-1"
        )

        assert result is not None
        assert result.ok is True
        mock_urlopen.assert_called_once()

        sent_request = mock_urlopen.call_args[0][0]
        body = json.loads(sent_request.data.decode("utf-8"))
        assert body["routing_key"] == "R0UTING-KEY"
        assert body["event_action"] == "trigger"
        assert body["dedup_key"] == "disk-1"
        assert body["payload"]["severity"] == "critical"
        assert body["payload"]["summary"] == "Disk 95% full"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_pagerduty_event_falls_back_to_error_severity(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        notifier.send_pagerduty_event(summary="x", severity="not-a-real-severity")

        sent_request = mock_urlopen.call_args[0][0]
        body = json.loads(sent_request.data.decode("utf-8"))
        assert body["payload"]["severity"] == "error"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_resolve_pagerduty_event_posts_resolve(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        result = notifier.resolve_pagerduty_event("disk-1")

        assert result is not None
        assert result.ok is True
        sent_request = mock_urlopen.call_args[0][0]
        body = json.loads(sent_request.data.decode("utf-8"))
        assert body["event_action"] == "resolve"
        assert body["dedup_key"] == "disk-1"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_alert_triggers_pagerduty_when_configured(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        results = notifier.send_alert(severity="P0", title_text="disk", detail="Disk full")

        assert len(results) == 1  # only PagerDuty configured, no discord/slack
        assert results[0].ok is True

    def test_send_alert_skips_pagerduty_when_unconfigured(self):
        notifier = Notifier(discord_webhook_url=None, slack_webhook_url=None, pagerduty_routing_key=None)
        results = notifier.send_alert(severity="P1", title_text="cpu", detail="CPU high")
        assert results == []


# ---------------------------------------------------------------------------
# Watchdog - pure logic (no real psutil polling required)
# ---------------------------------------------------------------------------

class TestWatchdogConfig:

    def test_defaults_are_sane(self):
        cfg = WatchdogConfig()
        assert 0 < cfg.cpu_threshold <= 100
        assert cfg.auto_remediate is False
        assert cfg.disk_path == "/"

    def test_from_file_overrides_defaults(self, tmp_path):
        config_file = tmp_path / "cfg.yaml"
        config_file.write_text(
            "cpu_threshold: 75\nauto_remediate: true\nwatched_services: [nginx]\n"
        )
        cfg = WatchdogConfig.from_file(str(config_file))
        assert cfg.cpu_threshold == 75
        assert cfg.auto_remediate is True
        assert cfg.watched_services == ["nginx"]
        # Untouched fields keep their defaults
        assert cfg.mem_threshold == 90.0


class TestValidateConfig:

    def _write(self, tmp_path, text):
        p = tmp_path / "cfg.yaml"
        p.write_text(text)
        return str(p)

    def test_valid_minimal_config_has_no_errors(self, tmp_path):
        path = self._write(tmp_path, "cpu_threshold: 80\nwatched_services: [nginx]\n")
        errors, warnings = validate_config(path)
        assert errors == []

    def test_missing_file_is_an_error(self, tmp_path):
        errors, warnings = validate_config(str(tmp_path / "does_not_exist.yaml"))
        assert len(errors) == 1
        assert "not found" in errors[0]

    def test_invalid_yaml_syntax_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "cpu_threshold: [unclosed\n")
        errors, warnings = validate_config(path)
        assert len(errors) == 1
        assert "YAML" in errors[0]

    def test_non_mapping_yaml_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "- just\n- a\n- list\n")
        errors, warnings = validate_config(path)
        assert len(errors) == 1
        assert "mapping" in errors[0]

    def test_unknown_key_is_a_warning_not_an_error(self, tmp_path):
        path = self._write(tmp_path, "cpu_thresholdd: 80\n")  # typo'd key
        errors, warnings = validate_config(path)
        assert errors == []
        assert any("cpu_thresholdd" in w and "typo" in w for w in warnings)

    def test_threshold_out_of_range_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "cpu_threshold: 150\n")
        errors, warnings = validate_config(path)
        assert any("cpu_threshold" in e for e in errors)

    def test_threshold_wrong_type_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "cpu_threshold: not-a-number\n")
        errors, warnings = validate_config(path)
        assert any("cpu_threshold" in e for e in errors)

    def test_negative_poll_interval_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "poll_interval_seconds: -5\n")
        errors, warnings = validate_config(path)
        assert any("poll_interval_seconds" in e for e in errors)

    def test_zero_consecutive_breaches_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "consecutive_breaches_required: 0\n")
        errors, warnings = validate_config(path)
        assert any("consecutive_breaches_required" in e for e in errors)

    def test_nonexistent_disk_path_is_a_warning(self, tmp_path):
        path = self._write(tmp_path, "disk_path: /this/path/should/not/exist/anywhere\n")
        errors, warnings = validate_config(path)
        assert errors == []
        assert any("disk_path" in w for w in warnings)

    def test_restart_service_not_in_watched_services_is_a_warning(self, tmp_path):
        path = self._write(
            tmp_path,
            "watched_services: [nginx]\n"
            "remediation_allowlist:\n  restart_services: [postgresql]\n",
        )
        errors, warnings = validate_config(path)
        assert errors == []
        assert any("postgresql" in w for w in warnings)

    def test_restart_service_in_watched_services_has_no_warning(self, tmp_path):
        path = self._write(
            tmp_path,
            "watched_services: [nginx]\n"
            "remediation_allowlist:\n  restart_services: [nginx]\n",
        )
        errors, warnings = validate_config(path)
        assert not any("nginx" in w for w in warnings)

    def test_clean_log_dirs_must_be_list_of_strings(self, tmp_path):
        path = self._write(
            tmp_path, "remediation_allowlist:\n  clean_log_dirs: [123]\n"
        )
        errors, warnings = validate_config(path)
        assert any("clean_log_dirs" in e for e in errors)

    def test_negative_max_log_age_days_is_an_error(self, tmp_path):
        path = self._write(
            tmp_path, "remediation_allowlist:\n  max_log_age_days: -1\n"
        )
        errors, warnings = validate_config(path)
        assert any("max_log_age_days" in e for e in errors)

    def test_auto_remediate_with_empty_allowlist_is_a_warning(self, tmp_path):
        path = self._write(tmp_path, "auto_remediate: true\n")
        errors, warnings = validate_config(path)
        assert any("never do anything" in w for w in warnings)

    def test_auto_remediate_with_populated_allowlist_has_no_such_warning(self, tmp_path):
        path = self._write(
            tmp_path,
            "auto_remediate: true\nwatched_services: [nginx]\n"
            "remediation_allowlist:\n  restart_services: [nginx]\n",
        )
        errors, warnings = validate_config(path)
        assert not any("never do anything" in w for w in warnings)

    def test_watched_services_wrong_type_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "watched_services: nginx\n")  # should be a list
        errors, warnings = validate_config(path)
        assert any("watched_services" in e for e in errors)

    def test_valid_quiet_hours_has_no_errors(self, tmp_path):
        path = self._write(
            tmp_path,
            "quiet_hours:\n  - start: \"02:00\"\n    end: \"04:00\"\n    days: [mon, tue]\n"
        )
        errors, warnings = validate_config(path)
        assert errors == []

    def test_quiet_hours_wrong_type_is_an_error(self, tmp_path):
        path = self._write(tmp_path, 'quiet_hours: "not a list"\n')
        errors, warnings = validate_config(path)
        assert any("quiet_hours" in e for e in errors)

    def test_quiet_hours_window_not_a_mapping_is_an_error(self, tmp_path):
        path = self._write(tmp_path, "quiet_hours:\n  - \"not a mapping\"\n")
        errors, warnings = validate_config(path)
        assert any("quiet_hours[0]" in e for e in errors)

    def test_quiet_hours_bad_time_format_is_an_error(self, tmp_path):
        path = self._write(tmp_path, 'quiet_hours:\n  - start: "25:99"\n    end: "04:00"\n')
        errors, warnings = validate_config(path)
        assert any("quiet_hours[0].start" in e for e in errors)

    def test_quiet_hours_missing_end_is_an_error(self, tmp_path):
        path = self._write(tmp_path, 'quiet_hours:\n  - start: "02:00"\n')
        errors, warnings = validate_config(path)
        assert any("quiet_hours[0].end" in e for e in errors)

    def test_quiet_hours_bad_days_is_an_error(self, tmp_path):
        path = self._write(
            tmp_path, 'quiet_hours:\n  - start: "02:00"\n    end: "04:00"\n    days: [funday]\n'
        )
        errors, warnings = validate_config(path)
        assert any("quiet_hours[0].days" in e for e in errors)

    def test_cli_validate_config_exit_code_and_output(self, tmp_path, monkeypatch, capsys):
        import monitor.watchdog as wd
        path = self._write(tmp_path, "cpu_threshold: 150\nunexpected_key: 1\n")
        monkeypatch.setattr(sys, "argv", ["watchdog.py", "--config", path, "--validate-config"])
        with pytest_raises_systemexit() as exc:
            wd.main()
        assert exc.code == 1
        out = capsys.readouterr().out
        assert "ERROR" in out
        assert "WARNING" in out

    def test_cli_validate_config_without_config_flag_exits_nonzero(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(sys, "argv", ["watchdog.py", "--validate-config"])
        with pytest_raises_systemexit() as exc:
            wd.main()
        assert exc.code == 1

    def test_cli_validate_config_success_prints_resolved_config(self, tmp_path, monkeypatch, capsys):
        import monitor.watchdog as wd
        path = self._write(tmp_path, "cpu_threshold: 70\n")
        monkeypatch.setattr(sys, "argv", ["watchdog.py", "--config", path, "--validate-config"])
        with pytest_raises_systemexit() as exc:
            wd.main()
        assert exc.code == 0
        out = capsys.readouterr().out
        assert "Resolved config" in out
        assert "cpu_threshold: 70" in out


def pytest_raises_systemexit():
    """Small local helper standing in for `pytest.raises(SystemExit)` so
    this file works the same under real pytest and under the sandbox's
    manual test harness (see manual_harness.py), which doesn't implement
    pytest.raises."""
    class _Ctx:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                raise AssertionError("SystemExit was not raised")
            if not issubclass(exc_type, SystemExit):
                return False
            self.code = exc.code
            return True

    return _Ctx()


class TestSuggestThreshold:

    def test_non_numeric_category_returns_none(self):
        cfg = WatchdogConfig()
        assert suggest_threshold("service", cfg) is None
        assert suggest_threshold("network", cfg) is None

    def test_no_baseline_data_falls_back_to_static_bump(self, tmp_path, monkeypatch):
        import monitor.baseline as baseline_mod
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")
        cfg = WatchdogConfig(cpu_threshold=90.0)
        suggestion = suggest_threshold("cpu", cfg)
        assert suggestion is not None
        assert suggestion["source"] == "static-bump"
        assert suggestion["current_threshold"] == 90.0
        assert suggestion["suggested_threshold"] == 95.0

    def test_static_bump_is_capped_at_98(self, tmp_path, monkeypatch):
        import monitor.baseline as baseline_mod
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")
        cfg = WatchdogConfig(cpu_threshold=96.0)
        suggestion = suggest_threshold("cpu", cfg)
        assert suggestion["suggested_threshold"] == 98.0

    def test_bump_that_would_not_increase_returns_none(self, tmp_path, monkeypatch):
        import monitor.baseline as baseline_mod
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")
        cfg = WatchdogConfig(cpu_threshold=98.0)
        assert suggest_threshold("cpu", cfg) is None

    def test_trusted_baseline_data_is_preferred_over_static_bump(self, tmp_path, monkeypatch):
        import monitor.baseline as baseline_mod
        baseline_path = tmp_path / "baseline.json"
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", baseline_path)
        # Feed enough samples for this hour to be "trusted".
        hour = 5
        for v in [70.0] * 25:
            baseline_mod.update_baseline({"cpu": v}, hour, path=baseline_path)

        cfg = WatchdogConfig(cpu_threshold=60.0)  # static threshold well below observed load
        with patch("monitor.watchdog.datetime") as mock_dt:
            mock_dt.now.return_value.hour = hour
            suggestion = suggest_threshold("cpu", cfg)
        assert suggestion is not None
        assert suggestion["source"] == "baseline"
        assert suggestion["suggested_threshold"] > cfg.cpu_threshold

    def test_missing_threshold_attribute_returns_none(self):
        class FakeCfg:
            pass
        assert suggest_threshold("cpu", FakeCfg()) is None


class TestQuietHours:

    def test_no_windows_never_quiet(self):
        assert in_quiet_hours("2026-01-01T10:00:00Z", []) is False

    def test_inside_a_simple_window(self):
        windows = [{"start": "02:00", "end": "04:00"}]
        assert in_quiet_hours("2026-01-01T03:00:00Z", windows) is True

    def test_outside_a_simple_window(self):
        windows = [{"start": "02:00", "end": "04:00"}]
        assert in_quiet_hours("2026-01-01T10:00:00Z", windows) is False

    def test_window_boundaries_are_start_inclusive_end_exclusive(self):
        windows = [{"start": "02:00", "end": "04:00"}]
        assert in_quiet_hours("2026-01-01T02:00:00Z", windows) is True
        assert in_quiet_hours("2026-01-01T04:00:00Z", windows) is False

    def test_window_wrapping_midnight(self):
        windows = [{"start": "23:00", "end": "02:00"}]
        assert in_quiet_hours("2026-01-01T23:30:00Z", windows) is True
        assert in_quiet_hours("2026-01-02T01:00:00Z", windows) is True
        assert in_quiet_hours("2026-01-01T12:00:00Z", windows) is False

    def test_days_restriction_is_respected(self):
        # 2026-01-01 is a Thursday.
        windows = [{"start": "00:00", "end": "23:59", "days": ["mon", "tue"]}]
        assert in_quiet_hours("2026-01-01T10:00:00Z", windows) is False

        windows_matching_day = [{"start": "00:00", "end": "23:59", "days": ["thu"]}]
        assert in_quiet_hours("2026-01-01T10:00:00Z", windows_matching_day) is True

    def test_multiple_windows_any_match_suffices(self):
        windows = [
            {"start": "02:00", "end": "04:00"},
            {"start": "20:00", "end": "22:00"},
        ]
        assert in_quiet_hours("2026-01-01T21:00:00Z", windows) is True

    def test_malformed_window_is_skipped_not_raised(self):
        windows = [{"start": "not-a-time", "end": "04:00"}, {"start": "20:00", "end": "22:00"}]
        assert in_quiet_hours("2026-01-01T21:00:00Z", windows) is True  # 2nd window still applies

    def test_missing_keys_skipped(self):
        windows = [{"start": "02:00"}]  # no "end"
        assert in_quiet_hours("2026-01-01T03:00:00Z", windows) is False

    def test_unparseable_timestamp_returns_false(self):
        assert in_quiet_hours("garbage", [{"start": "00:00", "end": "23:59"}]) is False


class TestMetricsBreaches:

    def test_breach_detection(self):
        cfg = WatchdogConfig(cpu_threshold=90, mem_threshold=90, disk_threshold=90)
        metrics = Metrics(
            timestamp="2026-01-01T00:00:00Z",
            cpu_percent=95.0,
            mem_percent=50.0,
            disk_percent=10.0,
            failed_services=["nginx"],
        )
        breaches = metrics.breaches(cfg)
        assert breaches["cpu"] is True
        assert breaches["mem"] is False
        assert breaches["disk"] is False
        assert breaches["service"] is True

    def test_no_breach_when_all_healthy(self):
        cfg = WatchdogConfig()
        metrics = Metrics(
            timestamp="2026-01-01T00:00:00Z",
            cpu_percent=10.0,
            mem_percent=20.0,
            disk_percent=30.0,
            failed_services=[],
        )
        breaches = metrics.breaches(cfg)
        assert not any(breaches.values())


class TestSafeRemediation:

    def test_no_remediation_when_auto_remediate_disabled(self):
        cfg = WatchdogConfig(auto_remediate=False)
        diagnosis = {"recommended_actions": ["restart nginx"]}
        performed = safe_remediate(diagnosis, cfg)
        assert performed == []

    def test_ignores_actions_not_on_allowlist(self):
        cfg = WatchdogConfig(
            auto_remediate=True,
            remediation_allowlist={"restart_services": [], "clean_log_dirs": [], "max_log_age_days": 14},
        )
        diagnosis = {"recommended_actions": ["restart some-random-service"]}
        performed = safe_remediate(diagnosis, cfg)
        assert performed == []

    def test_cleans_allowlisted_log_dir(self, tmp_path):
        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        old_file = log_dir / "app.log.1"
        old_file.write_text("x" * 100)
        # Make it look old
        import os
        import time
        old_time = time.time() - 30 * 86400
        os.utime(old_file, (old_time, old_time))

        cfg = WatchdogConfig(
            auto_remediate=True,
            remediation_allowlist={
                "restart_services": [],
                "clean_log_dirs": [str(log_dir)],
                "max_log_age_days": 14,
            },
        )
        diagnosis = {"recommended_actions": [f"clean old logs in {log_dir}"]}
        performed = safe_remediate(diagnosis, cfg)
        assert len(performed) == 1
        assert not old_file.exists()

    def test_clean_old_files_respects_age_cutoff(self, tmp_path):
        recent = tmp_path / "recent.log"
        recent.write_text("fresh")
        removed = _clean_old_files(str(tmp_path), max_age_days=14)
        assert removed == 0
        assert recent.exists()

    def test_clean_old_files_missing_dir_is_safe(self):
        assert _clean_old_files("/nonexistent/path/xyz", 14) == 0

    def test_dry_run_reports_without_auto_remediate_enabled(self):
        cfg = WatchdogConfig(auto_remediate=False)
        diagnosis = {"recommended_actions": ["restart nginx"]}
        performed = safe_remediate(diagnosis, cfg, dry_run=True)
        assert performed == []  # nginx isn't on the (empty) allowlist

    def test_dry_run_does_not_restart_service(self):
        cfg = WatchdogConfig(
            auto_remediate=False,
            remediation_allowlist={"restart_services": ["nginx"], "clean_log_dirs": [], "max_log_age_days": 14},
        )
        diagnosis = {"recommended_actions": ["restart nginx"]}
        with patch("monitor.watchdog.subprocess.run") as mock_run:
            performed = safe_remediate(diagnosis, cfg, dry_run=True)
        mock_run.assert_not_called()
        assert len(performed) == 1
        assert performed[0].startswith("[DRY RUN] Would restart")

    def test_dry_run_does_not_delete_files(self, tmp_path):
        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        old_file = log_dir / "app.log.1"
        old_file.write_text("x" * 100)
        import os
        import time
        old_time = time.time() - 30 * 86400
        os.utime(old_file, (old_time, old_time))

        cfg = WatchdogConfig(
            auto_remediate=False,
            remediation_allowlist={
                "restart_services": [],
                "clean_log_dirs": [str(log_dir)],
                "max_log_age_days": 14,
            },
        )
        diagnosis = {"recommended_actions": [f"clean old logs in {log_dir}"]}
        performed = safe_remediate(diagnosis, cfg, dry_run=True)
        assert len(performed) == 1
        assert performed[0].startswith("[DRY RUN] Would remove")
        assert old_file.exists()  # nothing was actually deleted

    def test_clean_old_files_dry_run_counts_without_deleting(self, tmp_path):
        old_file = tmp_path / "app.log.1"
        old_file.write_text("x")
        import os
        import time
        old_time = time.time() - 30 * 86400
        os.utime(old_file, (old_time, old_time))

        count = _clean_old_files(str(tmp_path), max_age_days=14, dry_run=True)
        assert count == 1
        assert old_file.exists()


# ---------------------------------------------------------------------------
# Watchdog - run_once, dry-run, and PagerDuty open/resolve wiring
# ---------------------------------------------------------------------------

class TestRunOnceAndPagerDutyResolve:

    FAKE_DIAGNOSIS = {
        "severity": "P1",
        "category": "cpu",
        "root_cause_hypothesis": "runaway process",
        "recommended_actions": ["restart nginx"],
        "report_markdown": "# Fake report",
    }

    def _patch_incident_paths(self, monkeypatch, tmp_path):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(wd, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(wd, "OPEN_INCIDENTS_FILE", tmp_path / "open_pagerduty_incidents.json")
        monkeypatch.setattr(wd, "PENDING_QUIET_FILE", tmp_path / "pending_quiet_notifications.json")
        monkeypatch.setattr(wd, "ESCALATION_FILE", tmp_path / "p0_escalations.json")
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        monkeypatch.setattr(wd.maintenance, "MAINTENANCE_FILE", tmp_path / "maintenance.json")
        monkeypatch.setattr(wd.forecast, "DISK_HISTORY_FILE", tmp_path / "disk_history.json")
        monkeypatch.setattr(wd, "OPEN_SINCE_FILE", tmp_path / "open_since.json")
        monkeypatch.setattr(wd, "RECOVERIES_LOG", tmp_path / "recoveries.jsonl")
        monkeypatch.setattr(wd, "ACKS_FILE", tmp_path / "acks.json")
        # write_incident() also calls into monitor.flapping (always) and
        # monitor.incident_db (to keep the search index in sync) - these
        # are separate modules with their own home-directory-derived
        # globals, so they need to be isolated to tmp_path too or a real
        # breach in these tests would write into the real ~/.hermes/incidents.
        import monitor.flapping as flapping_mod
        import monitor.incident_db as idb
        monkeypatch.setattr(flapping_mod, "FREQUENCY_FILE", tmp_path / "incident_frequency.json")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        return wd

    def test_dry_run_writes_report_but_sends_no_notification(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(timestamp="t1", cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch.object(notifier, "send_alert") as mock_send_alert:
            report = wd.run_once(WatchdogConfig(), notifier, dry_run=True, quiet=True)

        assert report is not None and report.exists()
        mock_send_alert.assert_not_called()
        assert not wd.OPEN_INCIDENTS_FILE.exists()

    def test_real_breach_sends_alert_with_dedup_key_and_persists_open_incident(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(timestamp="t1", cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch.object(notifier, "send_alert") as mock_send_alert:
            report = wd.run_once(WatchdogConfig(), notifier, quiet=True)

        assert report is not None
        mock_send_alert.assert_called_once()
        assert mock_send_alert.call_args.kwargs["dedup_key"] == "hermes-ic-cpu"
        assert json.loads(wd.OPEN_INCIDENTS_FILE.read_text()) == {"cpu": "hermes-ic-cpu"}

    def test_recovery_resolves_pagerduty_and_clears_open_incident(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        wd.OPEN_INCIDENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        wd.OPEN_INCIDENTS_FILE.write_text(json.dumps({"cpu": "hermes-ic-cpu"}))

        normal = Metrics(timestamp="t2", cpu_percent=10.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=normal), \
             patch.object(notifier, "resolve_pagerduty_event") as mock_resolve:
            report = wd.run_once(WatchdogConfig(), notifier, quiet=True)

        assert report is None
        mock_resolve.assert_called_once_with("hermes-ic-cpu")
        assert json.loads(wd.OPEN_INCIDENTS_FILE.read_text()) == {}

    def test_resolve_not_called_when_pagerduty_unconfigured(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        wd.OPEN_INCIDENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        wd.OPEN_INCIDENTS_FILE.write_text(json.dumps({"cpu": "hermes-ic-cpu"}))

        normal = Metrics(timestamp="t2", cpu_percent=10.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier()  # no channels configured

        with patch.object(wd, "collect_metrics", return_value=normal):
            wd.run_once(WatchdogConfig(), notifier, quiet=True)

        # still cleared locally even without a PagerDuty key to notify
        assert json.loads(wd.OPEN_INCIDENTS_FILE.read_text()) == {}

    def test_first_flap_crossing_still_notifies(self, tmp_path, monkeypatch):
        """The occurrence that first reaches flap_threshold should still
        alert (it's new information - "this just started flapping") -
        only occurrences *after* that get throttled."""
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(timestamp="t1", cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check, \
             patch.object(notifier, "send_alert") as mock_send_alert:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 3, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": True,
            }
            wd.run_once(WatchdogConfig(), notifier, quiet=True)

        mock_send_alert.assert_called_once()

    def test_repeat_flap_beyond_threshold_suppresses_notification(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(timestamp="t1", cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check, \
             patch.object(notifier, "send_alert") as mock_send_alert:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 5, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": True,
            }
            report = wd.run_once(WatchdogConfig(), notifier, quiet=True)

        mock_send_alert.assert_not_called()
        # the report and dedup bookkeeping still happen - only the outbound
        # notification is throttled
        assert report is not None and report.exists()
        assert json.loads(wd.OPEN_INCIDENTS_FILE.read_text()) == {"cpu": "hermes-ic-cpu"}

    def test_non_flapping_breach_always_notifies(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(timestamp="t1", cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check, \
             patch.object(notifier, "send_alert") as mock_send_alert:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 1, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": False,
            }
            wd.run_once(WatchdogConfig(), notifier, quiet=True)

        mock_send_alert.assert_called_once()

    def test_quiet_hours_suppress_notification(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(
            timestamp="2026-01-01T03:00:00+00:00",  # inside the quiet window below
            cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[],
        )
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(quiet_hours=[{"start": "02:00", "end": "04:00"}])

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check, \
             patch.object(notifier, "send_alert") as mock_send_alert:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 1, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": False,
            }
            report = wd.run_once(cfg, notifier, quiet=True)

        mock_send_alert.assert_not_called()
        assert report is not None and report.exists()

    def test_outside_quiet_hours_still_notifies(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(
            timestamp="2026-01-01T10:00:00+00:00",  # outside the quiet window below
            cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[],
        )
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(quiet_hours=[{"start": "02:00", "end": "04:00"}])

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check, \
             patch.object(notifier, "send_alert") as mock_send_alert:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 1, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": False,
            }
            wd.run_once(cfg, notifier, quiet=True)

        mock_send_alert.assert_called_once()

    def test_prometheus_gauges_reflect_flapping_and_quiet_hours_state(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        breached = Metrics(
            timestamp="2026-01-01T03:00:00+00:00",  # inside the quiet window
            cpu_percent=99.0, mem_percent=10, disk_percent=10, failed_services=[],
        )
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(quiet_hours=[{"start": "02:00", "end": "04:00"}])

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check") as mock_record_and_check:
            mock_record_and_check.return_value = {
                "category": "cpu", "count": 4, "window_minutes": 60,
                "flap_threshold": 3, "is_flapping": True,
            }
            wd.run_once(cfg, notifier, quiet=True)

        text = pe.render_prometheus_text()
        assert "hermes_watchdog_flapping 1" in text
        assert "hermes_watchdog_in_quiet_hours 1" in text

    def test_still_ongoing_notification_sent_once_quiet_hours_end(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(quiet_hours=[{"start": "02:00", "end": "04:00"}])

        during_quiet = Metrics(
            timestamp="2026-01-01T03:00:00+00:00", cpu_percent=99.0,
            mem_percent=10, disk_percent=10, failed_services=[],
        )
        after_quiet = Metrics(
            timestamp="2026-01-01T04:30:00+00:00", cpu_percent=99.0,
            mem_percent=10, disk_percent=10, failed_services=[],
        )
        flap_info = {"category": "cpu", "count": 1, "window_minutes": 60,
                     "flap_threshold": 3, "is_flapping": False}

        # Poll 1: breach starts during quiet hours - suppressed, remembered.
        with patch.object(wd, "collect_metrics", return_value=during_quiet), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=flap_info), \
             patch.object(notifier, "send_alert") as mock_send_alert_1:
            wd.run_once(cfg, notifier, quiet=True)
        mock_send_alert_1.assert_not_called()
        assert json.loads(wd.PENDING_QUIET_FILE.read_text())["cpu"]["since"] == during_quiet.timestamp

        # Poll 2: still breaching, now past the window - one enriched alert,
        # and the pending marker is cleared.
        with patch.object(wd, "collect_metrics", return_value=after_quiet), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=flap_info), \
             patch.object(notifier, "send_alert") as mock_send_alert_2:
            wd.run_once(cfg, notifier, quiet=True)

        mock_send_alert_2.assert_called_once()
        sent_detail = mock_send_alert_2.call_args.kwargs["detail"]
        assert "quiet hours" in sent_detail.lower()
        assert during_quiet.timestamp in sent_detail
        assert json.loads(wd.PENDING_QUIET_FILE.read_text()) == {}

    def test_no_stale_ongoing_note_on_a_fresh_unrelated_breach(self, tmp_path, monkeypatch):
        wd = self._patch_incident_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(quiet_hours=[{"start": "02:00", "end": "04:00"}])
        breached = Metrics(
            timestamp="2026-01-01T10:00:00+00:00", cpu_percent=99.0,
            mem_percent=10, disk_percent=10, failed_services=[],
        )
        flap_info = {"category": "cpu", "count": 1, "window_minutes": 60,
                     "flap_threshold": 3, "is_flapping": False}

        with patch.object(wd, "collect_metrics", return_value=breached), \
             patch.object(wd, "triage_with_claude", return_value=self.FAKE_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=flap_info), \
             patch.object(notifier, "send_alert") as mock_send_alert:
            wd.run_once(cfg, notifier, quiet=True)

        sent_detail = mock_send_alert.call_args.kwargs["detail"]
        assert "quiet hours" not in sent_detail.lower()


# ---------------------------------------------------------------------------
# Prometheus exporter
# ---------------------------------------------------------------------------

class TestPrometheusExporter:

    def test_render_before_any_metrics_collected(self):
        from monitor import prometheus_exporter as pe
        pe._latest.clear()
        assert "has not completed" in pe.render_prometheus_text()

    def test_render_reflects_latest_metrics_and_breaches(self):
        from monitor import prometheus_exporter as pe
        metrics = Metrics(timestamp="t", cpu_percent=87.5, mem_percent=40.0, disk_percent=20.0, failed_services=["nginx"])
        pe.update_latest_metrics(metrics, {"cpu": True, "mem": False, "disk": False, "service": True})
        text = pe.render_prometheus_text()
        assert "hermes_watchdog_cpu_percent 87.5" in text
        assert "hermes_watchdog_failed_services_count 1" in text
        assert 'hermes_watchdog_breach{metric="cpu"} 1' in text
        assert 'hermes_watchdog_breach{metric="mem"} 0' in text

    def test_flapping_and_quiet_hours_gauges_default_to_zero(self):
        from monitor import prometheus_exporter as pe
        metrics = Metrics(timestamp="t", cpu_percent=10.0, mem_percent=10.0, disk_percent=10.0, failed_services=[])
        pe.update_latest_metrics(metrics, {"cpu": False, "mem": False, "disk": False, "service": False})
        text = pe.render_prometheus_text()
        assert "hermes_watchdog_flapping 0" in text
        assert "hermes_watchdog_in_quiet_hours 0" in text

    def test_flapping_and_quiet_hours_gauges_reflect_state(self):
        from monitor import prometheus_exporter as pe
        metrics = Metrics(timestamp="t", cpu_percent=95.0, mem_percent=10.0, disk_percent=10.0, failed_services=[])
        pe.update_latest_metrics(
            metrics, {"cpu": True, "mem": False, "disk": False, "service": False},
            is_flapping=True, in_quiet_hours=True,
        )
        text = pe.render_prometheus_text()
        assert "hermes_watchdog_flapping 1" in text
        assert "hermes_watchdog_in_quiet_hours 1" in text

    def test_server_serves_metrics_over_real_http(self):
        import urllib.request
        from monitor import prometheus_exporter as pe

        metrics = Metrics(timestamp="t", cpu_percent=50.0, mem_percent=10.0, disk_percent=10.0, failed_services=[])
        pe.update_latest_metrics(metrics, {"cpu": False, "mem": False, "disk": False, "service": False})

        server = pe.start_metrics_server(0)  # port 0 = OS picks a free ephemeral port
        try:
            port = server.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
                assert resp.status == 200
                assert "hermes_watchdog_cpu_percent" in resp.read().decode()
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/not-a-real-path", timeout=5)
                assert False, "expected a 404"
            except urllib.error.HTTPError as e:
                assert e.code == 404
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

class TestDashboard:

    def test_load_from_jsonl(self, tmp_path, monkeypatch):
        history = tmp_path / "history.jsonl"
        records = [
            {"timestamp": "2026-01-01T00:00:00Z", "severity": "P0", "category": "cpu"},
            {"timestamp": "2026-01-02T00:00:00Z", "severity": "P2", "category": "disk"},
        ]
        history.write_text("\n".join(json.dumps(r) for r in records) + "\n")

        import monitor.dashboard as dash
        monkeypatch.setattr(dash, "HISTORY_LOG", history)
        loaded = load_from_jsonl()
        assert len(loaded) == 2
        assert loaded[0]["severity"] == "P0"

    def test_load_from_jsonl_skips_malformed_lines(self, tmp_path, monkeypatch):
        history = tmp_path / "history.jsonl"
        history.write_text('{"severity": "P1"}\nnot json\n{"severity": "P2"}\n')

        import monitor.dashboard as dash
        monkeypatch.setattr(dash, "HISTORY_LOG", history)
        loaded = load_from_jsonl()
        assert len(loaded) == 2

    def test_render_html_with_no_records(self):
        output = render_html([])
        assert "No incidents yet" in output
        assert "<html" in output

    def test_render_html_with_records(self):
        records = [
            {"timestamp": "2026-01-01T00:00:00Z", "severity": "P0", "category": "cpu",
             "root_cause": "runaway process", "auto_remediated": True, "report_file": "a.md"},
            {"timestamp": "2026-01-02T00:00:00Z", "severity": "P2", "category": "disk",
             "root_cause": "log explosion", "auto_remediated": False, "report_file": "b.md"},
        ]
        output = render_html(records)
        assert "runaway process" in output
        assert "a.md" in output
        assert "<svg" in output  # bar chart rendered

    def test_bar_svg_handles_empty_counts(self):
        from collections import Counter
        svg = bar_svg(Counter())
        assert "<svg" in svg
        assert "P0" in svg and "P1" in svg and "P2" in svg and "P3" in svg


# ---------------------------------------------------------------------------
# Incident search (SQLite + FTS5, with LIKE fallback)
# ---------------------------------------------------------------------------

class TestIncidentDB:

    def _make_history(self, tmp_path):
        history = tmp_path / "history.jsonl"
        history.write_text(
            '{"timestamp": "t1", "severity": "P0", "category": "service", '
            '"root_cause": "nginx worker processes exited after a bad config reload", '
            '"auto_remediated": true, "report_file": "r1.md"}\n'
            '{"timestamp": "t2", "severity": "P1", "category": "disk", '
            '"root_cause": "Log rotation was disabled, disk filled up", '
            '"auto_remediated": true, "report_file": "r2.md"}\n'
        )
        return history

    def _patch_paths(self, monkeypatch, tmp_path):
        import monitor.incident_db as idb
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", self._make_history(tmp_path))
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        return idb

    def test_sync_reads_history_and_search_finds_match(self, tmp_path, monkeypatch):
        idb = self._patch_paths(monkeypatch, tmp_path)
        conn = idb.get_connection()
        n = idb.sync(conn)
        assert n == 2

        results = idb.search("nginx", conn=conn)
        assert len(results) == 1
        assert results[0]["report_file"] == "r1.md"

        results = idb.search("rotation", conn=conn)
        assert len(results) == 1
        assert results[0]["report_file"] == "r2.md"

    def test_search_no_match_returns_empty_list(self, tmp_path, monkeypatch):
        idb = self._patch_paths(monkeypatch, tmp_path)
        conn = idb.get_connection()
        idb.sync(conn)
        assert idb.search("totally-unrelated-xyz", conn=conn) == []

    def test_sync_is_idempotent(self, tmp_path, monkeypatch):
        idb = self._patch_paths(monkeypatch, tmp_path)
        conn = idb.get_connection()
        idb.sync(conn)
        idb.sync(conn)  # re-run against the same, unchanged history
        count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        assert count == 2  # not 4 - upserted by report_file, not duplicated

    def test_sync_missing_history_file_returns_zero(self, tmp_path, monkeypatch):
        import monitor.incident_db as idb
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "does_not_exist.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        assert idb.sync() == 0

    def test_fts_query_escapes_punctuation_safely(self):
        import monitor.incident_db as idb
        # Hyphens/colons in real incident text (e.g. "CannotStartContainerError:")
        # must not raise an FTS5 syntax error.
        query = idb._fts_query("nginx-worker: crashed")
        assert query.count('"') >= 4  # each term individually phrase-quoted

    def test_like_fallback_when_fts5_unavailable(self, tmp_path, monkeypatch):
        import sqlite3
        import monitor.incident_db as idb

        conn = sqlite3.connect(":memory:")
        conn.executescript(idb._BASE_SCHEMA)  # no FTS schema on purpose
        conn.execute(
            "INSERT INTO incidents (timestamp, severity, category, root_cause, "
            "report_file, auto_remediated, report_body) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("t1", "P1", "disk", "Log rotation was disabled", "r1.md", 0, ""),
        )
        conn.commit()

        assert idb._fts_available(conn) is False
        results = idb.search("rotation", conn=conn)
        assert len(results) == 1
        assert results[0]["report_file"] == "r1.md"


class TestIncidentDBExport:

    def _sample_results(self):
        import monitor.incident_db as idb
        return [
            {
                "timestamp": "t1", "severity": "P0", "category": "service",
                "root_cause": "nginx worker processes exited", "report_file": "r1.md",
                "auto_remediated": 1,
            },
            {
                "timestamp": "t2", "severity": "P1", "category": "disk",
                "root_cause": "disk filled up", "report_file": "r2.md",
                "auto_remediated": 0,
            },
        ], idb

    def test_format_text_matches_original_output(self):
        results, idb = self._sample_results()
        out = idb.format_results(results, fmt="text")
        assert "[P0] t1 (service) - nginx worker processes exited" in out
        assert "    report: r1.md" in out
        assert "[P1] t2 (disk) - disk filled up" in out

    def test_format_text_empty_results(self):
        _, idb = self._sample_results()
        assert idb.format_results([], fmt="text") == "No matching incidents found."

    def test_format_json_round_trips(self):
        import json
        results, idb = self._sample_results()
        out = idb.format_results(results, fmt="json")
        parsed = json.loads(out)
        assert parsed == results

    def test_format_json_empty_results_is_empty_array(self):
        import json
        _, idb = self._sample_results()
        assert json.loads(idb.format_results([], fmt="json")) == []

    def test_format_csv_has_header_and_rows(self):
        import csv
        import io
        results, idb = self._sample_results()
        out = idb.format_results(results, fmt="csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        assert len(rows) == 2
        assert rows[0]["report_file"] == "r1.md"
        assert rows[0]["severity"] == "P0"
        assert rows[1]["root_cause"] == "disk filled up"

    def test_format_csv_empty_results_has_only_header(self):
        import csv
        import io
        _, idb = self._sample_results()
        out = idb.format_results([], fmt="csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        assert rows == []
        assert "severity" in out

    def test_cli_search_json_end_to_end(self, tmp_path, monkeypatch, capsys):
        import json
        import monitor.incident_db as idb
        history = tmp_path / "history.jsonl"
        history.write_text(
            '{"timestamp": "t1", "severity": "P0", "category": "service", '
            '"root_cause": "nginx worker processes exited", '
            '"auto_remediated": true, "report_file": "r1.md"}\n'
        )
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", history)
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        monkeypatch.setattr(sys, "argv", ["incident_db.py", "--sync", "--search", "nginx", "--format", "json"])
        idb.main()
        out = capsys.readouterr().out
        # Last JSON-looking line onward should parse; find the array start.
        start = out.index("[")
        parsed = json.loads(out[start:])
        assert len(parsed) == 1
        assert parsed[0]["report_file"] == "r1.md"


class TestIncidentDBStats:

    def _seeded_db(self, tmp_path, monkeypatch):
        import monitor.incident_db as idb
        history = tmp_path / "history.jsonl"
        now = datetime.now(timezone.utc)
        recent = (now - timedelta(days=1)).isoformat()
        mid = (now - timedelta(days=15)).isoformat()
        old = (now - timedelta(days=60)).isoformat()
        lines = [
            {"timestamp": recent, "severity": "P0", "category": "service",
             "root_cause": "nginx down", "auto_remediated": True, "report_file": "r1.md"},
            {"timestamp": recent, "severity": "P2", "category": "cpu",
             "root_cause": "cron spike", "auto_remediated": False, "report_file": "r2.md"},
            {"timestamp": mid, "severity": "P1", "category": "disk",
             "root_cause": "log rotation disabled", "auto_remediated": True, "report_file": "r3.md"},
            {"timestamp": old, "severity": "P2", "category": "disk",
             "root_cause": "disk crept up", "auto_remediated": False, "report_file": "r4.md"},
        ]
        history.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", history)
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        conn = idb.get_connection()
        idb.sync(conn)
        return idb, conn

    def test_compute_stats_totals_and_rate(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        stats = idb.compute_stats(conn)
        assert stats["total"] == 4
        assert stats["auto_remediated"] == 2
        assert stats["auto_remediated_rate"] == 0.5

    def test_compute_stats_by_severity_and_category(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        stats = idb.compute_stats(conn)
        assert stats["by_severity"] == {"P0": 1, "P1": 1, "P2": 2}
        assert stats["by_category"] == {"service": 1, "cpu": 1, "disk": 2}
        assert stats["top_category"] == "disk"

    def test_compute_stats_time_windows(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        stats = idb.compute_stats(conn)
        assert stats["last_7_days"] == 2    # the two "recent" (1 day ago) entries
        assert stats["last_30_days"] == 3   # recent x2 + mid (15 days ago)

    def test_compute_stats_empty_db(self, tmp_path, monkeypatch):
        import monitor.incident_db as idb
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "does_not_exist.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        stats = idb.compute_stats()
        assert stats["total"] == 0
        assert stats["auto_remediated_rate"] == 0.0
        assert stats["top_category"] is None
        assert stats["most_recent_timestamp"] is None

    def test_format_stats_text_empty(self):
        import monitor.incident_db as idb
        out = idb.format_stats({
            "total": 0, "by_severity": {}, "by_category": {}, "auto_remediated": 0,
            "auto_remediated_rate": 0.0, "last_7_days": 0, "last_30_days": 0,
            "most_recent_timestamp": None, "top_category": None,
        })
        assert "No incidents recorded yet" in out

    def test_format_stats_text_includes_key_numbers(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        out = idb.format_stats(idb.compute_stats(conn))
        assert "Total incidents: 4" in out
        assert "50.0%" in out
        assert "Busiest category: disk" in out

    def test_format_stats_json_round_trips(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        stats = idb.compute_stats(conn)
        out = idb.format_stats(stats, fmt="json")
        assert json.loads(out) == stats

    def test_cli_stats_text(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        conn.close()
        monkeypatch.setattr(sys, "argv", ["incident_db.py", "--stats"])
        idb.main()
        out = capsys.readouterr().out
        assert "Total incidents: 4" in out

    def test_cli_stats_json(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        conn.close()
        monkeypatch.setattr(sys, "argv", ["incident_db.py", "--stats", "--format", "json"])
        idb.main()
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert parsed["total"] == 4

    def test_format_stats_csv_has_summary_severity_and_category_rows(self, tmp_path, monkeypatch):
        import csv as csv_mod
        import io as io_mod
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        out = idb.format_stats(idb.compute_stats(conn), fmt="csv")
        rows = list(csv_mod.reader(io_mod.StringIO(out)))
        assert rows[0] == ["dimension", "key", "value"]
        dims = {r[0] for r in rows[1:]}
        assert dims == {"summary", "severity", "category"}
        summary_rows = {r[1]: r[2] for r in rows[1:] if r[0] == "summary"}
        assert summary_rows["total"] == "4"
        assert summary_rows["top_category"] == "disk"

    def test_cli_stats_csv(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db(tmp_path, monkeypatch)
        conn.close()
        monkeypatch.setattr(sys, "argv", ["incident_db.py", "--stats", "--format", "csv"])
        idb.main()
        out = capsys.readouterr().out
        assert out.startswith("dimension,key,value")

    def test_no_args_prints_help_and_does_not_crash(self, tmp_path, monkeypatch, capsys):
        import monitor.incident_db as idb
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        monkeypatch.setattr(sys, "argv", ["incident_db.py"])
        idb.main()  # must not raise
        out = capsys.readouterr().out
        assert "usage" in out.lower()


class TestIncidentDBPrune:

    def _seeded_db_with_real_report_files(self, tmp_path, monkeypatch):
        import monitor.incident_db as idb
        history = tmp_path / "history.jsonl"
        now = datetime.now(timezone.utc)
        recent = (now - timedelta(days=1)).isoformat()
        old = (now - timedelta(days=120)).isoformat()
        lines = [
            {"timestamp": recent, "severity": "P0", "category": "service",
             "root_cause": "nginx down", "auto_remediated": True, "report_file": "recent.md"},
            {"timestamp": old, "severity": "P2", "category": "disk",
             "root_cause": "disk crept up", "auto_remediated": False, "report_file": "old.md"},
        ]
        history.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
        (tmp_path / "recent.md").write_text("# recent incident\n")
        (tmp_path / "old.md").write_text("# old incident\n")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", history)
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        conn = idb.get_connection()
        idb.sync(conn)
        return idb, conn

    def test_find_prunable_only_returns_old_incidents(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        prunable = idb.find_prunable(90, conn=conn)
        assert len(prunable) == 1
        assert prunable[0]["report_file"] == "old.md"

    def test_dry_run_removes_nothing(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        result = idb.prune(90, yes=False, conn=conn)
        assert result["dry_run"] is True
        assert result["count"] == 1
        assert (tmp_path / "old.md").exists()
        assert idb.compute_stats(conn)["total"] == 2  # nothing removed from the DB either

    def test_yes_actually_removes_file_db_row_and_history_line(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        result = idb.prune(90, yes=True, conn=conn)

        assert result["dry_run"] is False
        assert result["count"] == 1
        assert result["report_files_removed"] == 1
        assert not (tmp_path / "old.md").exists()
        assert (tmp_path / "recent.md").exists()  # untouched

        stats = idb.compute_stats(conn)
        assert stats["total"] == 1

        history_records = [json.loads(l) for l in idb.HISTORY_LOG.read_text().splitlines()]
        assert len(history_records) == 1
        assert history_records[0]["report_file"] == "recent.md"

    def test_prune_missing_report_file_does_not_raise(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        (tmp_path / "old.md").unlink()  # already gone somehow
        result = idb.prune(90, yes=True, conn=conn)
        assert result["report_files_removed"] == 0  # unlink failed silently, count reflects that
        assert result["count"] == 1

    def test_prune_with_nothing_to_remove(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        result = idb.prune(365, yes=True, conn=conn)
        assert result["count"] == 0
        assert result["report_files_removed"] == 0
        assert idb.compute_stats(conn)["total"] == 2

    def test_cli_prune_dry_run_by_default(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        conn.close()
        monkeypatch.setattr(sys, "argv", ["incident_db.py", "--prune", "--older-than-days", "90"])
        idb.main()
        out = capsys.readouterr().out
        assert "DRY RUN" in out
        assert (tmp_path / "old.md").exists()  # --yes not given, nothing removed

    def test_cli_prune_with_yes_actually_removes(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        conn.close()
        monkeypatch.setattr(
            sys, "argv", ["incident_db.py", "--prune", "--older-than-days", "90", "--yes"]
        )
        idb.main()
        out = capsys.readouterr().out
        assert "Removed 1 incident" in out
        assert not (tmp_path / "old.md").exists()

    def test_archive_moves_file_instead_of_deleting(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        archive_dir = tmp_path / "archive"
        result = idb.prune(90, yes=True, archive_dir=archive_dir, conn=conn)

        assert result["archived"] is True
        assert result["report_files_archived"] == 1
        assert result["report_files_removed"] == 0
        assert not (tmp_path / "old.md").exists()
        assert (archive_dir / "old.md").exists()
        assert (archive_dir / "old.md").read_text() == "# old incident\n"
        assert (tmp_path / "recent.md").exists()  # untouched

    def test_archive_removes_index_rows_same_as_delete(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        archive_dir = tmp_path / "archive"
        idb.prune(90, yes=True, archive_dir=archive_dir, conn=conn)
        assert idb.compute_stats(conn)["total"] == 1  # only "recent" remains in the index

    def test_archive_dir_created_if_missing(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        archive_dir = tmp_path / "nested" / "archive" / "dir"
        assert not archive_dir.exists()
        idb.prune(90, yes=True, archive_dir=archive_dir, conn=conn)
        assert archive_dir.is_dir()
        assert (archive_dir / "old.md").exists()

    def test_dry_run_with_archive_does_not_move_anything(self, tmp_path, monkeypatch):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        archive_dir = tmp_path / "archive"
        result = idb.prune(90, yes=False, archive_dir=archive_dir, conn=conn)
        assert result["dry_run"] is True
        assert result["archived"] is True  # reflects the *would-be* mode
        assert not archive_dir.exists()
        assert (tmp_path / "old.md").exists()

    def test_cli_prune_archive_flag(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seeded_db_with_real_report_files(tmp_path, monkeypatch)
        conn.close()
        archive_dir = tmp_path / "archive"
        monkeypatch.setattr(
            sys, "argv",
            ["incident_db.py", "--prune", "--older-than-days", "90", "--yes", "--archive", str(archive_dir)],
        )
        idb.main()
        out = capsys.readouterr().out
        assert "moved to" in out
        assert (archive_dir / "old.md").exists()


# ---------------------------------------------------------------------------
# Time-of-day-aware baseline (adaptive thresholds)
# ---------------------------------------------------------------------------

class TestBaseline:

    def test_insufficient_samples_falls_back_to_static(self, tmp_path):
        from monitor import baseline
        path = tmp_path / "baseline.json"
        t = baseline.get_adaptive_threshold("cpu", 2, static_threshold=90.0, path=path)
        assert t == 90.0

    def test_hour_with_no_data_uses_static(self, tmp_path):
        from monitor import baseline
        path = tmp_path / "baseline.json"
        for _ in range(50):
            baseline.update_baseline({"cpu": 70.0}, hour=2, path=path)
        # different hour, never updated
        t = baseline.get_adaptive_threshold("cpu", 14, static_threshold=90.0, path=path)
        assert t == 90.0

    def test_adaptive_threshold_never_drops_below_static(self, tmp_path):
        from monitor import baseline
        path = tmp_path / "baseline.json"
        for _ in range(50):
            baseline.update_baseline({"cpu": 5.0}, hour=3, path=path)  # a very quiet hour
        t = baseline.get_adaptive_threshold("cpu", 3, static_threshold=90.0, path=path)
        assert t >= 90.0

    def test_adaptive_threshold_can_rise_above_static_when_justified(self, tmp_path):
        import random
        from monitor import baseline
        path = tmp_path / "baseline.json"
        random.seed(1)
        for _ in range(50):
            baseline.update_baseline({"cpu": 88.0 + random.uniform(-2, 2)}, hour=2, path=path)
        t = baseline.get_adaptive_threshold("cpu", 2, static_threshold=90.0, path=path)
        assert t > 90.0

    def test_adaptive_threshold_is_capped(self, tmp_path):
        import random
        from monitor import baseline
        path = tmp_path / "baseline.json"
        random.seed(2)
        for _ in range(50):
            baseline.update_baseline({"cpu": random.uniform(0, 100)}, hour=5, path=path)
        t = baseline.get_adaptive_threshold("cpu", 5, static_threshold=90.0, cap_multiplier=1.5, path=path)
        assert t <= 90.0 * 1.5

    def test_hour_summary_marks_trust_correctly(self, tmp_path):
        from monitor import baseline
        path = tmp_path / "baseline.json"
        for _ in range(5):  # below MIN_SAMPLES_PER_HOUR
            baseline.update_baseline({"cpu": 50.0}, hour=9, path=path)
        summary = baseline.hour_summary(path=path)
        assert summary["cpu"]["9"]["trusted"] is False
        assert summary["cpu"]["9"]["n"] == 5

    def test_breaches_uses_static_thresholds_when_adaptive_disabled(self, tmp_path, monkeypatch):
        import monitor.baseline as baseline_mod
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")

        cfg = WatchdogConfig(cpu_threshold=90.0, adaptive_thresholds=False)
        metrics = Metrics(timestamp="2026-01-01T02:00:00+00:00", cpu_percent=90.5,
                           mem_percent=10, disk_percent=10, failed_services=[])
        assert metrics.breaches(cfg)["cpu"] is True

    def test_breaches_uses_adaptive_threshold_when_enabled(self, tmp_path, monkeypatch):
        import random
        import monitor.baseline as baseline_mod
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")

        random.seed(3)
        for _ in range(50):
            baseline_mod.update_baseline({"cpu": 88.0 + random.uniform(-2, 2), "mem": 10, "disk": 10}, hour=2)

        cfg = WatchdogConfig(cpu_threshold=90.0, adaptive_thresholds=True)
        metrics = Metrics(timestamp="2026-01-01T02:00:00+00:00", cpu_percent=90.5,
                           mem_percent=10, disk_percent=10, failed_services=[])
        # learned baseline for this hour justifies a threshold above 90.5
        assert metrics.breaches(cfg)["cpu"] is False


# ---------------------------------------------------------------------------
# Flapping detection
# ---------------------------------------------------------------------------

class TestFlapping:

    def test_first_occurrence_is_not_flapping(self, tmp_path):
        from monitor import flapping
        r = flapping.record_and_check("cpu", "2026-01-01T10:00:00+00:00", path=tmp_path / "f.json")
        assert r["count"] == 1
        assert r["is_flapping"] is False

    def test_third_occurrence_within_window_is_flapping(self, tmp_path):
        from monitor import flapping
        path = tmp_path / "f.json"
        flapping.record_and_check("cpu", "2026-01-01T10:00:00+00:00", path=path)
        flapping.record_and_check("cpu", "2026-01-01T10:15:00+00:00", path=path)
        r = flapping.record_and_check("cpu", "2026-01-01T10:30:00+00:00", path=path)
        assert r["count"] == 3
        assert r["is_flapping"] is True

    def test_different_categories_tracked_independently(self, tmp_path):
        from monitor import flapping
        path = tmp_path / "f.json"
        flapping.record_and_check("cpu", "2026-01-01T10:00:00+00:00", path=path)
        flapping.record_and_check("cpu", "2026-01-01T10:05:00+00:00", path=path)
        r_disk = flapping.record_and_check("disk", "2026-01-01T10:10:00+00:00", path=path)
        assert r_disk["count"] == 1
        assert r_disk["is_flapping"] is False

    def test_old_occurrences_outside_window_are_pruned(self, tmp_path):
        from monitor import flapping
        path = tmp_path / "f.json"
        flapping.record_and_check("cpu", "2026-01-01T10:00:00+00:00", path=path)
        flapping.record_and_check("cpu", "2026-01-01T10:15:00+00:00", path=path)
        # 2 hours later - the first two entries are outside the 60-minute window
        r = flapping.record_and_check("cpu", "2026-01-01T12:30:00+00:00", path=path)
        assert r["count"] == 1
        assert r["is_flapping"] is False

    def test_custom_threshold_and_window(self, tmp_path):
        from monitor import flapping
        r = flapping.record_and_check(
            "mem", "2026-01-01T10:00:00+00:00", flap_threshold=1, path=tmp_path / "f.json"
        )
        assert r["is_flapping"] is True

    def test_write_incident_flags_flapping_in_report_and_history(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        import monitor.flapping as flapping_mod
        import monitor.incident_db as idb
        monkeypatch.setattr(wd, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(wd, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(flapping_mod, "FREQUENCY_FILE", tmp_path / "incident_frequency.json")
        # write_incident() also best-effort syncs monitor.incident_db, which
        # has its own separate home-directory-derived globals - isolate
        # those too or this test would write into the real ~/.hermes/incidents.
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")

        diagnosis = {
            "severity": "P2", "category": "cpu",
            "root_cause_hypothesis": "runaway cron",
            "recommended_actions": [], "report_markdown": "# Report",
        }
        timestamps = [
            "2026-01-01T10:00:00+00:00",
            "2026-01-01T10:15:00+00:00",
            "2026-01-01T10:30:00+00:00",
        ]
        report_path = None
        for ts in timestamps:
            metrics = Metrics(timestamp=ts, cpu_percent=95, mem_percent=10, disk_percent=10, failed_services=[])
            report_path = wd.write_incident(metrics, diagnosis, [])

        content = report_path.read_text()
        assert "FLAPPING DETECTED" in content
        assert "3rd `cpu` incident" in content

        records = [json.loads(line) for line in wd.HISTORY_LOG.read_text().splitlines()]
        assert records[0]["flapping"] is False
        assert records[1]["flapping"] is False
        assert records[2]["flapping"] is True

    def test_flapping_report_includes_threshold_suggestion_when_cfg_given(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        import monitor.flapping as flapping_mod
        import monitor.baseline as baseline_mod
        import monitor.incident_db as idb
        monkeypatch.setattr(wd, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(wd, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(flapping_mod, "FREQUENCY_FILE", tmp_path / "incident_frequency.json")
        monkeypatch.setattr(baseline_mod, "BASELINE_FILE", tmp_path / "baseline.json")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")

        diagnosis = {
            "severity": "P2", "category": "cpu",
            "root_cause_hypothesis": "runaway cron",
            "recommended_actions": [], "report_markdown": "# Report",
        }
        cfg = WatchdogConfig(cpu_threshold=90.0)
        timestamps = [
            "2026-01-01T10:00:00+00:00",
            "2026-01-01T10:15:00+00:00",
            "2026-01-01T10:30:00+00:00",
        ]
        report_path = None
        for ts in timestamps:
            metrics = Metrics(timestamp=ts, cpu_percent=95, mem_percent=10, disk_percent=10, failed_services=[])
            report_path = wd.write_incident(metrics, diagnosis, [], cfg=cfg)

        content = report_path.read_text()
        assert "Suggested fix" in content
        assert "cpu_threshold" in content
        assert "90" in content and "95" in content  # static bump: 90 -> 95

    def test_flapping_report_has_no_suggestion_without_cfg(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        import monitor.flapping as flapping_mod
        import monitor.incident_db as idb
        monkeypatch.setattr(wd, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(wd, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(flapping_mod, "FREQUENCY_FILE", tmp_path / "incident_frequency.json")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")

        diagnosis = {
            "severity": "P2", "category": "cpu",
            "root_cause_hypothesis": "runaway cron",
            "recommended_actions": [], "report_markdown": "# Report",
        }
        timestamps = [
            "2026-01-01T10:00:00+00:00",
            "2026-01-01T10:15:00+00:00",
            "2026-01-01T10:30:00+00:00",
        ]
        report_path = None
        for ts in timestamps:
            metrics = Metrics(timestamp=ts, cpu_percent=95, mem_percent=10, disk_percent=10, failed_services=[])
            report_path = wd.write_incident(metrics, diagnosis, [])  # no cfg passed

        content = report_path.read_text()
        assert "FLAPPING DETECTED" in content
        assert "Suggested fix" not in content

    def test_ordinal_suffixes(self):
        def ordinal(n):
            if 10 <= n % 100 <= 20:
                return f"{n}th"
            return f"{n}{ {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th') }"
        cases = {1: "1st", 2: "2nd", 3: "3rd", 4: "4th", 11: "11th",
                 12: "12th", 13: "13th", 21: "21st", 22: "22nd", 23: "23rd"}
        for n, expected in cases.items():
            assert ordinal(n) == expected


# ---------------------------------------------------------------------------
# Dashboard search box (client-side JS, extracted and run under Node)
# ---------------------------------------------------------------------------

class TestDashboardSearch:

    def test_search_elements_present_when_there_are_records(self):
        records = [
            {"timestamp": "t1", "severity": "P0", "category": "service",
             "root_cause": "nginx crashed", "auto_remediated": True, "report_file": "r1.md"},
        ]
        out = render_html(records)
        assert 'id="incident-search"' in out
        assert 'id="no-results"' in out
        assert 'id="search-count"' in out
        assert "function rowMatches" in out

    def test_search_box_absent_when_no_records(self):
        out = render_html([])
        assert 'id="incident-search"' not in out
        assert "function rowMatches" not in out

    def test_flap_badge_rendered_for_flapping_incidents(self):
        records = [
            {"timestamp": "t1", "severity": "P2", "category": "cpu",
             "root_cause": "x", "auto_remediated": False, "report_file": "r1.md", "flapping": True},
            {"timestamp": "t2", "severity": "P2", "category": "cpu",
             "root_cause": "x", "auto_remediated": False, "report_file": "r2.md", "flapping": False},
        ]
        out = render_html(records)
        assert out.count('class="flap-badge"') == 1  # only the flapping one gets the badge

    def test_rowmatches_js_behaves_correctly_under_node(self):
        import re
        import shutil
        import subprocess

        if shutil.which("node") is None:
            import pytest
            pytest.skip("node not available in this environment")

        records = [
            {"timestamp": "t1", "severity": "P0", "category": "service",
             "root_cause": "nginx crashed", "auto_remediated": True, "report_file": "r1.md"},
        ]
        out = render_html(records)
        match = re.search(r"function rowMatches\(text, query\) \{.*?\n    \}", out, re.S)
        assert match, "rowMatches function not found in rendered HTML"

        script = match.group(0) + """
        if (rowMatches("nginx crashed", "") !== true) throw new Error("empty query should match");
        if (rowMatches("NGINX crashed", "nginx") !== true) throw new Error("should be case-insensitive");
        if (rowMatches("log rotation disabled", "nginx") !== false) throw new Error("non-match should be false");
        console.log("ok");
        """
        result = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout


class TestDashboardTrend:

    def test_trend_svg_shows_empty_message_when_no_dated_records(self):
        out = trend_svg([])
        assert "No incidents in the last" in out

    def test_trend_svg_renders_line_and_area_for_dated_records(self):
        from datetime import datetime
        today = datetime.now().date().isoformat()
        records = [
            {"timestamp": f"{today}T10:00:00Z", "severity": "P1"},
            {"timestamp": f"{today}T11:00:00Z", "severity": "P1"},
        ]
        out = trend_svg(records)
        assert "<path" in out
        assert "No incidents in the last" not in out
        assert "max 2/day" in out

    def test_trend_svg_groups_by_day_across_multiple_timestamps_same_day(self):
        from datetime import datetime
        today = datetime.now().date().isoformat()
        records = [{"timestamp": f"{today}T0{h}:00:00Z", "severity": "P2"} for h in range(3)]
        out = trend_svg(records)
        assert "max 3/day" in out

    def test_trend_svg_ignores_records_outside_the_window(self):
        records = [{"timestamp": "2000-01-01T00:00:00Z", "severity": "P3"}]
        out = trend_svg(records, days=14)
        assert "No incidents in the last 14 days" in out

    def test_trend_svg_handles_unparseable_timestamps_gracefully(self):
        records = [{"timestamp": "not-a-real-timestamp", "severity": "P2"}]
        out = trend_svg(records)  # must not raise
        assert "<svg" in out

    def test_incident_date_parses_iso_and_prefix_forms(self):
        from monitor.dashboard import _incident_date
        assert _incident_date("2026-05-01T12:00:00Z") == "2026-05-01"
        assert _incident_date("2026-05-01 something odd") == "2026-05-01"
        assert _incident_date("") is None
        assert _incident_date("garbage") is None

    def test_trend_panel_present_in_rendered_html(self):
        out = render_html([])
        assert "Incidents per Day" in out


class TestDashboardCategoryChart:

    def test_empty_records_shows_placeholder(self):
        out = category_svg([])
        assert "No incidents yet" in out

    def test_bars_rendered_for_each_category(self):
        records = [
            {"category": "cpu"}, {"category": "cpu"}, {"category": "disk"},
        ]
        out = category_svg(records)
        assert out.count("<rect") == 2  # one bar per distinct category
        assert "cpu" in out
        assert "disk" in out

    def test_missing_category_falls_back_to_unknown(self):
        records = [{"category": None}, {}]
        out = category_svg(records)
        assert "unknown" in out

    def test_categories_sorted_by_count_descending(self):
        records = (
            [{"category": "disk"}] * 5
            + [{"category": "cpu"}] * 2
            + [{"category": "network"}] * 1
        )
        out = category_svg(records)
        # the widest (most frequent) bar's label should appear before the others
        assert out.index(">disk<") < out.index(">cpu<") < out.index(">network<")

    def test_long_category_name_is_truncated_with_ellipsis(self):
        records = [{"category": "a-very-long-category-name-indeed"}]
        out = category_svg(records)
        assert "\u2026" in out

    def test_more_than_max_categories_shows_remainder_footer(self):
        records = [{"category": f"cat{i}"} for i in range(12)]
        out = category_svg(records, max_categories=8)
        assert out.count("<rect") == 8
        assert "more categor" in out

    def test_valid_svg_xml(self):
        import xml.etree.ElementTree as ET
        records = [{"category": "cpu"}, {"category": "disk"}, {"category": None}]
        ET.fromstring(category_svg(records))  # must not raise
        ET.fromstring(category_svg([]))  # empty-state variant too

    def test_category_panel_present_in_rendered_html(self):
        out = render_html([{"category": "cpu", "severity": "P2", "timestamp": "t1",
                             "root_cause": "x", "report_file": "r.md", "auto_remediated": False}])
        assert "Incidents by Category" in out

    def test_category_bars_have_clickable_onclick_handler(self):
        records = [{"category": "cpu"}, {"category": "disk"}]
        out = render_html(records)
        assert "onclick=" in out
        assert "filterByCategory" in out

    def test_category_name_with_quotes_is_safely_escaped(self):
        # A category containing a double quote must not be able to break out
        # of the onclick="..." attribute - html.escape() should turn every
        # literal '"' into '&quot;' before it reaches the attribute.
        records = [{"category": 'weird"category'}]
        out = category_svg(records)
        onclick_value = out.split('onclick="')[1].split('">')[0]
        assert '"' not in onclick_value
        assert "&quot;" in onclick_value

    def test_filter_by_category_js_behaves_correctly_under_node(self):
        import re
        import shutil
        import subprocess

        if shutil.which("node") is None:
            import pytest
            pytest.skip("node not available in this environment")

        records = [
            {"timestamp": "t1", "severity": "P0", "category": "service",
             "root_cause": "nginx crashed", "auto_remediated": True, "report_file": "r1.md"},
            {"timestamp": "t2", "severity": "P2", "category": "disk",
             "root_cause": "disk full", "auto_remediated": False, "report_file": "r2.md"},
        ]
        out = render_html(records)
        match = re.search(r"<script>(.*?)</script>", out, re.S)
        assert match, "search script not found in rendered HTML"
        dashboard_script = match.group(1)

        harness = """
        global.window = global;
        function FakeElement(text) { this.textContent = text; this.style = {}; }
        var rowEls = [
          new FakeElement('P0 service nginx crashed'),
          new FakeElement('P2 disk disk full'),
        ];
        var inputEl = {
          value: '',
          _listeners: {},
          addEventListener: function (ev, fn) { this._listeners[ev] = fn; },
          scrollIntoView: function () {},
        };
        var noResultsEl = { style: {} };
        var searchCountEl = { textContent: '' };
        global.document = {
          getElementById: function (id) {
            if (id === 'incident-search') return inputEl;
            if (id === 'no-results') return noResultsEl;
            if (id === 'search-count') return searchCountEl;
            return null;
          },
          querySelectorAll: function () { return rowEls; },
        };
        """ + dashboard_script + """
        filterByCategory('disk');
        if (inputEl.value !== 'disk') throw new Error('input value not set to clicked category');
        if (rowEls[0].style.display !== 'none') throw new Error('non-matching row should be hidden');
        if (rowEls[1].style.display !== '') throw new Error('matching row should stay visible');
        if (searchCountEl.textContent !== '1 / 2 shown') throw new Error('search count not updated: ' + searchCountEl.textContent);
        console.log('ok');
        """
        result = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout


class TestDashboardCSVDownload:

    def test_download_button_present_when_there_are_incidents(self):
        records = [{"category": "cpu", "severity": "P2", "timestamp": "t1",
                    "root_cause": "x", "report_file": "r.md", "auto_remediated": False}]
        out = render_html(records)
        assert 'id="download-csv-btn"' in out

    def test_download_button_absent_when_no_incidents(self):
        out = render_html([])
        assert 'id="download-csv-btn"' not in out

    def test_csv_export_js_behaves_correctly_under_node(self):
        import re
        import shutil
        import subprocess

        if shutil.which("node") is None:
            import pytest
            pytest.skip("node not available in this environment")

        records = [
            {"timestamp": "t1", "severity": "P0", "category": "service",
             "root_cause": 'nginx crashed, "bad" config', "auto_remediated": True, "report_file": "r1.md"},
            {"timestamp": "t2", "severity": "P2", "category": "disk",
             "root_cause": "disk full", "auto_remediated": False, "report_file": "r2.md"},
        ]
        out = render_html(records)
        match = re.search(r"<script>(.*?)</script>", out, re.S)
        assert match, "search script not found in rendered HTML"
        dashboard_script = match.group(1)

        harness = """
        global.window = global;

        function FakeCell(text) { this.textContent = text; }
        function FakeRow(cellTexts) {
          this.style = {};
          this._cells = cellTexts.map(function (t) { return new FakeCell(t); });
          this.textContent = cellTexts.join(' ');
          this.querySelectorAll = function () { return this._cells; };
        }
        var rowEls = [
          new FakeRow(['P0', 't1', 'service', 'nginx crashed, "bad" config', 'yes', 'r1.md']),
          new FakeRow(['P2', 't2', 'disk', 'disk full', 'no', 'r2.md']),
        ];

        var inputEl = {
          value: '', _listeners: {},
          addEventListener: function (ev, fn) { this._listeners[ev] = fn; },
          scrollIntoView: function () {},
        };
        var noResultsEl = { style: {} };
        var searchCountEl = { textContent: '' };
        var downloadListener = null;
        var downloadBtnEl = {
          addEventListener: function (ev, fn) { downloadListener = fn; },
        };
        var appendedAnchors = [];
        var bodyEl = {
          appendChild: function (el) { appendedAnchors.push(el); },
          removeChild: function () {},
        };

        global.document = {
          getElementById: function (id) {
            if (id === 'incident-search') return inputEl;
            if (id === 'no-results') return noResultsEl;
            if (id === 'search-count') return searchCountEl;
            if (id === 'download-csv-btn') return downloadBtnEl;
            return null;
          },
          querySelectorAll: function () { return rowEls; },
          createElement: function () { return { click: function () { this._clicked = true; } }; },
          body: bodyEl,
        };

        var createdBlobParts = null;
        global.Blob = function (parts, opts) { createdBlobParts = parts; this.parts = parts; this.opts = opts; };
        global.URL = {
          createObjectURL: function () { return 'blob:fake-url'; },
          revokeObjectURL: function () {},
        };

        """ + dashboard_script + """

        if (typeof downloadListener !== 'function') throw new Error('download button listener not attached');
        downloadListener();

        if (appendedAnchors.length !== 1) throw new Error('expected exactly one anchor appended');
        var a = appendedAnchors[0];
        if (a.download !== 'hermes-incidents.csv') throw new Error('unexpected filename: ' + a.download);
        if (!a._clicked) throw new Error('anchor.click() was not called');

        var csvText = createdBlobParts[0];
        var lines = csvText.split('\\r\\n');
        if (lines[0] !== 'Severity,Timestamp,Category,Root Cause,Auto-fixed,Report') {
          throw new Error('unexpected header: ' + lines[0]);
        }
        // A field containing a comma and an embedded quote must be quoted,
        // with the inner quote doubled (RFC 4180).
        if (lines[1].indexOf('"nginx crashed, ""bad"" config"') === -1) {
          throw new Error('comma/quote field not escaped correctly: ' + lines[1]);
        }
        if (lines.length !== 3) throw new Error('expected 2 data rows, got: ' + (lines.length - 1));

        console.log('ok');
        """
        result = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout

    def test_csv_export_respects_active_filter(self):
        import re
        import shutil
        import subprocess

        if shutil.which("node") is None:
            import pytest
            pytest.skip("node not available in this environment")

        records = [
            {"timestamp": "t1", "severity": "P0", "category": "service",
             "root_cause": "a", "auto_remediated": True, "report_file": "r1.md"},
            {"timestamp": "t2", "severity": "P2", "category": "disk",
             "root_cause": "b", "auto_remediated": False, "report_file": "r2.md"},
        ]
        out = render_html(records)
        match = re.search(r"<script>(.*?)</script>", out, re.S)
        dashboard_script = match.group(1)

        harness = """
        global.window = global;
        function FakeCell(text) { this.textContent = text; }
        function FakeRow(cellTexts) {
          this.style = {};
          this._cells = cellTexts.map(function (t) { return new FakeCell(t); });
          this.textContent = cellTexts.join(' ');
          this.querySelectorAll = function () { return this._cells; };
        }
        var rowEls = [
          new FakeRow(['P0', 't1', 'service', 'a', 'yes', 'r1.md']),
          new FakeRow(['P2', 't2', 'disk', 'b', 'no', 'r2.md']),
        ];
        var inputEl = {
          value: '', _listeners: {},
          addEventListener: function (ev, fn) { this._listeners[ev] = fn; },
          scrollIntoView: function () {},
        };
        var noResultsEl = { style: {} };
        var searchCountEl = { textContent: '' };
        var downloadListener = null;
        var downloadBtnEl = { addEventListener: function (ev, fn) { downloadListener = fn; } };
        var appendedAnchors = [];
        var bodyEl = { appendChild: function (el) { appendedAnchors.push(el); }, removeChild: function () {} };
        global.document = {
          getElementById: function (id) {
            if (id === 'incident-search') return inputEl;
            if (id === 'no-results') return noResultsEl;
            if (id === 'search-count') return searchCountEl;
            if (id === 'download-csv-btn') return downloadBtnEl;
            return null;
          },
          querySelectorAll: function () { return rowEls; },
          createElement: function () { return { click: function () {} }; },
          body: bodyEl,
        };
        var createdBlobParts = null;
        global.Blob = function (parts) { createdBlobParts = parts; };
        global.URL = { createObjectURL: function () { return 'blob:x'; }, revokeObjectURL: function () {} };

        """ + dashboard_script + """

        // Filter to "disk" only, then export - only that row should appear.
        inputEl.value = 'disk';
        inputEl._listeners['input']();
        downloadListener();

        var csvText = createdBlobParts[0];
        var lines = csvText.split('\\r\\n');
        if (lines.length !== 2) throw new Error('expected header + 1 filtered row, got ' + lines.length + ' lines');
        if (lines[1].indexOf('disk') === -1) throw new Error('filtered row missing from export: ' + lines[1]);
        if (csvText.indexOf('service') !== -1) throw new Error('hidden row leaked into export');

        console.log('ok');
        """
        result = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout


# ---------------------------------------------------------------------------
# Shared helpers for the 2.9.0 watchdog tests
# ---------------------------------------------------------------------------

def _isolate_watchdog_paths(monkeypatch, tmp_path):
    """Points every home-directory-derived path the watchdog touches at
    tmp_path, so these tests can never write into a real ~/.hermes."""
    import monitor.flapping as flapping_mod
    import monitor.incident_db as idb
    import monitor.watchdog as wd
    monkeypatch.setattr(wd, "INCIDENT_DIR", tmp_path)
    monkeypatch.setattr(wd, "HISTORY_LOG", tmp_path / "history.jsonl")
    monkeypatch.setattr(wd, "OPEN_INCIDENTS_FILE", tmp_path / "open_pagerduty_incidents.json")
    monkeypatch.setattr(wd, "PENDING_QUIET_FILE", tmp_path / "pending_quiet_notifications.json")
    monkeypatch.setattr(wd, "ESCALATION_FILE", tmp_path / "p0_escalations.json")
    monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
    monkeypatch.setattr(wd.maintenance, "MAINTENANCE_FILE", tmp_path / "maintenance.json")
    monkeypatch.setattr(wd.forecast, "DISK_HISTORY_FILE", tmp_path / "disk_history.json")
    monkeypatch.setattr(wd, "OPEN_SINCE_FILE", tmp_path / "open_since.json")
    monkeypatch.setattr(wd, "RECOVERIES_LOG", tmp_path / "recoveries.jsonl")
    monkeypatch.setattr(wd, "ACKS_FILE", tmp_path / "acks.json")
    monkeypatch.setattr(flapping_mod, "FREQUENCY_FILE", tmp_path / "incident_frequency.json")
    monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
    monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
    monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
    return wd


def _metrics_at(timestamp, cpu=99.0):
    return Metrics(timestamp=timestamp, cpu_percent=cpu, mem_percent=10, disk_percent=10, failed_services=[])


_NOT_FLAPPING = {"category": "cpu", "count": 1, "window_minutes": 60, "flap_threshold": 3, "is_flapping": False}
_STILL_FLAPPING = {"category": "cpu", "count": 5, "window_minutes": 60, "flap_threshold": 3, "is_flapping": True}

_P0_DIAGNOSIS = {
    "severity": "P0",
    "category": "cpu",
    "root_cause_hypothesis": "runaway process pinning every core",
    "recommended_actions": [],
    "report_markdown": "# Fake P0 report",
}
_P1_DIAGNOSIS = dict(_P0_DIAGNOSIS, severity="P1")


# ---------------------------------------------------------------------------
# watch_forever() now shares run_once()'s incident handling (2.9.0 fix)
# ---------------------------------------------------------------------------

class TestWatchForeverParity:
    """Before 2.9.0, quiet hours, the flapping notification throttle and
    the "still ongoing after quiet hours" notice only existed in
    run_once(). The systemd service runs watch_forever(), so those
    features silently did nothing for anyone using the installer."""

    def _run(self, wd, cfg, notifier, metrics_seq, flap_info=_NOT_FLAPPING, diagnosis=_P1_DIAGNOSIS):
        with patch.object(wd, "collect_metrics", side_effect=list(metrics_seq)), \
             patch.object(wd, "triage_with_claude", return_value=diagnosis), \
             patch("monitor.flapping.record_and_check", return_value=flap_info), \
             patch.object(wd.time, "sleep"), \
             patch.object(notifier, "send_alert") as mock_send_alert:
            wd.watch_forever(cfg, notifier, max_iterations=len(metrics_seq))
        return mock_send_alert

    def test_quiet_hours_suppress_notification_in_watch_mode(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1,
                             quiet_hours=[{"start": "02:00", "end": "04:00"}])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        mock_send = self._run(wd, cfg, notifier, [_metrics_at("2026-01-01T03:00:00+00:00")])
        mock_send.assert_not_called()
        assert list(tmp_path.glob("*-cpu.md")), "report must still be written"

    def test_outside_quiet_hours_notifies_in_watch_mode(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1,
                             quiet_hours=[{"start": "02:00", "end": "04:00"}])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        mock_send = self._run(wd, cfg, notifier, [_metrics_at("2026-01-01T10:00:00+00:00")])
        mock_send.assert_called_once()
        assert mock_send.call_args.kwargs["dedup_key"] == "hermes-ic-cpu"

    def test_flapping_throttle_applies_in_watch_mode(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        mock_send = self._run(wd, cfg, notifier, [_metrics_at("2026-01-01T10:00:00+00:00")],
                              flap_info=_STILL_FLAPPING)
        mock_send.assert_not_called()

    def test_still_ongoing_notice_after_quiet_hours_in_watch_mode(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1, cooldown_minutes=0,
                             quiet_hours=[{"start": "02:00", "end": "04:00"}])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        mock_send = self._run(wd, cfg, notifier, [
            _metrics_at("2026-01-01T03:00:00+00:00"),
            _metrics_at("2026-01-01T04:30:00+00:00"),
        ])
        mock_send.assert_called_once()
        assert "quiet hours" in mock_send.call_args.kwargs["detail"].lower()
        assert json.loads(wd.PENDING_QUIET_FILE.read_text()) == {}

    def test_flapping_report_in_watch_mode_includes_threshold_suggestion(self, tmp_path, monkeypatch):
        """watch_forever() used to call write_incident() without `cfg`, so
        flapping reports from the service never got a suggested threshold."""
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1, cpu_threshold=80)
        notifier = Notifier()
        self._run(wd, cfg, notifier, [_metrics_at("2026-01-01T10:00:00+00:00")], flap_info=_STILL_FLAPPING)
        report = next(tmp_path.glob("*-cpu.md")).read_text()
        assert "Suggested fix" in report

    def test_breach_below_consecutive_requirement_does_not_fire(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=3)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(wd, "triage_with_claude") as mock_triage:
            mock_send = self._run(wd, cfg, notifier, [
                _metrics_at("2026-01-01T10:00:00+00:00"),
                _metrics_at("2026-01-01T10:01:00+00:00"),
            ])
        mock_send.assert_not_called()
        mock_triage.assert_not_called()


# ---------------------------------------------------------------------------
# P0 escalation / re-notify
# ---------------------------------------------------------------------------

class TestP0Escalation:

    def _seed(self, wd, **overrides):
        entry = {
            "keys": ["cpu"], "category": "cpu",
            "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00",
            "reminders": 0, "report": "/tmp/r.md",
        }
        entry.update(overrides)
        wd._save_escalations({"hermes-ic-cpu": entry})

    def test_disabled_by_default_tracks_nothing(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert"):
            wd.run_once(WatchdogConfig(), notifier, quiet=True)
        assert not wd.ESCALATION_FILE.exists()

    def test_p0_is_tracked_when_enabled(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            wd.run_once(cfg, notifier, quiet=True)
        mock_send.assert_called_once()  # the normal page, no reminder yet
        state = json.loads(wd.ESCALATION_FILE.read_text())
        assert state["hermes-ic-cpu"]["keys"] == ["cpu"]
        assert state["hermes-ic-cpu"]["last_notified"] == "2026-01-01T10:00:00+00:00"
        assert state["hermes-ic-cpu"]["reminders"] == 0

    def test_non_p0_is_not_tracked(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert"):
            wd.run_once(WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True)
        assert not wd.ESCALATION_FILE.exists()

    def test_reminder_sent_once_interval_has_passed(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(
                _metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True,
            )
        assert len(sent) == 1
        kwargs = mock_send.call_args.kwargs
        assert kwargs["severity"] == "P0"
        assert kwargs["dedup_key"] == "hermes-ic-cpu"
        assert "reminder 1" in kwargs["title_text"]
        assert "20 min" in kwargs["detail"]
        state = json.loads(wd.ESCALATION_FILE.read_text())["hermes-ic-cpu"]
        assert state["reminders"] == 1
        assert state["last_notified"] == "2026-01-01T10:20:00+00:00"

    def test_no_reminder_before_interval(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(
                _metrics_at("2026-01-01T10:10:00+00:00"), {"cpu": True},
                WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True,
            )
        assert sent == []
        mock_send.assert_not_called()

    def test_reminder_cap_is_respected(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd, reminders=2)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(
                _metrics_at("2026-01-01T12:00:00+00:00"), {"cpu": True},
                WatchdogConfig(p0_renotify_minutes=15, p0_renotify_max=2), notifier, quiet=True,
            )
        assert sent == []
        mock_send.assert_not_called()

    def test_capped_reminder_title_shows_progress(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd, reminders=1)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(
                _metrics_at("2026-01-01T12:00:00+00:00"), {"cpu": True},
                WatchdogConfig(p0_renotify_minutes=15, p0_renotify_max=3), notifier, quiet=True,
            )
        assert "reminder 2/3" in mock_send.call_args.kwargs["title_text"]

    def test_recovery_stops_tracking(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(
                _metrics_at("2026-01-01T11:00:00+00:00", cpu=10.0), {"cpu": False},
                WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True,
            )
        mock_send.assert_not_called()
        assert json.loads(wd.ESCALATION_FILE.read_text()) == {}

    def test_recovered_poll_in_run_once_clears_tracking(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T11:00:00+00:00", cpu=10.0)), \
             patch.object(notifier, "resolve_pagerduty_event"):
            assert wd.run_once(WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True) is None
        assert json.loads(wd.ESCALATION_FILE.read_text()) == {}

    def test_quiet_hours_hold_reminders(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd, first_seen="2026-01-01T01:00:00+00:00", last_notified="2026-01-01T01:00:00+00:00")
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15, quiet_hours=[{"start": "02:00", "end": "04:00"}])
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T03:00:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        mock_send.assert_not_called()
        # still tracked, so a reminder goes out once the window closes
        assert "hermes-ic-cpu" in json.loads(wd.ESCALATION_FILE.read_text())
        with patch.object(notifier, "send_alert") as mock_send_after:
            wd.check_p0_escalations(_metrics_at("2026-01-01T04:05:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        mock_send_after.assert_called_once()

    def test_unconfigured_notifier_sends_nothing(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier()
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(
                _metrics_at("2026-01-01T12:00:00+00:00"), {"cpu": True},
                WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True,
            )
        assert sent == []
        mock_send.assert_not_called()

    def test_unparseable_timestamp_never_raises(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._seed(wd)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(
                _metrics_at("not-a-timestamp"), {"cpu": True},
                WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True,
            )
        assert sent == []
        mock_send.assert_not_called()

    def test_flapping_suppressed_p0_still_gets_reminder_in_run_once(self, tmp_path, monkeypatch):
        """A P0 whose repeat pages are throttled as flapping must not go
        silent forever - the reminder is what still reaches a human."""
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS), \
             patch.object(notifier, "send_alert") as mock_send:
            with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
                 patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING):
                wd.run_once(cfg, notifier, quiet=True)
            with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:20:00+00:00")), \
                 patch("monitor.flapping.record_and_check", return_value=_STILL_FLAPPING):
                wd.run_once(cfg, notifier, quiet=True)
        assert mock_send.call_count == 2
        assert "reminder 1" in mock_send.call_args_list[1].kwargs["title_text"]

    def test_normal_page_on_same_poll_prevents_duplicate_reminder(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            for ts in ("2026-01-01T10:00:00+00:00", "2026-01-01T10:20:00+00:00"):
                with patch.object(wd, "collect_metrics", return_value=_metrics_at(ts)):
                    wd.run_once(cfg, notifier, quiet=True)
        # two normal pages, zero reminders
        assert mock_send.call_count == 2
        assert all("reminder" not in c.kwargs["title_text"] for c in mock_send.call_args_list)

    def test_watch_forever_reminds_during_cooldown(self, tmp_path, monkeypatch):
        """In watch mode the cooldown stops a still-breaching P0 from
        re-firing; the reminder is what keeps it from going quiet."""
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(consecutive_breaches_required=1, cooldown_minutes=60, p0_renotify_minutes=15)
        seq = [_metrics_at("2026-01-01T10:00:00+00:00"), _metrics_at("2026-01-01T10:16:00+00:00")]
        with patch.object(wd, "collect_metrics", side_effect=seq), \
             patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS) as mock_triage, \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(wd.time, "sleep"), \
             patch.object(notifier, "send_alert") as mock_send:
            wd.watch_forever(cfg, notifier, max_iterations=2)
        assert mock_triage.call_count == 1  # reminder reuses the diagnosis
        assert mock_send.call_count == 2
        assert "reminder 1" in mock_send.call_args_list[1].kwargs["title_text"]

    def test_validate_config_rejects_negative_renotify(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("p0_renotify_minutes: -5\np0_renotify_max: two\n")
        errors, _ = validate_config(str(p))
        assert any("p0_renotify_minutes" in e for e in errors)
        assert any("p0_renotify_max" in e for e in errors)

    def test_validate_config_warns_when_renotify_shorter_than_poll(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("p0_renotify_minutes: 1\npoll_interval_seconds: 300\n")
        errors, warnings = validate_config(str(p))
        assert errors == []
        assert any("p0_renotify_minutes" in w for w in warnings)

    def test_validate_config_accepts_valid_renotify(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("p0_renotify_minutes: 30\np0_renotify_max: 3\n")
        errors, warnings = validate_config(str(p))
        assert errors == []
        assert not any("p0_renotify" in w for w in warnings)


# ---------------------------------------------------------------------------
# Microsoft Teams Adaptive Card format
# ---------------------------------------------------------------------------

class TestTeamsAdaptiveCard:

    URL = "https://example.logic.azure.com/workflows/abc"

    def _sent_payload(self, mock_urlopen):
        return json.loads(mock_urlopen.call_args[0][0].data.decode("utf-8"))

    def _ok(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp

    def test_default_format_is_messagecard(self, monkeypatch):
        monkeypatch.delenv("TEAMS_WEBHOOK_FORMAT", raising=False)
        assert Notifier(teams_webhook_url=self.URL).teams_webhook_format == "messagecard"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_adaptive_payload_shape(self, mock_urlopen):
        self._ok(mock_urlopen)
        notifier = Notifier(teams_webhook_url=self.URL, teams_webhook_format="adaptive")
        results = notifier.send("disk full on /var", title="P1 - disk", severity="P1")
        assert results[0].ok is True
        payload = self._sent_payload(mock_urlopen)
        assert payload["type"] == "message"
        attachment = payload["attachments"][0]
        assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
        card = attachment["content"]
        assert card["type"] == "AdaptiveCard"
        assert card["version"] == "1.4"
        assert card["body"][0]["text"] == "P1 - disk"
        assert card["body"][0]["color"] == "Attention"
        assert card["body"][1]["text"] == "disk full on /var"
        facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
        assert facts["Severity"] == "P1"
        assert "@type" not in payload

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_adaptive_color_by_severity_and_unset(self, mock_urlopen):
        self._ok(mock_urlopen)
        notifier = Notifier(teams_webhook_url=self.URL, teams_webhook_format="adaptive")
        expected = {"P0": "Attention", "P2": "Warning", "P3": "Accent", None: "Default"}
        for severity, color in expected.items():
            notifier.send("x", title="t", severity=severity)
            card = self._sent_payload(mock_urlopen)["attachments"][0]["content"]
            assert card["body"][0]["color"] == color
            facts = {f["title"] for f in card["body"][2]["facts"]}
            assert ("Severity" in facts) == (severity is not None)

    def test_format_from_env_is_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("TEAMS_WEBHOOK_FORMAT", "  Adaptive ")
        assert Notifier(teams_webhook_url=self.URL).teams_webhook_format == "adaptive"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_unknown_format_falls_back_to_messagecard(self, mock_urlopen, monkeypatch):
        self._ok(mock_urlopen)
        monkeypatch.setenv("TEAMS_WEBHOOK_FORMAT", "carrier-pigeon")
        notifier = Notifier(teams_webhook_url=self.URL)
        assert notifier.teams_webhook_format == "messagecard"
        notifier.send("x", title="t", severity="P0")
        assert self._sent_payload(mock_urlopen)["@type"] == "MessageCard"

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_adaptive_message_with_quotes_and_newlines_is_valid_json(self, mock_urlopen):
        self._ok(mock_urlopen)
        notifier = Notifier(teams_webhook_url=self.URL, teams_webhook_format="adaptive")
        message = 'line one\nline "two" with {braces}'
        notifier.send(message, title="t", severity="P2")
        card = self._sent_payload(mock_urlopen)["attachments"][0]["content"]
        assert card["body"][1]["text"] == message


# ---------------------------------------------------------------------------
# Version + new Prometheus metrics
# ---------------------------------------------------------------------------

class TestVersion:

    def _pyproject_version(self):
        import re as _re
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text()
        match = _re.search(r'^version\s*=\s*"([^"]+)"', text, _re.MULTILINE)
        assert match, "pyproject.toml has no version"
        return match.group(1)

    def test_package_version_matches_pyproject(self):
        from monitor import __version__
        assert __version__ == self._pyproject_version()

    def test_changelog_has_an_entry_for_current_version(self):
        from monitor import __version__
        changelog = (Path(__file__).parent.parent / "CHANGELOG.md").read_text()
        assert f"## [{__version__}]" in changelog

    def test_watchdog_cli_version_flag(self, capsys):
        import monitor.watchdog as wd
        from monitor import __version__
        with patch.object(sys, "argv", ["hermes-ic-watchdog", "--version"]):
            with pytest_raises_systemexit() as ctx:
                wd.main()
        assert ctx.code == 0
        assert __version__ in capsys.readouterr().out

    def test_incident_db_and_dashboard_cli_version_flag(self, capsys):
        import monitor.dashboard as dash
        import monitor.incident_db as idb
        from monitor import __version__
        for module in (idb, dash):
            with patch.object(sys, "argv", ["prog", "--version"]):
                with pytest_raises_systemexit() as ctx:
                    module.main()
            assert ctx.code == 0
            assert __version__ in capsys.readouterr().out


class TestPrometheusNewMetrics:

    def _populate(self, pe):
        metrics = Metrics(timestamp="t", cpu_percent=10.0, mem_percent=10.0, disk_percent=10.0, failed_services=[])
        pe.update_latest_metrics(metrics, {"cpu": False, "mem": False, "disk": False, "service": False})

    def test_incidents_total_counts_by_severity_with_zero_series(self):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        self._populate(pe)
        pe.record_incident("P1")
        pe.record_incident("P1")
        pe.record_incident("weird")
        text = pe.render_prometheus_text()
        assert "# TYPE hermes_watchdog_incidents_total counter" in text
        assert 'hermes_watchdog_incidents_total{severity="P1"} 2' in text
        assert 'hermes_watchdog_incidents_total{severity="P0"} 0' in text
        assert 'hermes_watchdog_incidents_total{severity="unknown"} 1' in text
        pe.reset_counters()

    def test_build_info_and_last_check(self):
        import time as _time

        from monitor import __version__
        from monitor import prometheus_exporter as pe
        before = _time.time()
        self._populate(pe)
        text = pe.render_prometheus_text()
        assert f'hermes_watchdog_build_info{{version="{__version__}"}} 1' in text
        line = next(x for x in text.splitlines() if x.startswith("hermes_watchdog_last_check_timestamp_seconds "))
        assert float(line.split()[1]) >= before - 1

    def test_open_p0_escalations_gauge(self):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        self._populate(pe)
        pe.set_open_p0_escalations(2)
        assert "hermes_watchdog_p0_escalations_open 2" in pe.render_prometheus_text()
        pe.set_open_p0_escalations(-3)
        assert "hermes_watchdog_p0_escalations_open 0" in pe.render_prometheus_text()
        pe.reset_counters()

    def test_run_once_increments_incident_counter(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING):
            wd.run_once(WatchdogConfig(), Notifier(), quiet=True, dry_run=True)
        assert 'hermes_watchdog_incidents_total{severity="P0"} 1' in pe.render_prometheus_text()
        pe.reset_counters()

    def test_every_metric_in_grafana_dashboard_is_exported(self):
        """The importable Grafana dashboard must never reference a metric
        name the exporter doesn't actually serve."""
        import re as _re

        from monitor import prometheus_exporter as pe
        metrics = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                          check_results=[{"name": "web", "type": "http", "ok": True, "latency_seconds": 0.1},
                                         {"name": "cert", "type": "tls", "ok": True, "latency_seconds": 0.1,
                                          "expires_in_days": 40.0}],
                          extra_disks=[{"path": "/var", "percent": 50.0, "threshold": 90.0}],
                          disk_forecasts={"/var": 30.0})
        pe.update_latest_metrics(metrics, metrics.breaches(WatchdogConfig()))
        exported = set(_re.findall(r"^(hermes_watchdog_\w+)", pe.render_prometheus_text(), _re.MULTILINE))
        dashboard = json.loads(
            (Path(__file__).parent.parent / "docs" / "assets" / "grafana-dashboard.json").read_text()
        )
        referenced = set()
        for panel in dashboard["panels"]:
            for target in panel.get("targets", []):
                referenced |= set(_re.findall(r"hermes_watchdog_\w+", target["expr"]))
        assert referenced, "dashboard references no metrics"
        assert referenced <= exported, f"not exported: {sorted(referenced - exported)}"
        for name in ("hermes_watchdog_flapping", "hermes_watchdog_in_quiet_hours",
                     "hermes_watchdog_incidents_total", "hermes_watchdog_p0_escalations_open",
                     "hermes_watchdog_last_check_timestamp_seconds", "hermes_watchdog_check_up",
                     "hermes_watchdog_check_latency_seconds", "hermes_watchdog_notifications_suppressed_total",
                     "hermes_watchdog_missing_processes_count", "hermes_watchdog_cert_expiry_days",
                     "hermes_watchdog_in_maintenance", "hermes_watchdog_disk_usage_percent",
                     "hermes_watchdog_disk_full_in_hours", "hermes_watchdog_recoveries_total"):
            assert name in referenced, f"{name} has no Grafana panel"


# ---------------------------------------------------------------------------
# Triage failure no longer crashes the watchdog (2.9.0)
# ---------------------------------------------------------------------------

class TestTriageFallback:

    def test_fallback_severity_and_category_mapping(self):
        from monitor.watchdog import fallback_diagnosis
        m = Metrics(timestamp="t", cpu_percent=99, mem_percent=95, disk_percent=10, failed_services=["nginx"])
        d = fallback_diagnosis(m, {"cpu": True, "mem": True, "disk": False, "service": True}, "boom")
        assert d["severity"] == "P1"
        assert d["category"] == "service"
        assert d["recommended_actions"] == []
        assert d["triage_fallback"] is True
        assert "boom" in d["root_cause_hypothesis"]

        d2 = fallback_diagnosis(m, {"cpu": False, "mem": True, "disk": False, "service": False}, "x")
        assert (d2["severity"], d2["category"]) == ("P2", "memory")

    def test_run_once_without_api_key_still_records_and_notifies(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            report = wd.run_once(WatchdogConfig(), notifier, quiet=True)
        assert report is not None and "rule-based fallback" in report.read_text()
        mock_send.assert_called_once()
        assert "triage unavailable" in mock_send.call_args.kwargs["detail"]
        assert mock_send.call_args.kwargs["severity"] == "P2"

    def test_fallback_never_auto_remediates(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(auto_remediate=True, remediation_allowlist={
            "restart_services": ["nginx"], "clean_log_dirs": [str(tmp_path)], "max_log_age_days": 0,
        })
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", side_effect=RuntimeError("API down")), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(wd.subprocess, "run") as mock_run:
            report = wd.run_once(cfg, Notifier(), quiet=True)
        mock_run.assert_not_called()
        assert "None (observe-only mode" in report.read_text()

    def test_watch_forever_survives_triage_exceptions(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(consecutive_breaches_required=1, cooldown_minutes=0)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        seq = [_metrics_at("2026-01-01T10:00:00+00:00"), _metrics_at("2026-01-01T10:01:00+00:00")]
        with patch.object(wd, "collect_metrics", side_effect=seq), \
             patch.object(wd, "triage_with_claude", side_effect=ConnectionError("network unreachable")), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(wd.time, "sleep"), \
             patch.object(notifier, "send_alert") as mock_send:
            wd.watch_forever(cfg, notifier, max_iterations=2)
        assert mock_send.call_count == 2
        assert "ConnectionError" in mock_send.call_args.kwargs["detail"]

    def test_successful_triage_is_used_unchanged(self):
        import monitor.watchdog as wd
        with patch.object(wd, "triage_with_claude", return_value=_P0_DIAGNOSIS):
            d = wd.safe_triage(_metrics_at("t"), {"cpu": True}, WatchdogConfig())
        assert d is _P0_DIAGNOSIS


class TestMetricsHostFlag:

    def test_metrics_host_is_passed_to_server(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(sys, "argv", [
            "hermes-ic-watchdog", "--once", "--no-notify",
            "--metrics-port", "9999", "--metrics-host", "0.0.0.0",
        ])
        with patch.object(wd, "start_metrics_server") as mock_start, \
             patch.object(wd, "run_once", return_value=None):
            wd.main()
        mock_start.assert_called_once_with(9999, host="0.0.0.0")

    def test_metrics_host_defaults_to_localhost(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(sys, "argv", ["hermes-ic-watchdog", "--once", "--no-notify", "--metrics-port", "9999"])
        with patch.object(wd, "start_metrics_server") as mock_start, \
             patch.object(wd, "run_once", return_value=None):
            wd.main()
        mock_start.assert_called_once_with(9999, host="127.0.0.1")


class TestExampleConfig:

    def test_print_example_config(self, capsys, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(sys, "argv", ["hermes-ic-watchdog", "--print-example-config"])
        wd.main()
        out = capsys.readouterr().out
        assert "remediation_allowlist" in out
        assert "p0_renotify_minutes" in out

    def test_example_config_has_no_errors(self):
        import monitor.watchdog as wd
        errors, _ = validate_config(str(wd.example_config_path()))
        assert errors == []

    def test_example_config_is_declared_as_package_data(self):
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text()
        assert "watchdog_config.example.yaml" in text


# ---------------------------------------------------------------------------
# 2.10.0: notification routing
# ---------------------------------------------------------------------------

class TestNotificationRouting:

    def _ok(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

    def _hosts(self, mock_urlopen):
        return [c[0][0].full_url.split("/")[2] for c in mock_urlopen.call_args_list]

    def _all_channels(self):
        return Notifier(
            discord_webhook_url="https://discord.com/api/webhooks/x/y",
            slack_webhook_url="https://hooks.slack.com/services/x",
            teams_webhook_url="https://outlook.office.com/webhook/x",
            pagerduty_routing_key="R0UTING-KEY",
            generic_webhook_url="https://generic.example.com/hook",
            max_retries=0,
        )

    def test_configured_channels(self):
        assert self._all_channels().configured_channels == ["discord", "slack", "teams", "pagerduty", "generic"]
        assert Notifier(slack_webhook_url="https://hooks.slack.com/x").configured_channels == ["slack"]

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_alert_without_channels_reaches_everything(self, mock_urlopen):
        self._ok(mock_urlopen)
        self._all_channels().send_alert("P1", "disk", "full")
        assert sorted(self._hosts(mock_urlopen)) == sorted([
            "discord.com", "hooks.slack.com", "outlook.office.com",
            "generic.example.com", "events.pagerduty.com",
        ])

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_alert_restricted_to_channels(self, mock_urlopen):
        self._ok(mock_urlopen)
        self._all_channels().send_alert("P1", "disk", "full", channels=["slack", "pagerduty"])
        assert sorted(self._hosts(mock_urlopen)) == ["events.pagerduty.com", "hooks.slack.com"]

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_empty_channel_list_sends_nothing(self, mock_urlopen):
        assert self._all_channels().send_alert("P1", "disk", "full", channels=[]) == []
        mock_urlopen.assert_not_called()

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_send_digest_never_pages_pagerduty(self, mock_urlopen):
        self._ok(mock_urlopen)
        self._all_channels().send_digest("summary", days=7)
        hosts = self._hosts(mock_urlopen)
        assert "events.pagerduty.com" not in hosts
        assert "hooks.slack.com" in hosts
        payload = json.loads(mock_urlopen.call_args_list[0][0][0].data.decode())
        assert "last 7 day" in json.dumps(payload)

    def test_route_first_match_wins(self):
        from monitor.watchdog import route_channels
        cfg = WatchdogConfig(notification_routing=[
            {"severities": ["P0"], "channels": ["pagerduty", "teams"]},
            {"categories": ["disk"], "channels": ["slack"]},
        ])
        assert route_channels(cfg, "P0", "disk") == ["pagerduty", "teams"]
        assert route_channels(cfg, "P2", "disk") == ["slack"]
        assert route_channels(cfg, "P2", "cpu") is None  # no match -> every channel

    def test_route_category_alias_and_case(self):
        from monitor.watchdog import route_channels
        cfg = WatchdogConfig(notification_routing=[{"categories": ["MEM"], "channels": ["slack"]}])
        assert route_channels(cfg, "P1", "memory") == ["slack"]

    def test_route_skips_malformed_rules(self):
        from monitor.watchdog import route_channels
        cfg = WatchdogConfig(notification_routing=[
            "not a rule", {"severities": ["P1"]}, {"channels": ["discord", "carrier-pigeon"]},
        ])
        assert route_channels(cfg, "P1", "cpu") == ["discord"]

    def test_no_routing_means_everything(self):
        from monitor.watchdog import route_channels
        assert route_channels(WatchdogConfig(), "P0", "cpu") is None

    def test_run_once_applies_routing(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(notification_routing=[{"categories": ["cpu"], "channels": ["slack"]}])
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            wd.run_once(cfg, notifier, quiet=True)
        assert mock_send.call_args.kwargs["channels"] == ["slack"]

    def test_routing_to_no_channels_suppresses_and_still_reports(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(notification_routing=[{"severities": ["P1"], "channels": []}])
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            report = wd.run_once(cfg, notifier, quiet=True)
        mock_send.assert_not_called()
        assert report is not None and report.exists()

    def test_p0_reminders_follow_routing(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        cfg = WatchdogConfig(p0_renotify_minutes=15,
                             notification_routing=[{"severities": ["P0"], "channels": ["pagerduty"]}])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        assert mock_send.call_args.kwargs["channels"] == ["pagerduty"]

    def test_p0_reminders_routed_nowhere_are_not_counted(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        cfg = WatchdogConfig(p0_renotify_minutes=15, notification_routing=[{"channels": []}])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        assert sent == []
        mock_send.assert_not_called()
        assert json.loads(wd.ESCALATION_FILE.read_text())["hermes-ic-cpu"]["reminders"] == 0

    def _validate(self, tmp_path, text):
        p = tmp_path / "cfg.yaml"
        p.write_text(text)
        return validate_config(str(p))

    def test_validate_routing_ok(self, tmp_path):
        errors, warnings = self._validate(tmp_path, (
            "notification_routing:\n"
            "  - severities: [P0]\n    channels: [pagerduty, teams]\n"
            "  - categories: [disk, mem]\n    channels: [slack]\n"
        ))
        assert errors == []
        assert not any("notification_routing" in w for w in warnings)

    def test_validate_routing_errors(self, tmp_path):
        errors, _ = self._validate(tmp_path, (
            "notification_routing:\n"
            "  - severities: [P9]\n    channels: [slack]\n"
            "  - channels: [fax]\n"
            "  - severities: [P1]\n"
            "  - just a string\n"
        ))
        joined = "\n".join(errors)
        assert "notification_routing[0].severities" in joined
        assert "unknown channel" in joined and "fax" in joined
        assert "notification_routing[2].channels" in joined
        assert "notification_routing[3]" in joined

    def test_validate_routing_warnings(self, tmp_path):
        _, warnings = self._validate(tmp_path, (
            "notification_routing:\n"
            "  - channels: [slack]\n"
            "  - severities: [P0]\n    channels: []\n    severity: [P1]\n"
            "  - categories: [kubernetes]\n    channels: [slack]\n"
        ))
        joined = "\n".join(warnings)
        assert "can never match" in joined
        assert "no channels" in joined
        assert "unknown key 'severity'" in joined
        assert "kubernetes" in joined

    def test_validate_routing_not_a_list(self, tmp_path):
        errors, _ = self._validate(tmp_path, "notification_routing: {channels: [slack]}\n")
        assert any("'notification_routing' must be a list" in e for e in errors)


# ---------------------------------------------------------------------------
# 2.10.0: dead-man's switch heartbeat
# ---------------------------------------------------------------------------

class TestHeartbeat:

    def _reset(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "_last_heartbeat_at", 0.0)
        monkeypatch.delenv("HERMES_HEARTBEAT_URL", raising=False)
        return wd

    def _ok(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_disabled_by_default(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        assert wd.send_heartbeat(WatchdogConfig(), quiet=True) is False
        mock_urlopen.assert_not_called()

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_sends_get_with_user_agent(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        self._ok(mock_urlopen)
        cfg = WatchdogConfig(heartbeat_url="https://hc-ping.com/abc")
        assert wd.send_heartbeat(cfg, quiet=True) is True
        req = mock_urlopen.call_args[0][0]
        assert req.full_url == "https://hc-ping.com/abc"
        assert req.get_method() == "GET"
        assert req.data is None
        assert "hermes-incident-commander/" in req.get_header("User-agent")

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_rate_limited_by_interval(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        self._ok(mock_urlopen)
        cfg = WatchdogConfig(heartbeat_url="https://hc-ping.com/abc", heartbeat_interval_seconds=300)
        assert wd.send_heartbeat(cfg, quiet=True) is True
        assert wd.send_heartbeat(cfg, quiet=True) is False
        assert mock_urlopen.call_count == 1
        assert wd.send_heartbeat(cfg, force=True, quiet=True) is True
        assert mock_urlopen.call_count == 2

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_interval_zero_pings_every_time(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        self._ok(mock_urlopen)
        cfg = WatchdogConfig(heartbeat_url="https://hc-ping.com/abc", heartbeat_interval_seconds=0)
        for _ in range(3):
            wd.send_heartbeat(cfg, quiet=True)
        assert mock_urlopen.call_count == 3

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_env_var_fallback(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        self._ok(mock_urlopen)
        monkeypatch.setenv("HERMES_HEARTBEAT_URL", "https://push.example.com/api/push/xyz")
        assert wd.send_heartbeat(WatchdogConfig(), quiet=True) is True
        assert mock_urlopen.call_args[0][0].full_url == "https://push.example.com/api/push/xyz"

    @patch("monitor.watchdog.urllib.request.urlopen")
    def test_failure_never_raises(self, mock_urlopen, monkeypatch):
        wd = self._reset(monkeypatch)
        mock_urlopen.side_effect = urllib.error.URLError("unreachable")
        assert wd.send_heartbeat(WatchdogConfig(heartbeat_url="https://hc-ping.com/abc"), quiet=True) is False

    def test_non_http_url_is_ignored(self, monkeypatch):
        wd = self._reset(monkeypatch)
        with patch("monitor.watchdog.urllib.request.urlopen") as mock_urlopen:
            assert wd.send_heartbeat(WatchdogConfig(heartbeat_url="file:///etc/passwd"), quiet=True) is False
        mock_urlopen.assert_not_called()

    def test_run_once_pings_after_clean_and_breach_polls_but_not_dry_run(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(heartbeat_url="https://hc-ping.com/abc")
        with patch.object(wd, "send_heartbeat") as mock_hb, \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING):
            with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00", cpu=5)):
                wd.run_once(cfg, Notifier(), quiet=True)
            with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:01:00+00:00")):
                wd.run_once(cfg, Notifier(), quiet=True)
                wd.run_once(cfg, Notifier(), quiet=True, dry_run=True)
        assert mock_hb.call_count == 2

    def test_watch_forever_pings_every_poll(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        seq = [_metrics_at("2026-01-01T10:00:00+00:00", cpu=5), _metrics_at("2026-01-01T10:01:00+00:00", cpu=5)]
        with patch.object(wd, "collect_metrics", side_effect=seq), \
             patch.object(wd.time, "sleep"), \
             patch.object(wd, "send_heartbeat") as mock_hb:
            wd.watch_forever(WatchdogConfig(), Notifier(), max_iterations=2)
        assert mock_hb.call_count == 2

    def test_validate_heartbeat(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("heartbeat_url: ftp://nope\nheartbeat_interval_seconds: -1\n")
        errors, _ = validate_config(str(p))
        assert any("heartbeat_url" in e for e in errors)
        assert any("heartbeat_interval_seconds" in e for e in errors)
        p.write_text("heartbeat_url: https://hc-ping.com/abc\nheartbeat_interval_seconds: 60\n")
        assert validate_config(str(p))[0] == []


# ---------------------------------------------------------------------------
# 2.10.0: cgroup (container) metrics
# ---------------------------------------------------------------------------

class TestCgroupMetrics:

    def _v2(self, root, usage_usec=1_000_000, cpu_max="50000 100000", current=200 * 2**20,
            mem_max=str(256 * 2**20), inactive=50 * 2**20):
        root.mkdir(parents=True, exist_ok=True)
        (root / "cpu.stat").write_text(f"usage_usec {usage_usec}\nuser_usec 1\nsystem_usec 1\n")
        (root / "cpu.max").write_text(cpu_max + "\n")
        (root / "memory.current").write_text(f"{current}\n")
        (root / "memory.max").write_text(mem_max + "\n")
        (root / "memory.stat").write_text(f"anon 1\nfile 2\ninactive_file {inactive}\n")
        return root

    def _v1(self, root, usage_ns=1_000_000_000, quota=50000, period=100000,
            usage=200 * 2**20, limit=256 * 2**20, inactive=50 * 2**20, combined=False):
        cpu_dir = root / ("cpu,cpuacct" if combined else "cpu")
        acct_dir = cpu_dir if combined else root / "cpuacct"
        for d in (cpu_dir, acct_dir, root / "memory"):
            d.mkdir(parents=True, exist_ok=True)
        (cpu_dir / "cpu.cfs_quota_us").write_text(f"{quota}\n")
        (cpu_dir / "cpu.cfs_period_us").write_text(f"{period}\n")
        (acct_dir / "cpuacct.usage").write_text(f"{usage_ns}\n")
        (root / "memory" / "memory.usage_in_bytes").write_text(f"{usage}\n")
        (root / "memory" / "memory.limit_in_bytes").write_text(f"{limit}\n")
        (root / "memory" / "memory.stat").write_text(f"cache 1\ntotal_inactive_file {inactive}\n")
        return root

    def _fake_clock(self, on_sleep):
        clock = {"t": 100.0}

        def sleep(seconds):
            on_sleep()
            clock["t"] += seconds

        return sleep, (lambda: clock["t"])

    def test_version_detection(self, tmp_path):
        from monitor.watchdog import cgroup_version
        assert cgroup_version(self._v2(tmp_path / "v2")) == 2
        assert cgroup_version(self._v1(tmp_path / "v1")) == 1
        assert cgroup_version(tmp_path / "missing") is None

    def test_v2_cpu_percent_against_quota(self, tmp_path):
        from monitor.watchdog import read_cgroup_cpu_percent
        root = self._v2(tmp_path)
        # 0.25 CPU-seconds used in 1s against a 0.5 CPU quota = 50%
        sleep, mono = self._fake_clock(lambda: self._v2(root, usage_usec=1_250_000))
        assert read_cgroup_cpu_percent(root, _sleep=sleep, _monotonic=mono) == 50.0

    def test_v2_cpu_unlimited_uses_all_cpus(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd.os, "cpu_count", lambda: 4)
        root = self._v2(tmp_path, cpu_max="max 100000")
        sleep, mono = self._fake_clock(lambda: self._v2(root, cpu_max="max 100000", usage_usec=2_000_000))
        assert wd.read_cgroup_cpu_percent(root, _sleep=sleep, _monotonic=mono) == 25.0

    def test_cpu_percent_is_clamped(self, tmp_path):
        from monitor.watchdog import read_cgroup_cpu_percent
        root = self._v2(tmp_path)
        sleep, mono = self._fake_clock(lambda: self._v2(root, usage_usec=9_000_000))
        assert read_cgroup_cpu_percent(root, _sleep=sleep, _monotonic=mono) == 100.0

    def test_v2_memory_excludes_inactive_file(self, tmp_path):
        from monitor.watchdog import read_cgroup_mem_percent
        # (200 - 50) MiB of 256 MiB
        assert read_cgroup_mem_percent(self._v2(tmp_path)) == round(150 / 256 * 100, 1)

    def test_v2_memory_unlimited_uses_host_total(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "_host_memory_total", lambda: 1024 * 2**20)
        assert wd.read_cgroup_mem_percent(self._v2(tmp_path, mem_max="max")) == round(150 / 1024 * 100, 1)

    def test_v1_cpu_and_memory(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "_host_memory_total", lambda: 8 * 2**30)
        root = self._v1(tmp_path)
        sleep, mono = self._fake_clock(lambda: self._v1(root, usage_ns=1_500_000_000))
        assert wd.read_cgroup_cpu_percent(root, _sleep=sleep, _monotonic=mono) == 100.0
        assert wd.read_cgroup_mem_percent(root) == round(150 / 256 * 100, 1)

    def test_v1_combined_cpu_cpuacct_mount_and_unlimited(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd.os, "cpu_count", lambda: 2)
        monkeypatch.setattr(wd, "_host_memory_total", lambda: 1024 * 2**20)
        # quota -1 = unlimited; v1's "unlimited" memory sentinel is a huge number
        root = self._v1(tmp_path, quota=-1, limit=9223372036854771712, combined=True)
        sleep, mono = self._fake_clock(
            lambda: self._v1(root, quota=-1, limit=9223372036854771712, combined=True, usage_ns=2_000_000_000)
        )
        assert wd.read_cgroup_cpu_percent(root, _sleep=sleep, _monotonic=mono) == 50.0
        assert wd.read_cgroup_mem_percent(root) == round(150 / 1024 * 100, 1)

    def test_collect_metrics_uses_cgroup_source(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "read_cgroup_cpu_percent", lambda root: 42.0)
        monkeypatch.setattr(wd, "read_cgroup_mem_percent", lambda root: 77.0)
        m = wd.collect_metrics(WatchdogConfig(metrics_source="cgroup", cgroup_root=str(tmp_path)))
        assert (m.cpu_percent, m.mem_percent) == (42.0, 77.0)

    def test_collect_metrics_falls_back_to_host(self, tmp_path, monkeypatch, capsys):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd, "_cgroup_fallback_warned", False)
        with patch.object(wd.psutil, "cpu_percent", return_value=12.0):
            m = wd.collect_metrics(WatchdogConfig(metrics_source="cgroup", cgroup_root=str(tmp_path / "none")))
        assert m.cpu_percent == 12.0
        assert "using host-wide metrics" in capsys.readouterr().out

    def test_validate_metrics_source(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("metrics_source: kubernetes\n")
        assert any("metrics_source" in e for e in validate_config(str(p))[0])
        p.write_text(f"metrics_source: cgroup\ncgroup_root: {tmp_path / 'nothing'}\n")
        errors, warnings = validate_config(str(p))
        assert errors == []
        assert any("fall back to host-wide" in w for w in warnings)

    def test_cli_flags_override_config(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(sys, "argv", [
            "hermes-ic-watchdog", "--once", "--no-notify",
            "--metrics-source", "cgroup", "--heartbeat-url", "https://hc-ping.com/x",
        ])
        with patch.object(wd, "run_once", return_value=None) as mock_run:
            wd.main()
        cfg = mock_run.call_args[0][0]
        assert cfg.metrics_source == "cgroup"
        assert cfg.heartbeat_url == "https://hc-ping.com/x"


# ---------------------------------------------------------------------------
# 2.10.0: incident digest
# ---------------------------------------------------------------------------

_DIGEST_NOW = datetime(2026, 3, 9, 12, 0, tzinfo=timezone.utc)


class TestIncidentDigest:

    def _seed(self, tmp_path, monkeypatch, records):
        import monitor.incident_db as idb
        history = tmp_path / "history.jsonl"
        history.write_text("\n".join(json.dumps(r) for r in records) + ("\n" if records else ""))
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", history)
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        conn = idb.get_connection()
        idb.sync(conn)
        return idb, conn

    def _rec(self, hours_ago, severity, category, n, remediated=False, cause=None):
        return {
            "timestamp": (_DIGEST_NOW - timedelta(hours=hours_ago)).isoformat(),
            "severity": severity, "category": category,
            "root_cause": cause or f"cause {n}", "auto_remediated": remediated, "report_file": f"r{n}.md",
        }

    def _standard(self):
        return [
            self._rec(1, "P1", "disk", 1, remediated=True),
            self._rec(2, "P2", "disk", 2),
            self._rec(27, "P2", "disk", 3, remediated=True),
            self._rec(49, "P0", "service", 4),
            self._rec(24 * 9, "P3", "cpu", 5),         # previous window
            self._rec(24 * 40, "P3", "cpu", 6),        # outside both windows
        ]

    def test_window_totals_and_change(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        d = idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)
        assert d["total"] == 4
        assert d["previous_total"] == 1
        assert d["change"] == 3
        assert d["auto_remediated"] == 2

    def test_breakdowns_are_sorted(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        d = idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)
        assert list(d["by_severity"]) == ["P0", "P1", "P2"]
        assert list(d["by_category"].items()) == [("disk", 3), ("service", 1)]
        assert d["recurring_categories"] == ["disk"]

    def test_busiest_hour_tie_prefers_earliest_hour(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, [
            self._rec(1, "P2", "cpu", 1), self._rec(25, "P2", "cpu", 2),   # 11:00 x2
            self._rec(3, "P2", "cpu", 3), self._rec(27, "P2", "cpu", 4),   # 09:00 x2
        ])
        assert idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)["busiest_hour"] == {"hour_utc": 9, "count": 2}

    def test_busiest_hour_and_recent_order(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        d = idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)
        assert d["busiest_hour"] == {"hour_utc": 11, "count": 2}  # 1h ago and 49h ago are both 11:00
        assert [r["report_file"] for r in d["recent"]] == ["r1.md", "r2.md", "r3.md", "r4.md"]

    def test_recent_is_capped_at_five(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, [self._rec(h, "P2", "cpu", h) for h in range(1, 9)])
        assert len(idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)["recent"]) == 5

    def test_custom_window(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        d = idb.compute_digest(1, conn=conn, now=_DIGEST_NOW)
        assert d["total"] == 2          # 1h and 2h ago
        assert d["previous_total"] == 1  # 27h ago

    def test_format_text(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        text = idb.format_digest(idb.compute_digest(7, conn=conn, now=_DIGEST_NOW))
        assert "4 incident(s) in the last 7 day(s) (up 3 vs the previous 7 day(s): 1)" in text
        assert "By severity: P0: 1, P1: 1, P2: 2" in text
        assert "Keeps coming back (3+ times): disk" in text
        assert "Busiest hour: 11:00 UTC" in text
        assert not text.startswith("#")

    def test_format_markdown_and_json(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        d = idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)
        md = idb.format_digest(d, fmt="markdown")
        assert md.startswith("# Incident digest - last 7 day(s)")
        assert "## Most recent" in md
        assert json.loads(idb.format_digest(d, fmt="json"))["total"] == 4

    def test_long_root_cause_is_truncated(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, [self._rec(1, "P1", "cpu", 1, cause="x" * 400)])
        text = idb.format_digest(idb.compute_digest(7, conn=conn, now=_DIGEST_NOW))
        assert "x" * 117 + "..." in text
        assert "x" * 121 not in text

    def test_empty_window(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, [self._rec(24 * 9, "P3", "cpu", 1)])
        text = idb.format_digest(idb.compute_digest(7, conn=conn, now=_DIGEST_NOW))
        assert text == "No incidents in the last 7 day(s) (down from 1 the 7 day(s) before)."
        (tmp_path / "empty").mkdir()
        idb2, conn2 = self._seed(tmp_path / "empty", monkeypatch, [])
        assert idb2.format_digest(idb2.compute_digest(7, conn=conn2, now=_DIGEST_NOW)) == \
            "No incidents in the last 7 day(s)."

    def test_unparseable_timestamps_are_ignored(self, tmp_path, monkeypatch):
        bad = self._rec(1, "P1", "cpu", 1)
        bad["timestamp"] = "yesterday-ish"
        idb, conn = self._seed(tmp_path, monkeypatch, [bad, self._rec(2, "P2", "cpu", 2)])
        assert idb.compute_digest(7, conn=conn, now=_DIGEST_NOW)["total"] == 1

    def _cli(self, idb, monkeypatch, *args):
        monkeypatch.setattr(sys, "argv", ["hermes-ic-search", *args])
        idb.main()

    def test_cli_digest_syncs_first(self, tmp_path, monkeypatch, capsys):
        import monitor.incident_db as idb
        history = tmp_path / "history.jsonl"
        history.write_text(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(), "severity": "P1", "category": "disk",
            "root_cause": "fresh one", "auto_remediated": False, "report_file": "f.md",
        }) + "\n")
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", history)
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        self._cli(idb, monkeypatch, "--digest")  # no explicit --sync
        assert "1 incident(s) in the last 7 day(s)" in capsys.readouterr().out

    def test_cli_digest_send(self, tmp_path, monkeypatch, capsys):
        from monitor.notifier import NotifyResult
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        conn.close()
        monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/x")
        with patch("monitor.notifier.Notifier.send_digest",
                   return_value=[NotifyResult("hooks.slack.com", True, "HTTP 200")]) as mock_digest:
            # the seeded data is relative to a fixed _DIGEST_NOW, so use a window wide
            # enough to always include it regardless of today's date
            self._cli(idb, monkeypatch, "--digest", "--days", "36500", "--send")
        assert mock_digest.call_args.kwargs["days"] == 36500
        assert "6 incident(s) in the last 36500 day(s)" in mock_digest.call_args.args[0]
        assert "[OK] hooks.slack.com" in capsys.readouterr().err

    def test_cli_digest_send_failure_exits_nonzero(self, tmp_path, monkeypatch):
        from monitor.notifier import NotifyResult
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        conn.close()
        monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/x")
        with patch("monitor.notifier.Notifier.send_digest",
                   return_value=[NotifyResult("hooks.slack.com", False, "HTTP 500")]):
            with pytest_raises_systemexit() as ctx:
                self._cli(idb, monkeypatch, "--digest", "--send")
        assert ctx.code == 1

    def test_cli_digest_send_without_channels(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        conn.close()
        for var in ("DISCORD_WEBHOOK_URL", "SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL",
                    "PAGERDUTY_ROUTING_KEY", "GENERIC_WEBHOOK_URL"):
            monkeypatch.delenv(var, raising=False)
        with pytest_raises_systemexit() as ctx:
            self._cli(idb, monkeypatch, "--digest", "--send")
        assert ctx.code == 1
        assert "needs at least one notification channel" in capsys.readouterr().err

    def test_cli_digest_send_pagerduty_only_fails_clearly(self, tmp_path, monkeypatch, capsys):
        idb, conn = self._seed(tmp_path, monkeypatch, self._standard())
        conn.close()
        for var in ("DISCORD_WEBHOOK_URL", "SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL", "GENERIC_WEBHOOK_URL"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "R0UTING-KEY")
        with patch("monitor.notifier.urllib.request.urlopen") as mock_urlopen:
            with pytest_raises_systemexit() as ctx:
                self._cli(idb, monkeypatch, "--digest", "--send")
        assert ctx.code == 1
        mock_urlopen.assert_not_called()
        assert "no non-PagerDuty channel" in capsys.readouterr().err

    def test_cli_argument_errors(self, tmp_path, monkeypatch):
        idb, conn = self._seed(tmp_path, monkeypatch, [])
        conn.close()
        for args in (["--stats", "--send"], ["--digest", "--days", "0"],
                     ["--stats", "--format", "markdown"], ["--digest", "--format", "csv"]):
            with pytest_raises_systemexit() as ctx:
                self._cli(idb, monkeypatch, *args)
            assert ctx.code == 2, args


# ---------------------------------------------------------------------------
# 2.10.0: hermes-ic umbrella command
# ---------------------------------------------------------------------------

class TestUmbrellaCLI:

    def test_help_and_no_args(self, capsys):
        from monitor.cli import main
        assert main([]) == 0
        assert "commands:" in capsys.readouterr().out
        assert main(["--help"]) == 0

    def test_version(self, capsys):
        from monitor import __version__
        from monitor.cli import main
        assert main(["version"]) == 0
        assert main(["--version"]) == 0
        assert capsys.readouterr().out.count(f"hermes-ic {__version__}") == 2

    def test_unknown_command(self, capsys):
        from monitor.cli import main
        assert main(["frobnicate"]) == 2
        assert "unknown command 'frobnicate'" in capsys.readouterr().err

    def test_watch_forwards_arguments(self):
        from monitor.cli import main
        seen = {}
        with patch("monitor.watchdog.main", side_effect=lambda: seen.setdefault("argv", list(sys.argv))):
            assert main(["watch", "--once", "--cpu-threshold", "80"]) == 0
        assert seen["argv"] == ["hermes-ic watch", "--once", "--cpu-threshold", "80"]

    def test_digest_prepends_flag(self):
        from monitor.cli import main
        seen = {}
        with patch("monitor.incident_db.main", side_effect=lambda: seen.setdefault("argv", list(sys.argv))):
            main(["digest", "--days", "3"])
        assert seen["argv"] == ["hermes-ic digest", "--digest", "--days", "3"]

    def test_db_and_dashboard_and_notify_test_dispatch(self):
        from monitor.cli import main
        with patch("monitor.incident_db.main") as db_main, \
             patch("monitor.dashboard.main") as dash_main, \
             patch("monitor.notifier.test_notify") as notify:
            main(["db", "--stats"])
            main(["dashboard", "--output", "/tmp/x.html"])
            main(["notify-test"])
        db_main.assert_called_once()
        dash_main.assert_called_once()
        notify.assert_called_once()

    def test_exit_codes_propagate_and_argv_is_restored(self):
        from monitor.cli import main
        before = list(sys.argv)
        assert main(["watch", "--version"]) == 0
        assert main(["db", "--days", "0", "--digest"]) == 2
        assert sys.argv == before

    def test_entry_point_declared(self):
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text()
        assert 'hermes-ic = "monitor.cli:entry_point"' in text


# ---------------------------------------------------------------------------
# 2.11.0: HTTP / TCP / process checks
# ---------------------------------------------------------------------------

class _CheckServer:
    """A real local HTTP server for check tests (127.0.0.1, ephemeral port)."""

    def __enter__(self):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/ok":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"status: healthy")
                elif self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                elif self.path == "/ua":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(self.headers.get("User-Agent", "").encode())
                else:
                    self.send_response(503)
                    self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _closed_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestEndpointChecks:

    def test_http_ok_and_contains(self, monkeypatch):
        from monitor import checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        with _CheckServer() as srv:
            ok = checks.run_http_check({"name": "web", "url": srv.base + "/ok", "contains": "healthy"})
            missing = checks.run_http_check({"url": srv.base + "/ok", "contains": "degraded"})
        assert ok["ok"] is True and ok["detail"] == "HTTP 200" and ok["latency_seconds"] >= 0
        assert missing["ok"] is False and "does not contain" in missing["detail"]
        assert missing["name"] == srv.base + "/ok"  # name defaults to the URL

    def test_http_status_expectations(self, monkeypatch):
        from monitor import checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        with _CheckServer() as srv:
            down = checks.run_http_check({"url": srv.base + "/down"})
            expected = checks.run_http_check({"url": srv.base + "/down", "expect_status": 503})
            listed = checks.run_http_check({"url": srv.base + "/down", "expect_status": [500, 503]})
        assert down["ok"] is False and down["detail"] == "HTTP 503 (expected 2xx/3xx)"
        assert expected["ok"] is True
        assert listed["ok"] is True

    def test_http_redirects(self, monkeypatch):
        from monitor import checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        with _CheckServer() as srv:
            followed = checks.run_http_check({"url": srv.base + "/redir"})
            raw = checks.run_http_check({"url": srv.base + "/redir", "follow_redirects": False})
            raw_expected = checks.run_http_check(
                {"url": srv.base + "/redir", "follow_redirects": False, "expect_status": 302}
            )
        assert followed["ok"] is True and followed["detail"] == "HTTP 200"
        assert raw["ok"] is True and raw["detail"] == "HTTP 302"  # 3xx is fine by default
        assert raw_expected["ok"] is True

    def test_http_sends_identifying_user_agent(self, monkeypatch):
        from monitor import __version__, checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        with _CheckServer() as srv:
            r = checks.run_http_check({"url": srv.base + "/ua", "contains": f"hermes-incident-commander/{__version__}"})
        assert r["ok"] is True

    def test_http_connection_refused_and_bad_url(self, monkeypatch):
        from monitor import checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        refused = checks.run_http_check({"url": f"http://127.0.0.1:{_closed_port()}/", "timeout_seconds": 2})
        assert refused["ok"] is False and refused["detail"].startswith("request failed")
        bad = checks.run_http_check({"url": "ftp://example.com"})
        assert bad["ok"] is False and "invalid url" in bad["detail"]

    def test_tcp_open_closed_invalid(self):
        from monitor import checks
        with _CheckServer() as srv:
            up = checks.run_tcp_check({"name": "db", "host": "127.0.0.1", "port": srv.port})
        down = checks.run_tcp_check({"host": "127.0.0.1", "port": _closed_port(), "timeout_seconds": 2})
        assert up["ok"] is True and up["name"] == "db"
        assert down["ok"] is False and down["name"].startswith("127.0.0.1:")
        assert checks.run_tcp_check({"host": "127.0.0.1", "port": 70000})["detail"] == "invalid host/port"
        assert checks.run_tcp_check({"host": "127.0.0.1", "port": True})["ok"] is False

    def test_run_checks_keeps_order_and_skips_junk(self, monkeypatch):
        from monitor import checks
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        with _CheckServer() as srv:
            results = checks.run_checks(
                [{"name": "a", "url": srv.base + "/ok"}, "junk", {"name": "b", "url": srv.base + "/down"}],
                [{"name": "c", "host": "127.0.0.1", "port": srv.port}],
            )
        assert [(r["name"], r["type"], r["ok"]) for r in results] == [
            ("a", "http", True), ("b", "http", False), ("c", "tcp", True),
        ]
        assert checks.run_checks([], []) == []
        assert checks.run_checks("nope", None) == []

    def test_timeout_is_sanitized(self):
        from monitor import checks
        assert checks._timeout({}) == checks.DEFAULT_TIMEOUT_SECONDS
        assert checks._timeout({"timeout_seconds": -1}) == checks.DEFAULT_TIMEOUT_SECONDS
        assert checks._timeout({"timeout_seconds": True}) == checks.DEFAULT_TIMEOUT_SECONDS
        assert checks._timeout({"timeout_seconds": 999}) == checks.MAX_CHECK_TIMEOUT_SECONDS
        assert checks._timeout({"timeout_seconds": 2.5}) == 2.5

    def test_missing_processes_by_name_and_argv0(self):
        from types import SimpleNamespace

        from monitor import checks
        procs = [
            SimpleNamespace(info={"name": "postgres", "cmdline": ["/usr/lib/postgresql/16/bin/postgres"]}),
            SimpleNamespace(info={"name": "python3", "cmdline": ["/srv/venv/bin/gunicorn", "app:app"]}),
            SimpleNamespace(info={"name": None, "cmdline": None}),  # access denied
        ]
        missing = checks.find_missing_processes(
            ["postgres", "gunicorn", "redis-server"], process_iter=lambda attrs: procs,
        )
        assert missing == ["redis-server"]
        assert checks.find_missing_processes([]) == []

    def test_missing_processes_real_psutil(self):
        from monitor import checks
        assert checks.find_missing_processes(["hermes-no-such-process-xyz"]) == ["hermes-no-such-process-xyz"]

    def test_breaches_include_endpoint_and_process(self):
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    failed_checks=["web (HTTP 503)"], missing_processes=[])
        b = m.breaches(WatchdogConfig())
        assert b["endpoint"] is True and b["process"] is False
        plain = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[])
        assert not any(plain.breaches(WatchdogConfig()).values())

    def test_collect_metrics_runs_checks(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd.endpoint_checks, "run_checks", lambda *checks: [
            {"name": "web", "type": "http", "ok": False, "latency_seconds": 0.1, "detail": "HTTP 503 (expected 2xx/3xx)"},
            {"name": "db", "type": "tcp", "ok": True, "latency_seconds": 0.01, "detail": "connected"},
        ])
        monkeypatch.setattr(wd.endpoint_checks, "find_missing_processes", lambda names: ["redis-server"])
        with patch.object(wd.psutil, "cpu_percent", return_value=1.0):
            m = wd.collect_metrics(WatchdogConfig())
        assert m.failed_checks == ["web (HTTP 503 (expected 2xx/3xx))"]
        assert m.missing_processes == ["redis-server"]
        assert len(m.check_results) == 2

    def test_collect_metrics_survives_broken_checks(self, monkeypatch, capsys):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd.endpoint_checks, "run_checks", MagicMock(side_effect=RuntimeError("boom")))
        monkeypatch.setattr(wd.endpoint_checks, "find_missing_processes", MagicMock(side_effect=RuntimeError("bang")))
        with patch.object(wd.psutil, "cpu_percent", return_value=1.0):
            m = wd.collect_metrics(WatchdogConfig())
        assert m.failed_checks == [] and m.missing_processes == []
        out = capsys.readouterr().out
        assert "endpoint checks failed to run" in out and "process checks failed to run" in out

    def test_triage_prompt_mentions_failed_checks(self, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
        fake_client = MagicMock()
        fake_client.messages.create.return_value.content = [
            MagicMock(type="text", text=json.dumps(_P1_DIAGNOSIS))
        ]
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    failed_checks=["web (HTTP 503)"], missing_processes=["redis-server"])
        with patch.object(wd, "ANTHROPIC_AVAILABLE", True), \
             patch.object(wd, "anthropic", MagicMock(Anthropic=MagicMock(return_value=fake_client)), create=True):
            wd.triage_with_claude(m, m.breaches(WatchdogConfig()), WatchdogConfig())
        prompt = fake_client.messages.create.call_args.kwargs["messages"][0]["content"]
        assert "web (HTTP 503)" in prompt and "redis-server" in prompt

    def test_fallback_for_endpoint_and_process(self):
        from monitor.watchdog import fallback_diagnosis
        m = Metrics(timestamp="t", cpu_percent=99, mem_percent=1, disk_percent=1, failed_services=[],
                    failed_checks=["web (HTTP 503)"])
        d = fallback_diagnosis(m, {"cpu": True, "endpoint": True}, "no key")
        assert (d["severity"], d["category"]) == ("P1", "network")
        assert "web (HTTP 503)" in d["report_markdown"]
        d2 = fallback_diagnosis(m, {"process": True, "endpoint": True}, "no key")
        assert d2["category"] == "service"

    def test_watch_forever_handles_new_breach_keys(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        m = Metrics(timestamp="2026-01-01T10:00:00+00:00", cpu_percent=1, mem_percent=1, disk_percent=1,
                    failed_services=[], missing_processes=["redis-server"])
        with patch.object(wd, "collect_metrics", return_value=m), \
             patch.object(wd, "triage_with_claude", return_value=dict(_P1_DIAGNOSIS, category="service")), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(wd.time, "sleep"):
            wd.watch_forever(WatchdogConfig(consecutive_breaches_required=1), Notifier(), max_iterations=1)
        record = json.loads((tmp_path / "history.jsonl").read_text().splitlines()[0])
        assert record["missing_processes"] == ["redis-server"]
        assert json.loads(wd.OPEN_INCIDENTS_FILE.read_text()) == {"process": "hermes-ic-process"}

    def test_prometheus_check_gauges_and_label_escaping(self):
        from monitor import prometheus_exporter as pe
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    missing_processes=["pg"], check_results=[
                        {"name": 'we"ird\\name\nx', "type": "http", "ok": False, "latency_seconds": 0.25},
                        {"name": "db", "type": "tcp", "ok": True, "latency_seconds": None},
                    ])
        pe.update_latest_metrics(m, m.breaches(WatchdogConfig()))
        text = pe.render_prometheus_text()
        assert 'hermes_watchdog_check_up{name="we\\"ird\\\\name\\nx",type="http"} 0' in text
        assert 'hermes_watchdog_check_up{name="db",type="tcp"} 1' in text
        assert 'hermes_watchdog_check_latency_seconds{name="we\\"ird\\\\name\\nx",type="http"} 0.25' in text
        assert 'check_latency_seconds{name="db"' not in text
        assert "hermes_watchdog_missing_processes_count 1" in text
        # derived from check_results (the failing http check), not from failed_checks
        assert 'hermes_watchdog_breach{metric="endpoint"} 1' in text
        assert 'hermes_watchdog_breach{metric="process"} 1' in text

    def _validate(self, tmp_path, text):
        p = tmp_path / "cfg.yaml"
        p.write_text(text)
        return validate_config(str(p))

    def test_validate_checks_ok(self, tmp_path):
        errors, warnings = self._validate(tmp_path, (
            "http_checks:\n"
            "  - name: site\n    url: https://example.com/health\n    expect_status: [200, 204]\n"
            "    contains: ok\n    timeout_seconds: 3\n    follow_redirects: false\n"
            "tcp_checks:\n  - name: db\n    host: 127.0.0.1\n    port: 5432\n"
            "watched_processes: [postgres]\n"
        ))
        assert errors == []
        assert not any("check" in w for w in warnings)

    def test_validate_checks_errors(self, tmp_path):
        errors, warnings = self._validate(tmp_path, (
            "http_checks:\n"
            "  - url: example.com\n"
            "  - url: https://a\n    expect_status: 42\n    contains: 5\n    follow_redirects: maybe\n"
            "  - name: dup\n    url: https://b\n    timeout_seconds: 0\n"
            "  - name: dup\n    url: https://c\n    method: POST\n"
            "tcp_checks:\n  - host: ''\n    port: 99999\n  - just-a-string\n"
            "watched_processes: [postgres, '']\n"
        ))
        joined = "\n".join(errors)
        for needle in ("http_checks[0].url", "http_checks[1].expect_status", "http_checks[1].contains",
                       "http_checks[1].follow_redirects", "http_checks[2].timeout_seconds",
                       "same name", "tcp_checks[0].host", "tcp_checks[0].port", "tcp_checks[1]",
                       "watched_processes"):
            assert needle in joined, needle
        assert any("unknown key 'method'" in w for w in warnings)

    def test_validate_checks_wrong_types(self, tmp_path):
        errors, _ = self._validate(tmp_path, "http_checks: {}\ntcp_checks: 5\nwatched_processes: nginx\n")
        joined = "\n".join(errors)
        assert "'http_checks' must be a list" in joined
        assert "'tcp_checks' must be a list" in joined
        assert "'watched_processes' must be a list" in joined


# ---------------------------------------------------------------------------
# 2.11.0: notification rate limiting
# ---------------------------------------------------------------------------

class TestNotificationRateLimit:

    def _cfg(self, **kw):
        return WatchdogConfig(**{"max_notifications_per_hour": 2, **kw})

    def test_disabled_by_default(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        for i in range(10):
            assert wd._rate_limit_allows(WatchdogConfig(), "P2", f"2026-01-01T10:0{i}:00+00:00") == (True, "")
        assert not wd.NOTIFY_RATE_FILE.exists()

    def test_limit_then_note_after_window(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        cfg = self._cfg()
        assert wd._rate_limit_allows(cfg, "P2", "2026-01-01T10:00:00+00:00")[0] is True
        assert wd._rate_limit_allows(cfg, "P2", "2026-01-01T10:10:00+00:00")[0] is True
        assert wd._rate_limit_allows(cfg, "P2", "2026-01-01T10:20:00+00:00")[0] is False
        assert wd._rate_limit_allows(cfg, "P1", "2026-01-01T10:30:00+00:00")[0] is False
        allowed, note = wd._rate_limit_allows(cfg, "P2", "2026-01-01T11:05:00+00:00")
        assert allowed is True
        assert "2 other notification(s) were held back" in note
        assert "2026-01-01T10:20:00+00:00" in note
        # 11:06 is still within an hour of the 10:10 send, so the budget (2) is full again
        assert wd._rate_limit_allows(cfg, "P2", "2026-01-01T11:06:00+00:00")[0] is False
        # by 11:15 the 10:10 send has aged out; the note now only covers the one 11:06 held back
        allowed, note = wd._rate_limit_allows(cfg, "P2", "2026-01-01T11:15:00+00:00")
        assert allowed is True and "1 other notification(s)" in note
        assert wd._rate_limit_allows(cfg, "P0", "2026-01-01T11:16:00+00:00") == (True, "")

    def test_exempt_severity_always_allowed_and_counted(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        cfg = self._cfg()
        for minute in ("00", "01", "02"):
            assert wd._rate_limit_allows(cfg, "P0", f"2026-01-01T10:{minute}:00+00:00")[0] is True
        # P0s used up the budget for everyone else
        assert wd._rate_limit_allows(cfg, "P2", "2026-01-01T10:03:00+00:00")[0] is False
        no_exempt = self._cfg(rate_limit_exempt_severities=[])
        assert wd._rate_limit_allows(no_exempt, "P0", "2026-01-01T10:04:00+00:00")[0] is False

    def test_fails_open(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        assert wd._rate_limit_allows(self._cfg(), "P2", "not-a-time") == (True, "")
        wd.NOTIFY_RATE_FILE.write_text("{corrupt")
        assert wd._rate_limit_allows(self._cfg(), "P2", "2026-01-01T10:00:00+00:00")[0] is True
        with patch.object(wd, "_save_rate_state", side_effect=OSError("read-only")):
            assert wd._rate_limit_allows(self._cfg(), "P2", "2026-01-01T10:01:00+00:00") == (True, "")

    def test_run_once_suppresses_and_counts(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        cfg = WatchdogConfig(max_notifications_per_hour=1)
        with patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            for ts in ("2026-01-01T10:00:00+00:00", "2026-01-01T10:05:00+00:00", "2026-01-01T11:10:00+00:00"):
                with patch.object(wd, "collect_metrics", return_value=_metrics_at(ts)):
                    report = wd.run_once(cfg, notifier, quiet=True)
                    assert report.exists()
        assert mock_send.call_count == 2
        assert "1 other notification(s) were held back" in mock_send.call_args_list[1].kwargs["detail"]
        assert 'hermes_watchdog_notifications_suppressed_total{reason="rate_limit"} 1' in pe.render_prometheus_text()
        pe.reset_counters()

    def test_suppression_reasons_are_counted(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        cases = [
            (WatchdogConfig(quiet_hours=[{"start": "09:00", "end": "11:00"}]), _NOT_FLAPPING),
            (WatchdogConfig(), _STILL_FLAPPING),
            (WatchdogConfig(notification_routing=[{"channels": []}]), _NOT_FLAPPING),
        ]
        for cfg, flap in cases:
            with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
                 patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
                 patch("monitor.flapping.record_and_check", return_value=flap), \
                 patch.object(notifier, "send_alert"):
                wd.run_once(cfg, notifier, quiet=True)
        text = pe.render_prometheus_text()
        for reason in ("quiet_hours", "flapping", "routing"):
            assert f'hermes_watchdog_notifications_suppressed_total{{reason="{reason}"}} 1' in text, reason
        pe.reset_counters()

    def test_p0_reminders_respect_the_limit_when_not_exempt(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        monkeypatch.setattr(wd, "NOTIFY_RATE_FILE", tmp_path / "notification_rate.json")
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        wd._save_rate_state({"sent": ["2026-01-01T10:15:00+00:00"], "suppressed": 0, "suppressed_since": None})
        cfg = WatchdogConfig(p0_renotify_minutes=15, max_notifications_per_hour=1, rate_limit_exempt_severities=[])
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            sent = wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        assert sent == []
        mock_send.assert_not_called()
        assert json.loads(wd.ESCALATION_FILE.read_text())["hermes-ic-cpu"]["reminders"] == 0

    def test_validate_rate_limit(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("max_notifications_per_hour: -1\nrate_limit_exempt_severities: [P7]\n")
        errors, _ = validate_config(str(p))
        assert any("max_notifications_per_hour" in e for e in errors)
        assert any("rate_limit_exempt_severities" in e for e in errors)
        p.write_text("max_notifications_per_hour: 20\nrate_limit_exempt_severities: [P0, P1]\n")
        assert validate_config(str(p))[0] == []


# ---------------------------------------------------------------------------
# 2.11.0: dashboard "This Week" panel
# ---------------------------------------------------------------------------

class TestDashboardWeekPanel:

    NOW = datetime(2026, 3, 9, 12, 0, tzinfo=timezone.utc)

    def _recs(self):
        def r(days, cat):
            return {"timestamp": (self.NOW - timedelta(days=days)).isoformat(), "severity": "P2",
                    "category": cat, "root_cause": "x", "report_file": f"{days}-{cat}.md"}
        return [r(0.5, "disk"), r(1, "disk"), r(2, "disk"), r(3, "cpu"),
                r(8, "cpu"), r(30, "cpu"),
                {"timestamp": "garbage", "category": "disk"},
                {"timestamp": "2026-03-08", "category": "network"}]  # naive date-only, inside window

    def test_week_summary(self):
        from monitor.dashboard import week_summary
        s = week_summary(self._recs(), now=self.NOW)
        assert (s["total"], s["previous_total"], s["change"]) == (5, 1, 4)
        assert s["recurring_categories"] == ["disk"]

    def test_panel_trend_wording(self):
        from monitor.dashboard import week_panel, week_summary
        assert "▲ 4 more" in week_panel(week_summary(self._recs(), now=self.NOW))
        fewer = week_summary(self._recs(), now=self.NOW + timedelta(days=7))
        assert "▼" in week_panel(fewer) and "fewer" in week_panel(fewer)
        empty = week_panel(week_summary([], now=self.NOW))
        assert "no change" in empty and "Keeps coming back" not in empty

    def test_recurring_chip_is_escaped_and_clickable(self):
        from monitor.dashboard import week_panel
        evil = '"><script>alert(1)</script>'
        panel = week_panel({"days": 7, "total": 3, "previous_total": 0, "change": 3,
                            "recurring_categories": [evil], "recurring_counts": {evil: 3}})
        assert "<script>" not in panel
        # JSON-escaped for the JS string, then HTML-escaped for the attribute
        assert 'onclick="filterByCategory(&quot;\\&quot;&gt;&lt;script&gt;' in panel

    def test_render_html_includes_week_panel(self):
        from monitor.dashboard import render_html
        out = render_html(self._recs(), now=self.NOW)
        assert "<h2>This Week</h2>" in out
        assert "5</span> incident(s) in the last 7 days" in out
        assert out.index("This Week") < out.index("Incidents by Severity")

    def test_chip_click_filters_table_in_node(self, tmp_path):
        """Runs the dashboard's real inline script under Node with a minimal
        DOM stub, then simulates clicking the recurring-category chip."""
        import re as _re
        import shutil
        import subprocess

        from monitor.dashboard import render_html
        if not shutil.which("node"):
            return  # Node isn't required for the rest of the suite
        out = render_html(self._recs(), now=self.NOW)
        script = _re.search(r"<script>(.*?)</script>", out, _re.S).group(1)
        chip_call = _re.search(r'class="chip" onclick="([^"]+)"', out).group(1)
        import html as _html
        chip_js = _html.unescape(chip_call)
        rows = [r for r in self._recs()]
        harness = """
        function el(text){ return {textContent: text, style: {display: ''}}; }
        var rows = %s.map(function(t){ return el(t); });
        var input = {value: '', addEventListener: function(){}, scrollIntoView: function(){}};
        var document = {
          getElementById: function(id){ return id === 'incident-search' ? input : (id === 'download-csv-btn' ? null : {style: {}, textContent: ''}); },
          querySelectorAll: function(){ return rows; }
        };
        var window = {};
        %s
        var filterByCategory = window.filterByCategory;
        %s;
        console.log(JSON.stringify(rows.map(function(r){ return r.style.display; })));
        """ % (json.dumps([f"P2 {r.get('timestamp')} {r.get('category')}" for r in rows]), script, chip_js)
        path = tmp_path / "h.js"
        path.write_text(harness)
        shown = json.loads(subprocess.run(["node", str(path)], capture_output=True, text=True, check=True).stdout)
        visible = [rows[i]["category"] for i, d in enumerate(shown) if d == ""]
        assert visible and set(visible) == {"disk"}

    def test_cards_use_flexbox_and_bar_labels_fit(self):
        import re as _re
        from collections import Counter

        from monitor.dashboard import bar_svg, render_html
        assert "display: flex" in render_html([])
        assert "grid-template-columns" not in render_html([])
        svg = bar_svg(Counter({"P2": 9, "P1": 3}))
        label_ys = [float(y) for y in _re.findall(r'y="([0-9.]+)" text-anchor="middle" font-size="13"', svg)]
        assert min(label_ys) >= 14  # a 13px label at y < ~13 gets clipped by the SVG top


# ---------------------------------------------------------------------------
# 2.11.0: Kubernetes manifest
# ---------------------------------------------------------------------------

class TestKubernetesManifest:

    PATH = Path(__file__).parent.parent / "deploy" / "kubernetes" / "hermes-watchdog.yaml"

    def _docs(self):
        import yaml
        return {d["kind"]: d for d in yaml.safe_load_all(self.PATH.read_text()) if d}

    def test_resources_present(self):
        assert set(self._docs()) == {"Namespace", "ServiceAccount", "ConfigMap", "DaemonSet"}

    def test_image_tag_matches_package_version(self):
        from monitor import __version__
        image = self._docs()["DaemonSet"]["spec"]["template"]["spec"]["containers"][0]["image"]
        assert image == f"ghcr.io/lethe044/hermes-incident-commander:{__version__}"

    def test_restricted_pod_security(self):
        docs = self._docs()
        assert docs["Namespace"]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
        pod = docs["DaemonSet"]["spec"]["template"]["spec"]
        assert pod["automountServiceAccountToken"] is False
        assert docs["ServiceAccount"]["automountServiceAccountToken"] is False
        assert pod["securityContext"]["runAsNonRoot"] is True
        assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        for key in ("hostPID", "hostNetwork", "hostIPC"):
            assert not pod.get(key)
        assert all("hostPath" not in v for v in pod["volumes"])
        sc = pod["containers"][0]["securityContext"]
        assert sc["allowPrivilegeEscalation"] is False
        assert sc["readOnlyRootFilesystem"] is True
        assert sc["capabilities"]["drop"] == ["ALL"]
        assert not sc.get("privileged")

    def test_embedded_watchdog_config_validates(self, tmp_path):
        p = tmp_path / "watchdog.yaml"
        p.write_text(self._docs()["ConfigMap"]["data"]["watchdog.yaml"])
        errors, warnings = validate_config(str(p))
        assert errors == [] and warnings == []

    def test_liveness_probe_matches_docker_healthcheck(self):
        dockerfile = (Path(__file__).parent.parent / "Dockerfile").read_text()
        probe = self._docs()["DaemonSet"]["spec"]["template"]["spec"]["containers"][0]["livenessProbe"]
        command = probe["exec"]["command"][2]
        assert command in dockerfile


# ---------------------------------------------------------------------------
# 2.12.0: TLS certificate and DNS checks, --test-checks
# ---------------------------------------------------------------------------

class _TLSServer:
    """A real local TLS server with a throwaway self-signed certificate
    generated by the openssl CLI at test time (no private key is ever
    committed). Tests using it are skipped where openssl isn't installed."""

    def __init__(self, tmp_path, days=30):
        self.tmp_path = tmp_path
        self.days = days

    def __enter__(self):
        import shutil
        import socket
        import ssl
        import subprocess
        import threading

        if not shutil.which("openssl"):
            self.available = False
            return self
        self.available = True
        self.cert, key = str(self.tmp_path / "cert.pem"), str(self.tmp_path / "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", self.cert,
             "-days", str(self.days), "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            check=True, capture_output=True,
        )
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(self.cert, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]

        def serve():
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(conn, server_side=True).close()
                except (OSError, ssl.SSLError):
                    conn.close()

        threading.Thread(target=serve, daemon=True).start()
        return self

    def __exit__(self, *exc):
        if self.available:
            self.sock.close()


class TestTLSAndDNSChecks:

    def test_tls_valid_certificate(self, tmp_path):
        from monitor import checks
        with _TLSServer(tmp_path) as srv:
            if not srv.available:
                return
            r = checks.run_tls_check({"name": "api", "host": "127.0.0.1", "port": srv.port, "ca_file": srv.cert})
        assert r["ok"] is True
        assert 29 <= r["expires_in_days"] <= 30.1
        assert r["detail"].startswith("certificate valid for")

    def test_tls_expiring_within_warn_days(self, tmp_path):
        from monitor import checks
        with _TLSServer(tmp_path) as srv:
            if not srv.available:
                return
            r = checks.run_tls_check(
                {"host": "127.0.0.1", "port": srv.port, "ca_file": srv.cert, "warn_days": 45}
            )
        assert r["ok"] is False
        assert "expires in" in r["detail"] and "warn_days=45" in r["detail"]
        assert r["name"] == f"tls:127.0.0.1:{srv.port}"

    def test_tls_expired(self, tmp_path):
        import time as _time

        from monitor import checks
        with _TLSServer(tmp_path) as srv:
            if not srv.available:
                return
            r = checks.run_tls_check(
                {"host": "127.0.0.1", "port": srv.port, "ca_file": srv.cert}, _now=_time.time() + 40 * 86400,
            )
        assert r["ok"] is False
        assert "EXPIRED" in r["detail"]
        assert r["expires_in_days"] < 0

    def test_tls_untrusted_and_hostname_mismatch_fail(self, tmp_path):
        from monitor import checks
        with _TLSServer(tmp_path) as srv:
            if not srv.available:
                return
            untrusted = checks.run_tls_check({"host": "127.0.0.1", "port": srv.port, "timeout_seconds": 3})
            mismatch = checks.run_tls_check(
                {"host": "127.0.0.1", "port": srv.port, "ca_file": srv.cert, "server_name": "example.com"}
            )
        assert untrusted["ok"] is False and "TLS handshake failed" in untrusted["detail"]
        assert untrusted["expires_in_days"] is None
        assert mismatch["ok"] is False and "mismatch" in mismatch["detail"].lower()

    def test_tls_connection_refused_and_invalid(self):
        from monitor import checks
        refused = checks.run_tls_check({"host": "127.0.0.1", "port": _closed_port(), "timeout_seconds": 2})
        assert refused["ok"] is False and "TLS handshake failed" in refused["detail"]
        assert checks.run_tls_check({"host": "", "port": 443})["detail"] == "invalid host/port"

    def test_dns_resolves_and_expect(self):
        from monitor import checks
        ok = checks.run_dns_check({"hostname": "localhost", "expect": "127.0.0.1"})
        assert ok["ok"] is True and "127.0.0.1" in ok["detail"] and ok["name"] == "dns:localhost"
        missing = checks.run_dns_check({"hostname": "localhost", "expect": ["10.9.9.9"]})
        assert missing["ok"] is False and "missing expected 10.9.9.9" in missing["detail"]

    def test_dns_failure_and_fake_resolver(self):
        import socket as _socket

        from monitor import checks

        def fake(host, port, family, type_):
            if host == "broken.example":
                raise _socket.gaierror(-2, "Name or service not known")
            return [(2, 1, 6, "", ("203.0.113.7", 0)), (10, 1, 6, "", ("2001:db8::7", 0, 0, 0))]

        bad = checks.run_dns_check({"hostname": "broken.example"}, _resolve=fake)
        assert bad["ok"] is False and bad["detail"].startswith("does not resolve")
        good = checks.run_dns_check({"hostname": "shop.example", "expect": ["203.0.113.7", "2001:db8::7"]}, _resolve=fake)
        assert good["ok"] is True
        assert checks.run_dns_check({"hostname": ""})["detail"] == "invalid hostname"

    def test_run_checks_includes_tls_and_dns_in_order(self):
        from monitor import checks
        results = checks.run_checks(
            [], [{"name": "t", "host": "127.0.0.1", "port": _closed_port(), "timeout_seconds": 2}],
            [{"name": "c", "host": "127.0.0.1", "port": _closed_port(), "timeout_seconds": 2}],
            [{"name": "d", "hostname": "localhost"}],
        )
        assert [(r["name"], r["type"]) for r in results] == [("t", "tcp"), ("c", "tls"), ("d", "dns")]

    def test_certificate_breach_is_separate_from_endpoint(self):
        tls_fail = {"name": "c", "type": "tls", "ok": False, "latency_seconds": 0.1, "detail": "expires"}
        http_ok = {"name": "w", "type": "http", "ok": True, "latency_seconds": 0.1, "detail": "HTTP 200"}
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    failed_checks=["c (expires)"], check_results=[tls_fail, http_ok])
        b = m.breaches(WatchdogConfig())
        assert b["certificate"] is True and b["endpoint"] is False

    def test_fallback_for_certificate_is_p2_network(self):
        from monitor.watchdog import fallback_diagnosis
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    failed_checks=["c (expires in 5 day(s))"])
        d = fallback_diagnosis(m, {"certificate": True}, "no key")
        assert (d["severity"], d["category"]) == ("P2", "network")

    def test_cert_expiry_metric(self):
        from monitor import prometheus_exporter as pe
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
                    check_results=[
                        {"name": "api", "type": "tls", "ok": True, "latency_seconds": 0.1, "expires_in_days": 42.5},
                        {"name": "down", "type": "tls", "ok": False, "latency_seconds": 0.1, "expires_in_days": None},
                    ])
        pe.update_latest_metrics(m, m.breaches(WatchdogConfig()))
        text = pe.render_prometheus_text()
        assert 'hermes_watchdog_cert_expiry_days{name="api"} 42.5' in text
        assert 'cert_expiry_days{name="down"}' not in text

    def test_validate_tls_and_dns(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text(
            "tls_checks:\n  - host: example.com\n    warn_days: 21\n"
            "dns_checks:\n  - hostname: example.com\n    expect: [93.184.215.14]\n"
        )
        assert validate_config(str(p)) == ([], [])
        p.write_text(
            "tls_checks:\n  - host: ''\n    port: 0\n    warn_days: -1\n    ca_file: /nope.pem\n    sni: x\n"
            "  - just-a-string\n"
            "dns_checks:\n  - hostname: ''\n    expect: []\n    timeout_seconds: 3\n  - 7\n"
        )
        errors, warnings = validate_config(str(p))
        joined_e, joined_w = "\n".join(errors), "\n".join(warnings)
        for needle in ("tls_checks[0].host", "tls_checks[0].port", "tls_checks[0].warn_days", "tls_checks[1]",
                       "dns_checks[0].hostname", "dns_checks[0].expect", "dns_checks[1]"):
            assert needle in joined_e, needle
        for needle in ("tls_checks[0].ca_file", "unknown key 'sni'", "dns_checks[0].timeout_seconds"):
            assert needle in joined_w, needle
        p.write_text("tls_checks: nope\ndns_checks: {}\n")
        joined = "\n".join(validate_config(str(p))[0])
        assert "'tls_checks' must be a list" in joined and "'dns_checks' must be a list" in joined

    def test_cli_test_checks(self, tmp_path, monkeypatch, capsys):
        import monitor.watchdog as wd
        cfg = tmp_path / "cfg.yaml"
        cfg.write_text(
            f"tcp_checks:\n  - name: closed\n    host: 127.0.0.1\n    port: {_closed_port()}\n    timeout_seconds: 2\n"
            "dns_checks:\n  - hostname: localhost\n"
            "watched_processes: [hermes-no-such-process-xyz]\n"
        )
        monkeypatch.setattr(sys, "argv", ["hermes-ic-watchdog", "--config", str(cfg), "--test-checks"])
        with pytest_raises_systemexit() as ctx:
            wd.main()
        out = capsys.readouterr().out
        assert ctx.code == 1
        assert "FAIL  tcp" in out and "PASS  dns" in out and "FAIL  process" in out
        assert "1/3 check(s) passed." in out

    def test_cli_test_checks_all_pass_and_none_configured(self, tmp_path, monkeypatch, capsys):
        import monitor.watchdog as wd
        cfg = tmp_path / "cfg.yaml"
        cfg.write_text("dns_checks:\n  - hostname: localhost\n")
        monkeypatch.setattr(sys, "argv", ["hermes-ic-watchdog", "--config", str(cfg), "--test-checks"])
        with pytest_raises_systemexit() as ctx:
            wd.main()
        assert ctx.code == 0
        monkeypatch.setattr(sys, "argv", ["hermes-ic-watchdog", "--test-checks"])
        with pytest_raises_systemexit() as ctx2:
            wd.main()
        assert ctx2.code == 0
        assert "No checks configured" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 2.12.0: maintenance mode
# ---------------------------------------------------------------------------

class TestMaintenanceMode:

    T0 = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)

    def _mod(self, tmp_path, monkeypatch):
        from monitor import maintenance
        monkeypatch.setattr(maintenance, "MAINTENANCE_FILE", tmp_path / "maintenance.json")
        return maintenance

    def test_start_status_and_expiry(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        assert m.active_window(self.T0) is None
        w = m.start(30, "deploy v1.4", now=self.T0)
        assert w["reason"] == "deploy v1.4" and w["until"] == "2026-01-01T10:30:00+00:00"
        assert m.active_window(self.T0 + timedelta(minutes=29)) is not None
        assert m.active_window("2026-01-01T10:30:00+00:00") is None   # end is exclusive
        assert m.active_window(self.T0 - timedelta(minutes=1)) is None  # not before it started
        assert m.active_window("garbage") is None

    def test_limits(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        for bad in (0, -5, m.MAX_MINUTES + 1, True, "10"):
            try:
                m.start(bad, now=self.T0)
            except ValueError:
                continue
            raise AssertionError(f"start({bad!r}) should have failed")

    def test_extend_is_capped_and_requires_active(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        try:
            m.extend(10, now=self.T0)
            raise AssertionError("extend without a window should fail")
        except ValueError:
            pass
        m.start(30, now=self.T0)
        w = m.extend(15, now=self.T0 + timedelta(minutes=5))
        assert w["until"] == "2026-01-01T10:45:00+00:00"
        w = m.extend(m.MAX_MINUTES * 2, now=self.T0 + timedelta(minutes=5))
        assert w["until"] == (self.T0 + timedelta(minutes=5 + m.MAX_MINUTES)).isoformat()

    def test_end(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        m.start(30, now=self.T0)
        assert m.end(now=self.T0 + timedelta(minutes=1)) is True
        assert m.active_window(self.T0 + timedelta(minutes=2)) is None
        assert m.end(now=self.T0) is False

    def test_malformed_file_is_inactive(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        m.MAINTENANCE_FILE.write_text("{nope")
        assert m.active_window(self.T0) is None
        m.MAINTENANCE_FILE.write_text(json.dumps({"until": "not-a-time"}))
        assert m.active_window(self.T0) is None

    def test_describe(self, tmp_path, monkeypatch):
        m = self._mod(tmp_path, monkeypatch)
        assert m.describe(None) == "No maintenance window is active."
        text = m.describe(m.start(60, "migration", now=self.T0), now=self.T0 + timedelta(minutes=15))
        assert "45 min left" in text and "migration" in text and "notifications are held" in text

    def test_cli_via_hermes_ic(self, tmp_path, monkeypatch, capsys):
        self._mod(tmp_path, monkeypatch)
        from monitor.cli import main
        assert main(["maintenance", "status"]) == 3
        assert main(["maintenance", "start", "--minutes", "20", "--reason", "deploy"]) == 0
        assert main(["maintenance", "status"]) == 0
        assert main(["maintenance", "extend", "--minutes", "5"]) == 0
        assert main(["maintenance", "start", "--minutes", "0"]) == 2
        assert main(["maintenance", "end"]) == 0
        assert main(["maintenance", "status"]) == 3
        out = capsys.readouterr().out
        assert "ACTIVE" in out and "deploy" in out and "Maintenance window ended." in out
        assert main(["maintenance"]) == 2  # argparse: action required

    def test_watchdog_holds_notifications_and_counts_them(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd.maintenance.start(60, "deploy", now=self.T0)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:10:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            report = wd.run_once(WatchdogConfig(), notifier, quiet=True)
        mock_send.assert_not_called()
        assert report.exists()
        text = pe.render_prometheus_text()
        assert 'hermes_watchdog_notifications_suppressed_total{reason="maintenance"} 1' in text
        assert "hermes_watchdog_in_maintenance 1" in text
        pe.reset_counters()

    def test_still_ongoing_notice_after_maintenance_ends(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd.maintenance.start(30, "deploy", now=self.T0)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            for ts in ("2026-01-01T10:10:00+00:00", "2026-01-01T10:40:00+00:00"):
                with patch.object(wd, "collect_metrics", return_value=_metrics_at(ts)):
                    wd.run_once(WatchdogConfig(), notifier, quiet=True)
        mock_send.assert_called_once()
        assert "quiet hours / maintenance" in mock_send.call_args.kwargs["detail"]

    def test_p0_reminders_held_during_maintenance(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T09:00:00+00:00",
            "last_notified": "2026-01-01T09:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        wd.maintenance.start(60, now=self.T0)
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
            mock_send.assert_not_called()
            wd.check_p0_escalations(_metrics_at("2026-01-01T11:05:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        mock_send.assert_called_once()

    def test_maintenance_gauge_is_cleared_after_window(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd.maintenance.start(10, now=self.T0)
        wd._maintenance_at("2026-01-01T10:05:00+00:00")
        assert "hermes_watchdog_in_maintenance 1" in pe.render_prometheus_text()
        wd._maintenance_at("2026-01-01T10:15:00+00:00")
        assert "hermes_watchdog_in_maintenance 0" in pe.render_prometheus_text()


# ---------------------------------------------------------------------------
# 2.13.0: multiple disks and disk-full forecast
# ---------------------------------------------------------------------------

def _forecast_series(f, path, start, minutes, step, start_pct, pct_per_hour, window=6, history=None):
    result = None
    for i in range(0, minutes + 1, step):
        ts = (start + timedelta(minutes=i)).isoformat()
        result = f.forecast({path: start_pct + pct_per_hour * i / 60}, ts, window, history)
    return result


class TestDiskForecast:

    T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_growing_disk_forecast(self, tmp_path):
        from monitor import forecast as f
        res = _forecast_series(f, "/var", self.T0, 360, 5, 70, 2, history=tmp_path / "h.json")
        assert res["/var"] == 9.0  # 82% now, +2%/h -> 9h to 100%

    def test_noisy_growth_is_still_close(self, tmp_path):
        import random

        from monitor import forecast as f
        rnd = random.Random(3)
        res = None
        for i in range(0, 361, 5):
            pct = 70 + 2 * i / 60 + rnd.uniform(-0.5, 0.5)
            res = f.forecast({"/var": pct}, (self.T0 + timedelta(minutes=i)).isoformat(), 6, tmp_path / "h.json")
        assert 8.0 <= res["/var"] <= 10.0

    def test_flat_or_shrinking_disk_has_no_forecast(self, tmp_path):
        from monitor import forecast as f
        flat = _forecast_series(f, "/", self.T0, 360, 5, 50, 0, history=tmp_path / "a.json")
        shrinking = _forecast_series(f, "/", self.T0, 360, 5, 50, -1, history=tmp_path / "b.json")
        assert flat["/"] is None and shrinking["/"] is None

    def test_needs_enough_samples_and_span(self, tmp_path):
        from monitor import forecast as f
        few = _forecast_series(f, "/", self.T0, 15, 5, 50, 10, history=tmp_path / "a.json")   # 4 samples
        short = _forecast_series(f, "/", self.T0, 40, 1, 50, 10, history=tmp_path / "b.json")  # < window/4
        assert few["/"] is None and short["/"] is None

    def test_already_full_is_zero(self):
        from monitor import forecast as f
        now = self.T0.timestamp()
        samples = [[now - 3600 * (6 - i), 96 + i] for i in range(7)]
        assert f.hours_until_full(samples, now, 6) == 0.0

    def test_history_is_pruned_and_unmeasured_paths_forgotten(self, tmp_path):
        from monitor import forecast as f
        h = tmp_path / "h.json"
        f.record_samples({"/a": 1.0, "/b": 2.0}, self.T0.isoformat(), 1, h)
        f.record_samples({"/a": 1.0}, (self.T0 + timedelta(hours=5)).isoformat(), 1, h)
        data = f.load_history(h)
        assert list(data) == ["/a"]
        assert len(data["/a"]) == 1  # the 5h-old sample is outside 2x the 1h window

    def test_corrupt_history_and_bad_timestamp_never_raise(self, tmp_path):
        from monitor import forecast as f
        h = tmp_path / "h.json"
        h.write_text("{not json")
        assert f.forecast({"/": 50.0}, self.T0.isoformat(), 6, h) == {"/": None}
        assert f.forecast({"/": 50.0}, "yesterday", 6, h) == {"/": None}
        h.write_text(json.dumps({"/": [[1, 2], "junk", [True, 3]]}))
        assert f.load_history(h) == {"/": [[1.0, 2.0]]}

    def test_disk_forecast_breach(self):
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=50, failed_services=[],
                    disk_forecasts={"/": 10.0, "/var": None})
        assert m.breaches(WatchdogConfig(disk_forecast_hours=24))["disk_forecast"] is True
        assert m.breaches(WatchdogConfig(disk_forecast_hours=6))["disk_forecast"] is False
        assert m.breaches(WatchdogConfig())["disk_forecast"] is False  # disabled by default

    def test_collect_metrics_records_and_forecasts(self, tmp_path, monkeypatch):
        import monitor.watchdog as wd
        monkeypatch.setattr(wd.forecast, "DISK_HISTORY_FILE", tmp_path / "disk_history.json")
        with patch.object(wd.psutil, "cpu_percent", return_value=1.0):
            m = wd.collect_metrics(WatchdogConfig(disk_forecast_hours=24))
        assert set(m.disk_forecasts) == {"/"} and m.disk_forecasts["/"] is None  # one sample so far
        assert json.loads((tmp_path / "disk_history.json").read_text())["/"]
        with patch.object(wd.psutil, "cpu_percent", return_value=1.0):
            m2 = wd.collect_metrics(WatchdogConfig())
        assert m2.disk_forecasts == {}

    def test_fallback_for_forecast_is_disk_p2(self):
        from monitor.watchdog import fallback_diagnosis
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=70, failed_services=[])
        d = fallback_diagnosis(m, {"disk_forecast": True}, "no key")
        assert (d["severity"], d["category"]) == ("P2", "disk")


class TestExtraDisks:

    def test_normalize(self):
        from monitor.watchdog import normalize_extra_disks
        cfg = WatchdogConfig(disk_path="/", disk_threshold=90, extra_disk_paths=[
            "/var", {"path": "/data", "threshold": 75}, {"path": "/x", "threshold": "high"},
            "/", "/var", 42, {"threshold": 5},
        ])
        assert normalize_extra_disks(cfg) == [
            {"path": "/var", "threshold": 90.0},
            {"path": "/data", "threshold": 75.0},
            {"path": "/x", "threshold": 90.0},
        ]

    def test_extra_disk_breach_and_unavailable(self):
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=10, failed_services=[],
                    extra_disks=[{"path": "/data", "percent": 80.0, "threshold": 75.0},
                                 {"path": "/gone", "percent": None, "threshold": 1.0}])
        assert m.breaches(WatchdogConfig())["disk"] is True
        m.extra_disks[0]["percent"] = 70.0
        assert m.breaches(WatchdogConfig())["disk"] is False

    def test_collect_metrics_reads_extra_disks(self, tmp_path):
        import monitor.watchdog as wd
        cfg = WatchdogConfig(extra_disk_paths=[str(tmp_path), {"path": str(tmp_path / "missing"), "threshold": 50}])
        with patch.object(wd.psutil, "cpu_percent", return_value=1.0):
            m = wd.collect_metrics(cfg)
        assert m.extra_disks[0]["path"] == str(tmp_path) and 0 <= m.extra_disks[0]["percent"] <= 100
        assert m.extra_disks[1]["percent"] is None

    def test_disk_summary_and_prompt(self, monkeypatch):
        import monitor.watchdog as wd
        cfg = WatchdogConfig(disk_threshold=90)
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=50, failed_services=[],
                    extra_disks=[{"path": "/var", "percent": 88.0, "threshold": 85.0},
                                 {"path": "/gone", "percent": None, "threshold": 90.0}],
                    disk_forecasts={"/var": 7.5})
        summary = m.disk_summary(cfg)
        assert "/ 50.0% (threshold 90%)" in summary
        assert "/var 88.0% (threshold 85%), full in ~7.5h at the current rate" in summary
        assert "/gone unavailable" in summary
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
        fake = MagicMock()
        fake.messages.create.return_value.content = [MagicMock(type="text", text=json.dumps(_P1_DIAGNOSIS))]
        with patch.object(wd, "ANTHROPIC_AVAILABLE", True), \
             patch.object(wd, "anthropic", MagicMock(Anthropic=MagicMock(return_value=fake)), create=True):
            wd.triage_with_claude(m, m.breaches(cfg), cfg)
        assert "full in ~7.5h" in fake.messages.create.call_args.kwargs["messages"][0]["content"]

    def test_prometheus_disk_gauges(self):
        from monitor import prometheus_exporter as pe
        m = Metrics(timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=50, failed_services=[],
                    extra_disks=[{"path": "/var", "percent": 88.0, "threshold": 85.0},
                                 {"path": "/gone", "percent": None, "threshold": 90.0}],
                    disk_forecasts={"/var": 7.5, "/": None})
        pe.update_latest_metrics(m, m.breaches(WatchdogConfig()))
        text = pe.render_prometheus_text()
        assert 'hermes_watchdog_disk_usage_percent{path="/var"} 88.0' in text
        assert 'disk_usage_percent{path="/gone"}' not in text
        assert 'hermes_watchdog_disk_full_in_hours{path="/var"} 7.5' in text
        assert 'disk_full_in_hours{path="/"}' not in text

    def test_validate(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text(
            f"extra_disk_paths:\n  - {tmp_path}\n  - path: {tmp_path}\n    threshold: 80\n"
            "disk_forecast_hours: 24\ndisk_forecast_window_hours: 6\n"
        )
        assert validate_config(str(p)) == ([], [])
        p.write_text(
            "extra_disk_paths:\n  - 5\n  - path: /nope-xyz\n    threshold: 150\n    warn: 1\n  - /\n"
            "disk_forecast_hours: -1\ndisk_forecast_window_hours: 0\n"
        )
        errors, warnings = validate_config(str(p))
        joined_e, joined_w = "\n".join(errors), "\n".join(warnings)
        for needle in ("extra_disk_paths[0]", "extra_disk_paths[1].threshold", "disk_forecast_hours",
                       "disk_forecast_window_hours"):
            assert needle in joined_e, needle
        for needle in ("unknown key 'warn'", "/nope-xyz", "same as 'disk_path'"):
            assert needle in joined_w, needle
        p.write_text("disk_forecast_hours: 12\ndisk_forecast_window_hours: 0.1\npoll_interval_seconds: 300\n")
        assert any("never have enough samples" in w for w in validate_config(str(p))[1])


# ---------------------------------------------------------------------------
# 2.13.0: recovery tracking, recovery notifications, time-to-recover
# ---------------------------------------------------------------------------

class TestRecoveryTracking:

    def _cycle(self, wd, cfg, notifier, stamps_and_cpu):
        with patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING):
            for ts, cpu in stamps_and_cpu:
                with patch.object(wd, "collect_metrics", return_value=_metrics_at(ts, cpu=cpu)):
                    wd.run_once(cfg, notifier, quiet=True)

    def test_recovery_is_logged_with_duration(self, tmp_path, monkeypatch):
        from monitor import prometheus_exporter as pe
        pe.reset_counters()
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._cycle(wd, WatchdogConfig(), Notifier(), [
            ("2026-01-01T10:00:00+00:00", 99), ("2026-01-01T10:05:00+00:00", 99), ("2026-01-01T10:15:00+00:00", 5),
        ])
        rec = [json.loads(line) for line in wd.RECOVERIES_LOG.read_text().splitlines()]
        assert len(rec) == 1
        assert rec[0]["dedup_key"] == "hermes-ic-cpu" and rec[0]["category"] == "cpu"
        assert rec[0]["opened_at"] == "2026-01-01T10:00:00+00:00"  # first breach, not the latest
        assert rec[0]["duration_minutes"] == 15.0
        assert json.loads(wd.OPEN_SINCE_FILE.read_text()) == {}
        assert "hermes_watchdog_recoveries_total 1" in pe.render_prometheus_text()
        pe.reset_counters()

    def test_no_recovery_notification_by_default(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(notifier, "send_alert"), patch.object(notifier, "send") as mock_send:
            self._cycle(wd, WatchdogConfig(), notifier, [
                ("2026-01-01T10:00:00+00:00", 99), ("2026-01-01T10:15:00+00:00", 5),
            ])
        mock_send.assert_not_called()

    def test_recovery_notification(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x", pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert"), patch.object(notifier, "resolve_pagerduty_event"), \
             patch.object(notifier, "send") as mock_send:
            self._cycle(wd, WatchdogConfig(notify_on_recovery=True), notifier, [
                ("2026-01-01T10:00:00+00:00", 99), ("2026-01-01T10:23:00+00:00", 5),
            ])
        mock_send.assert_called_once()
        assert mock_send.call_args.kwargs["title"] == "✅ RECOVERED - cpu"
        assert "back to normal after 23 min" in mock_send.call_args.args[0]
        assert "pagerduty" not in mock_send.call_args.kwargs["channels"]

    def test_recovery_notification_held_in_quiet_hours_and_routing(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        for cfg in (
            WatchdogConfig(notify_on_recovery=True, quiet_hours=[{"start": "10:10", "end": "11:00"}]),
            WatchdogConfig(notify_on_recovery=True, notification_routing=[{"categories": ["cpu"], "channels": []}]),
        ):
            with patch.object(notifier, "send_alert"), patch.object(notifier, "send") as mock_send:
                self._cycle(wd, cfg, notifier, [
                    ("2026-01-01T10:00:00+00:00", 99), ("2026-01-01T10:15:00+00:00", 5),
                ])
            mock_send.assert_not_called()

    def test_watch_forever_logs_recoveries(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        seq = [_metrics_at("2026-01-01T10:00:00+00:00"), _metrics_at("2026-01-01T10:07:00+00:00", cpu=5)]
        with patch.object(wd, "collect_metrics", side_effect=seq), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(wd.time, "sleep"):
            wd.watch_forever(WatchdogConfig(consecutive_breaches_required=1), Notifier(), max_iterations=2)
        rec = json.loads(wd.RECOVERIES_LOG.read_text().splitlines()[0])
        assert rec["duration_minutes"] == 7.0

    def test_recovery_bookkeeping_errors_never_raise(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_open_incidents({"cpu": "hermes-ic-cpu"})
        with patch.object(wd, "_record_recoveries", side_effect=OSError("disk full")):
            assert wd._resolve_recovered_breaches({"cpu": False}, Notifier()) == {}

    def test_digest_reports_time_to_recover(self, tmp_path, monkeypatch):
        import monitor.incident_db as idb
        monkeypatch.setattr(idb, "INCIDENT_DIR", tmp_path)
        monkeypatch.setattr(idb, "HISTORY_LOG", tmp_path / "history.jsonl")
        monkeypatch.setattr(idb, "DB_PATH", tmp_path / "incidents.db")
        now = datetime(2026, 3, 9, 12, 0, tzinfo=timezone.utc)
        (tmp_path / "history.jsonl").write_text(json.dumps({
            "timestamp": (now - timedelta(hours=3)).isoformat(), "severity": "P1", "category": "disk",
            "root_cause": "x", "auto_remediated": False, "report_file": "r.md",
        }) + "\n")
        (tmp_path / "recoveries.jsonl").write_text("\n".join([
            json.dumps({"timestamp": (now - timedelta(hours=1)).isoformat(), "category": "disk", "duration_minutes": 40}),
            json.dumps({"timestamp": (now - timedelta(hours=2)).isoformat(), "category": "cpu", "duration_minutes": 10}),
            json.dumps({"timestamp": (now - timedelta(hours=2)).isoformat(), "category": "cpu", "duration_minutes": None}),
            json.dumps({"timestamp": (now - timedelta(days=30)).isoformat(), "category": "cpu", "duration_minutes": 999}),
            "not json",
        ]) + "\n")
        conn = idb.get_connection()
        idb.sync(conn)
        d = idb.compute_digest(7, conn=conn, now=now)
        assert d["recoveries"] == {"count": 3, "median_minutes": 25.0, "longest_minutes": 40.0, "longest_category": "disk"}
        assert "Recovered: 3 - median time to recover 25 min, longest 40 min (disk)" in idb.format_digest(d)


# ---------------------------------------------------------------------------
# 2.13.0: hermes-ic ack
# ---------------------------------------------------------------------------

class TestAcknowledge:

    def _open(self, wd, keys=("cpu",), since="2026-01-01T10:00:00+00:00"):
        open_incidents = wd._load_open_incidents()
        return wd._record_open_incident(list(keys), open_incidents, since)

    def test_list_and_ack_by_category_key_or_dedup(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        assert wd.list_open_incidents() == []
        self._open(wd, ("mem",))
        rows = wd.list_open_incidents()
        assert rows[0]["dedup_key"] == "hermes-ic-mem" and rows[0]["category"] == "memory"
        assert rows[0]["since"] == "2026-01-01T10:00:00+00:00" and rows[0]["acknowledged"] is None
        for target in ("memory", "mem", "hermes-ic-mem"):
            assert wd.acknowledge(target, note="on it")["dedup_key"] == "hermes-ic-mem"
        assert wd.list_open_incidents()[0]["acknowledged"]["note"] == "on it"

    def test_no_match_and_ambiguous(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._open(wd, ("endpoint",))
        self._open(wd, ("certificate",))
        for target, message in (("disk", "no open incident"), ("network", "matches several")):
            try:
                wd.acknowledge(target)
                raise AssertionError(target)
            except ValueError as exc:
                assert message in str(exc)

    def test_ack_stops_p0_reminders_and_is_cleared_on_recovery(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._open(wd)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        wd.acknowledge("cpu")
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        cfg = WatchdogConfig(p0_renotify_minutes=15)
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T11:00:00+00:00"), {"cpu": True}, cfg, notifier, quiet=True)
        mock_send.assert_not_called()
        with patch.object(notifier, "resolve_pagerduty_event"):
            wd._resolve_recovered_breaches({"cpu": False}, notifier, quiet=True, timestamp="2026-01-01T11:10:00+00:00")
        assert json.loads(wd.ACKS_FILE.read_text()) == {}

    def test_unacknowledged_reminder_tells_how_to_ack(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True},
                                    WatchdogConfig(p0_renotify_minutes=15), notifier, quiet=True)
        assert "hermes-ic ack hermes-ic-cpu" in mock_send.call_args.kwargs["detail"]

    @patch("monitor.notifier.urllib.request.urlopen")
    def test_pagerduty_acknowledge_payload(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 202
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        assert Notifier().acknowledge_pagerduty_event("hermes-ic-cpu") is None
        result = Notifier(pagerduty_routing_key="R0UTING-KEY").acknowledge_pagerduty_event("hermes-ic-cpu")
        assert result.ok is True
        body = json.loads(mock_urlopen.call_args[0][0].data.decode())
        assert body == {"routing_key": "R0UTING-KEY", "event_action": "acknowledge", "dedup_key": "hermes-ic-cpu"}

    def test_cli(self, tmp_path, monkeypatch, capsys):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        for var in ("PAGERDUTY_ROUTING_KEY", "DISCORD_WEBHOOK_URL", "SLACK_WEBHOOK_URL"):
            monkeypatch.delenv(var, raising=False)
        from monitor.cli import main
        assert main(["ack"]) == 0
        assert "No open incidents." in capsys.readouterr().out
        self._open(wd, ("disk",))
        assert main(["ack"]) == 0
        listing = capsys.readouterr().out
        assert "hermes-ic-disk" in listing and "not acknowledged" in listing
        assert main(["ack", "disk", "--note", "rotating logs"]) == 0
        assert "Acknowledged hermes-ic-disk" in capsys.readouterr().out
        assert main(["ack"]) == 0
        assert "ACKED by" in capsys.readouterr().out
        assert main(["ack", "cpu"]) == 2

    def test_cli_reports_pagerduty_failure(self, tmp_path, monkeypatch, capsys):
        from monitor.notifier import NotifyResult
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        self._open(wd)
        monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "R0UTING-KEY")
        with patch("monitor.notifier.Notifier.acknowledge_pagerduty_event",
                   return_value=NotifyResult("events.pagerduty.com", False, "HTTP 500")):
            assert wd.ack_main(["cpu"]) == 1
        assert "PagerDuty acknowledge FAILED" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 2.13.0: runbook links
# ---------------------------------------------------------------------------

class TestRunbooks:

    def test_runbook_for(self):
        from monitor.watchdog import runbook_for
        cfg = WatchdogConfig(runbooks={"disk": "https://wiki/disk", "MEM": "https://wiki/mem",
                                       "default": "https://wiki/oncall"})
        assert runbook_for(cfg, "disk") == "https://wiki/disk"
        assert runbook_for(cfg, "memory") == "https://wiki/mem"
        assert runbook_for(cfg, "network") == "https://wiki/oncall"
        assert runbook_for(WatchdogConfig(), "disk") == ""

    def test_alert_and_report_include_runbook(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        cfg = WatchdogConfig(runbooks={"cpu": "https://wiki/cpu-runbook"})
        notifier = Notifier(slack_webhook_url="https://hooks.slack.com/x")
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING), \
             patch.object(notifier, "send_alert") as mock_send:
            report = wd.run_once(cfg, notifier, quiet=True)
        assert "Runbook: https://wiki/cpu-runbook" in mock_send.call_args.kwargs["detail"]
        assert "## Runbook\nhttps://wiki/cpu-runbook" in report.read_text()

    def test_no_runbook_section_without_config(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        with patch.object(wd, "collect_metrics", return_value=_metrics_at("2026-01-01T10:00:00+00:00")), \
             patch.object(wd, "triage_with_claude", return_value=_P1_DIAGNOSIS), \
             patch("monitor.flapping.record_and_check", return_value=_NOT_FLAPPING):
            report = wd.run_once(WatchdogConfig(), Notifier(), quiet=True)
        assert "## Runbook" not in report.read_text()

    def test_p0_reminder_includes_runbook(self, tmp_path, monkeypatch):
        wd = _isolate_watchdog_paths(monkeypatch, tmp_path)
        wd._save_escalations({"hermes-ic-cpu": {
            "keys": ["cpu"], "category": "cpu", "first_seen": "2026-01-01T10:00:00+00:00",
            "last_notified": "2026-01-01T10:00:00+00:00", "reminders": 0, "report": "r.md",
        }})
        notifier = Notifier(pagerduty_routing_key="R0UTING-KEY")
        with patch.object(notifier, "send_alert") as mock_send:
            wd.check_p0_escalations(_metrics_at("2026-01-01T10:20:00+00:00"), {"cpu": True},
                                    WatchdogConfig(p0_renotify_minutes=15, runbooks={"default": "https://wiki/p0"}),
                                    notifier, quiet=True)
        assert "Runbook: https://wiki/p0" in mock_send.call_args.kwargs["detail"]

    def test_validate(self, tmp_path):
        p = tmp_path / "cfg.yaml"
        p.write_text("runbooks:\n  disk: https://wiki/disk\n  default: see #oncall\nnotify_on_recovery: true\n")
        assert validate_config(str(p)) == ([], [])
        p.write_text("runbooks:\n  kubernetes: https://x\nnotify_on_recovery: yes-please\n")
        errors, warnings = validate_config(str(p))
        assert any("notify_on_recovery" in e for e in errors)
        assert any("kubernetes" in w for w in warnings)
        p.write_text("runbooks: [a, b]\n")
        assert any("'runbooks' must map" in e for e in validate_config(str(p))[0])


class TestStateIsolation:

    def test_conftest_redirects_every_state_file(self):
        from pathlib import Path as _Path

        import monitor.baseline as baseline
        import monitor.flapping as flapping
        import monitor.forecast as fc
        import monitor.incident_db as idb
        import monitor.maintenance as mnt
        import monitor.watchdog as wd
        home = _Path.home() / ".hermes"
        for value in (wd.HISTORY_LOG, wd.OPEN_INCIDENTS_FILE, wd.ACKS_FILE, wd.RECOVERIES_LOG,
                      wd.OPEN_SINCE_FILE, idb.DB_PATH, baseline.BASELINE_FILE, flapping.FREQUENCY_FILE,
                      fc.DISK_HISTORY_FILE, mnt.MAINTENANCE_FILE):
            assert home not in value.parents, value
