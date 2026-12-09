"""
Project-level checks: documentation stays in sync with the code, release
and CI hardening stays in place, and the repository keeps the files GitHub
and PyPI rely on. These are cheap, run without network access, and exist so
that a new config key, CLI flag or metric can't ship undocumented.
"""

from __future__ import annotations

import dataclasses
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _argparse_flags(module: str) -> set[str]:
    out = subprocess.run(
        [sys.executable, "-m", module, "--help"], capture_output=True, text=True, cwd=ROOT, check=True,
    ).stdout
    return set(re.findall(r"(--[a-z][a-z0-9-]+)", out)) - {"--help"}


class TestDocsMatchCode:

    def test_every_config_key_is_in_the_configuration_reference(self):
        from monitor.watchdog import WatchdogConfig
        reference = (DOCS / "configuration.md").read_text()
        documented = set(re.findall(r"^\| `([a-z_0-9]+)` \|", reference, re.MULTILINE))
        fields = {f.name for f in dataclasses.fields(WatchdogConfig)}
        assert fields - documented == set(), f"undocumented config keys: {sorted(fields - documented)}"
        assert documented - fields == set(), f"documented keys that don't exist: {sorted(documented - fields)}"

    def test_configuration_defaults_match_the_code(self):
        from monitor.watchdog import WatchdogConfig
        reference = (DOCS / "configuration.md").read_text()
        defaults = dict(re.findall(r"^\| `([a-z_0-9]+)` \| `([^`]*)` \|", reference, re.MULTILINE))
        cfg = WatchdogConfig()
        for key, shown in defaults.items():
            actual = getattr(cfg, key)
            if isinstance(actual, bool):
                expected = "true" if actual else "false"
            elif isinstance(actual, str):
                expected = actual if actual else '""'
            elif isinstance(actual, list):
                expected = "[" + ", ".join(actual) + "]"
            elif isinstance(actual, dict):
                expected = "{}" if not actual else None
            else:
                expected = str(actual)
            if expected is not None:
                assert shown == expected, f"{key}: docs say {shown!r}, code default is {expected!r}"

    def test_every_environment_variable_is_documented(self):
        source = "\n".join(p.read_text() for p in (ROOT / "monitor").glob("*.py"))
        used = set(re.findall(r'"([A-Z][A-Z0-9_]+(?:_URL|_KEY|_FORMAT|_TEMPLATE))"', source))
        reference = (DOCS / "configuration.md").read_text()
        missing = sorted(v for v in used if f"`{v}`" not in reference)
        assert not missing, f"environment variables missing from docs/configuration.md: {missing}"
        env_example = _read(".env.example")
        assert not [v for v in used if v not in env_example], "every variable should also be in .env.example"

    def test_every_watchdog_flag_is_in_the_cli_reference(self):
        cli = (DOCS / "cli.md").read_text()
        missing = sorted(f for f in _argparse_flags("monitor.watchdog") if f"`{f}" not in cli)
        assert not missing, f"watchdog flags missing from docs/cli.md: {missing}"

    def test_every_incident_db_flag_is_in_the_cli_reference(self):
        cli = (DOCS / "cli.md").read_text()
        missing = sorted(f for f in _argparse_flags("monitor.incident_db") if f"`{f}" not in cli)
        assert not missing, f"incident_db flags missing from docs/cli.md: {missing}"

    def test_every_hermes_ic_command_is_in_the_cli_reference(self):
        from monitor.cli import COMMANDS
        cli = (DOCS / "cli.md").read_text()
        for command in [*COMMANDS, "version"]:
            assert f"`hermes-ic {command}`" in cli, command

    def test_every_exported_metric_is_in_the_metrics_page(self):
        from monitor import prometheus_exporter as pe
        from monitor.watchdog import Metrics, WatchdogConfig
        m = Metrics(
            timestamp="t", cpu_percent=1, mem_percent=1, disk_percent=1, failed_services=[],
            check_results=[
                {"name": "w", "type": "http", "ok": True, "latency_seconds": 0.1},
                {"name": "c", "type": "tls", "ok": True, "latency_seconds": 0.1, "expires_in_days": 9.0},
            ],
            extra_disks=[{"path": "/var", "percent": 5.0, "threshold": 90.0}],
            disk_forecasts={"/var": 30.0},
        )
        pe.update_latest_metrics(m, m.breaches(WatchdogConfig()))
        exported = set(re.findall(r"^# TYPE (hermes_watchdog_\w+)", pe.render_prometheus_text(), re.MULTILINE))
        page = (DOCS / "metrics.md").read_text()
        missing = sorted(name for name in exported if f"`{name}" not in page)
        assert not missing, f"metrics missing from docs/metrics.md: {missing}"

    def test_every_docs_page_is_in_the_navigation(self):
        nav = yaml.load((ROOT / "mkdocs.yml").read_text(), Loader=yaml.BaseLoader)["nav"]
        listed: set[str] = set()

        def walk(node):
            if isinstance(node, list):
                for item in node:
                    walk(item)
            elif isinstance(node, dict):
                for value in node.values():
                    walk(value)
            else:
                listed.add(node)

        walk(nav)
        pages = {p.name for p in DOCS.glob("*.md")}
        assert pages == listed, f"not in nav: {sorted(pages - listed)}, missing files: {sorted(listed - pages)}"

    def test_yaml_examples_in_docs_and_readme_parse(self):
        for path in [ROOT / "README.md", *DOCS.glob("*.md")]:
            for block in re.findall(r"```yaml\n(.*?)```", path.read_text(), re.S):
                yaml.safe_load(block)

    def test_readme_example_config_is_valid(self, tmp_path):
        from monitor.watchdog import validate_config
        readme = _read("README.md")
        block = readme.split("## A config that pays for itself")[1].split("```yaml\n")[1].split("```")[0]
        path = tmp_path / "readme.yaml"
        path.write_text(block)
        assert validate_config(str(path)) == ([], [])


class TestReadmeRendersEverywhere:

    def test_no_relative_links_or_images(self):
        """PyPI renders README.md too, where relative links and images break."""
        readme = _read("README.md")
        targets = re.findall(r"\]\(([^)\s]+)\)", readme) + re.findall(r'(?:src|href|srcset)="([^"]+)"', readme)
        relative = [t for t in targets if not t.startswith(("http://", "https://", "#", "mailto:"))]
        assert relative == [], relative

    def test_readme_assets_exist(self):
        readme = _read("README.md")
        for asset in re.findall(r"/main/(docs/assets/[\w.-]+)", readme):
            assert (ROOT / asset).is_file(), asset


class TestCommunityAndReleaseFiles:

    def test_github_community_files_exist(self):
        for path in ("SECURITY.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "LICENSE",
                     ".github/CODEOWNERS", ".github/PULL_REQUEST_TEMPLATE.md",
                     ".github/ISSUE_TEMPLATE/bug_report.yml", ".github/ISSUE_TEMPLATE/feature_request.yml",
                     ".github/ISSUE_TEMPLATE/config.yml", ".github/dependabot.yml"):
            assert (ROOT / path).is_file(), path

    def test_social_preview_fits_github_limits(self):
        data = (DOCS / "assets" / "social-preview.png").read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n"
        width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        assert (width, height) == (1280, 640)
        assert len(data) < 1024 * 1024  # GitHub rejects social previews over 1 MB

    def test_animated_demo_respects_reduced_motion(self):
        svg = (DOCS / "assets" / "demo.svg").read_text()
        assert "@keyframes" in svg and "prefers-reduced-motion" in svg


class TestWorkflowHardening:

    WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    def test_every_action_is_pinned_to_a_commit_sha(self):
        unpinned = []
        for wf in self.WORKFLOWS:
            for ref in re.findall(r"uses:\s*([^\s#]+)", wf.read_text()):
                if ref.startswith("./"):
                    continue
                if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref):
                    unpinned.append(f"{wf.name}: {ref}")
        assert unpinned == [], unpinned

    def test_every_workflow_sets_default_permissions(self):
        for wf in self.WORKFLOWS:
            data = yaml.load(wf.read_text(), Loader=yaml.BaseLoader)
            assert "permissions" in data, f"{wf.name} has no top-level permissions"
            perms = data["permissions"]
            assert perms in ("read-all", {"contents": "read"}), f"{wf.name}: {perms}"

    def test_ci_tests_every_supported_python(self):
        ci = yaml.load((ROOT / ".github" / "workflows" / "ci.yml").read_text(), Loader=yaml.BaseLoader)
        matrix = ci["jobs"]["test"]["strategy"]["matrix"]["python-version"]
        classifiers = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', _read("pyproject.toml"))
        assert sorted(matrix) == sorted(classifiers)

    def test_releases_are_attested_and_signed(self):
        publish = _read(".github/workflows/publish.yml")
        docker = _read(".github/workflows/docker.yml")
        assert "attestations: true" in publish and "id-token: write" in publish
        assert "sbom: true" in docker and "provenance: mode=max" in docker and "cosign sign" in docker

    def test_docs_dependencies_are_pinned_consistently(self):
        pins = dict(re.findall(r"^([\w-]+)==([\d.]+)$", _read("requirements-docs.txt"), re.MULTILINE))
        assert set(pins) == {"mkdocs", "mkdocs-material"}
        pyproject = _read("pyproject.toml")
        for name, version in pins.items():
            assert f'"{name}=={version}"' in pyproject, name


class TestCoverageBadge:

    def _run(self, tmp_path, percent):
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import coverage_badge
        finally:
            sys.path.pop(0)
        report = tmp_path / "coverage.json"
        report.write_text(json.dumps({"totals": {"percent_covered": percent}}))
        out = tmp_path / "badges" / "coverage.json"
        assert coverage_badge.main([str(report), str(out)]) == 0
        return json.loads(out.read_text())

    def test_badge_format_and_colors(self, tmp_path):
        assert self._run(tmp_path, 91.2) == {
            "schemaVersion": 1, "label": "coverage", "message": "91%", "color": "brightgreen",
        }
        assert self._run(tmp_path, 84.6)["color"] == "green"
        assert self._run(tmp_path, 55.0)["color"] == "red"

    def test_usage_error(self, capsys):
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import coverage_badge
        finally:
            sys.path.pop(0)
        assert coverage_badge.main([]) == 2
