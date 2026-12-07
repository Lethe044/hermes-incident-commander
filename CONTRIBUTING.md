# Contributing to Hermes Incident Commander

Contributions are welcome - new incident scenarios, notifier integrations,
dashboard improvements, or bug fixes. See [ROADMAP.md](ROADMAP.md) for a
running list of ideas if you're looking for something to work on.

## Getting set up

```bash
git clone https://github.com/Lethe044/hermes-incident-commander.git
cd hermes-incident-commander
pip install -e ".[dev]"
```

## Running checks locally

```bash
# Fast - no API key, no dependencies beyond requirements.txt
python environments/incident_env.py --smoke-test

# Full suite
pytest tests/ -v

# Lint
ruff check .
```

## Adding a new incident scenario

1. Add an `IncidentScenario` entry to `INCIDENT_SCENARIOS` in
   `environments/incident_env.py`. Every scenario needs:
   - a unique, lowercase, hyphenated `id`
   - a valid `severity` (`P0`–`P3`)
   - `setup_commands` that only ever touch `/tmp` or best-effort-installed
     packages, wrapped so they degrade gracefully (`|| true`) on systems
     where the tooling isn't available
   - `success_criteria` (and optionally `partial_criteria`) as bash one-liners
     that exit 0 when - and only when - the incident is actually resolved
2. If it's a common enough scenario, add a matching entry to
   `DEMO_SCENARIOS` in `demo/demo_incident.py` so it's runnable standalone.
3. Add/extend a test in `tests/test_incident_env.py` if you're introducing a
   new category.
4. Run `pytest tests/ -v` - `test_setup_commands_are_valid_bash_syntax` and
   `test_success_criteria_are_valid_bash_syntax` will catch syntax mistakes.

## Adding a new notifier / integration

See `monitor/notifier.py` - add a new `send_*` method or a new webhook type,
keep it dependency-free (stdlib `urllib` only) if possible, and add a test
in `tests/test_monitor.py` that mocks the HTTP call (no real network access
in tests).

## Code style

- Python 3.10+, type hints where practical.
- Keep new runtime dependencies to a minimum - this project intentionally
  stays lightweight so the standalone tools (`monitor/`) work with just
  `pip install psutil anthropic pyyaml`.
- Run `ruff check .` before opening a PR.

## Pull requests

Please fill out the PR template checklist. Small, focused PRs are easier to
review and merge quickly.

## Releasing (maintainers)

Everything after the GitHub Release is automated:

1. Bump `version` in `pyproject.toml`, `__version__` in
   `monitor/__init__.py` and the image tag in
   `deploy/kubernetes/hermes-watchdog.yaml` (tests fail if any of them
   differ), and add a `## [X.Y.Z]` entry to `CHANGELOG.md` (a test fails
   if it's missing).
2. Push to `main` and wait for the **CI** and **Docker** workflows to be
   green.
3. Publish a GitHub Release with tag `vX.Y.Z`. That triggers:
   - `.github/workflows/publish.yml` - checks the tag matches
     `pyproject.toml`, builds the sdist + wheel, smoke-tests the wheel in a
     clean virtualenv, and uploads to PyPI.
   - `.github/workflows/docker.yml` - builds and smoke-tests the image, then
     pushes `ghcr.io/<owner>/hermes-incident-commander:X.Y.Z`, `:X.Y` and
     `:latest` for linux/amd64 and linux/arm64.

### One-time PyPI setup (Trusted Publishing)

No PyPI API token is stored in the repository. Instead, before the first
release, register this repository as a trusted publisher:

1. Sign in at <https://pypi.org>, open *Your account > Publishing*, and
   under *Add a new pending publisher* fill in:
   - PyPI project name: `hermes-incident-commander`
   - Owner: `Lethe044`, Repository: `hermes-incident-commander`
   - Workflow name: `publish.yml`
   - Environment name: `pypi`
2. In the GitHub repository, create an environment named `pypi`
   (*Settings > Environments > New environment*). Optionally add yourself
   as a required reviewer so every upload needs a click.

### One-time GHCR setup

None needed to publish - the workflow uses its own `GITHUB_TOKEN`. After
the first image is pushed, open the package on your GitHub profile
(*Packages > hermes-incident-commander > Package settings*) and set its
visibility to **Public** so `docker pull` works without logging in.
