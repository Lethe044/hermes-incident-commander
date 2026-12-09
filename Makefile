.PHONY: install install-dev smoke-test test coverage lint docs docs-serve dashboard watchdog demo

install:
	pip install -r requirements.txt psutil

install-dev:
	pip install -e ".[dev]"

smoke-test:
	python environments/incident_env.py --smoke-test

test:
	pytest tests/ -v

coverage:
	pytest tests/ --cov=monitor --cov-report=term-missing:skip-covered --cov-fail-under=85

lint:
	ruff check monitor/ environments/ demo/ --select F,E9
	ruff check . --exit-zero

docs:
	mkdocs build --strict

docs-serve:
	mkdocs serve

demo:
	python demo/demo_incident.py --scenario disk-full-logs

watchdog:
	python -m monitor.watchdog --once

dashboard:
	python -m monitor.dashboard --open
