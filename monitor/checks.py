"""
Hermes Incident Commander - Endpoint & Process Checks
========================================================
Synthetic checks the watchdog runs on every poll, next to CPU/memory/disk
and systemd units:

    http_checks:        GET a URL; healthy if the status code is expected
                        (default: any 2xx/3xx) and, optionally, the body
                        contains a given string.
    tcp_checks:         open a TCP connection to host:port (a database, a
                        cache, an SMTP relay...).
    tls_checks:         complete a TLS handshake (certificate verified as
                        usual) and fail when the certificate expires within
                        `warn_days` days (default 14).
    dns_checks:         resolve a hostname; optionally require specific
                        addresses in the answer.
    watched_processes:  a process with this name must be running - for
                        hosts or containers without systemd.

All read-only: an HTTP check only ever sends a GET with no body, a TCP check
only opens and closes a connection, and process checks only list running
processes. Uses only the Python standard library (plus psutil, which the
watchdog already requires, for process listing). No new dependency.
"""

from __future__ import annotations

import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_BODY_BYTES = 1024 * 1024  # how much of a response `contains` looks at
MAX_PARALLEL_CHECKS = 8
MAX_CHECK_TIMEOUT_SECONDS = 60
DEFAULT_TLS_WARN_DAYS = 14
CHECK_TYPES = ("http", "tcp", "tls", "dns")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Used when a check sets follow_redirects: false, so a 301/302 is
    reported as-is instead of being followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _timeout(check: dict[str, Any]) -> float:
    value = check.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return DEFAULT_TIMEOUT_SECONDS
    return float(min(value, MAX_CHECK_TIMEOUT_SECONDS))


def _status_ok(status: int, expect: Any) -> bool:
    if expect is None:
        return 200 <= status < 400
    if isinstance(expect, int) and not isinstance(expect, bool):
        return status == expect
    if isinstance(expect, list):
        return status in expect
    return 200 <= status < 400


def check_name(check: dict[str, Any], kind: str) -> str:
    name = check.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    if kind == "http":
        return str(check.get("url", "http-check"))
    if kind == "dns":
        return f"dns:{check.get('hostname', '?')}"
    if kind == "tls":
        return f"tls:{check.get('host', '?')}:{check.get('port', 443)}"
    return f"{check.get('host', 'tcp-check')}:{check.get('port', '?')}"


def run_http_check(check: dict[str, Any], _opener: Any = None) -> dict[str, Any]:
    """Runs one HTTP check. Never raises - any failure (DNS, refused,
    timeout, TLS, unexpected status, missing text) becomes ok=False with a
    short human-readable `detail`."""
    from monitor import __version__

    name = check_name(check, "http")
    result: dict[str, Any] = {"name": name, "type": "http", "ok": False, "latency_seconds": None, "detail": ""}
    url = check.get("url")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        result["detail"] = "invalid url (must start with http:// or https://)"
        return result

    if _opener is not None:
        opener = _opener
    elif check.get("follow_redirects", True) is False:
        opener = urllib.request.build_opener(_NoRedirect)
    else:
        opener = urllib.request.build_opener()
    request = urllib.request.Request(
        url, headers={"User-Agent": f"hermes-incident-commander/{__version__} (health check)"}, method="GET",
    )
    start = time.monotonic()
    status: int | None = None
    body = b""
    try:
        with opener.open(request, timeout=_timeout(check)) as resp:
            status = resp.status
            if check.get("contains"):
                body = resp.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        result["latency_seconds"] = round(time.monotonic() - start, 3)
        result["detail"] = f"request failed: {reason}"[:200]
        return result
    result["latency_seconds"] = round(time.monotonic() - start, 3)

    if not _status_ok(status, check.get("expect_status")):
        expected = check.get("expect_status", "2xx/3xx")
        result["detail"] = f"HTTP {status} (expected {expected})"
        return result

    needle = check.get("contains")
    if needle and str(needle) not in body.decode("utf-8", errors="replace"):
        result["detail"] = f"HTTP {status} but response does not contain {str(needle)[:60]!r}"
        return result

    result["ok"] = True
    result["detail"] = f"HTTP {status}"
    return result


def run_tcp_check(check: dict[str, Any]) -> dict[str, Any]:
    """Opens (and immediately closes) a TCP connection. Never raises."""
    name = check_name(check, "tcp")
    result: dict[str, Any] = {"name": name, "type": "tcp", "ok": False, "latency_seconds": None, "detail": ""}
    host, port = check.get("host"), check.get("port")
    if not isinstance(host, str) or not host or isinstance(port, bool) or not isinstance(port, int) \
            or not 1 <= port <= 65535:
        result["detail"] = "invalid host/port"
        return result
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=_timeout(check)):
            pass
    except OSError as exc:
        result["latency_seconds"] = round(time.monotonic() - start, 3)
        result["detail"] = f"connection failed: {exc}"[:200]
        return result
    result["latency_seconds"] = round(time.monotonic() - start, 3)
    result["ok"] = True
    result["detail"] = "connected"
    return result


def run_tls_check(check: dict[str, Any], _now: float | None = None) -> dict[str, Any]:
    """Completes a TLS handshake with normal certificate verification
    (system trust store, or `ca_file` for an internal CA) and SNI, then
    fails if the certificate expires within `warn_days` days. A handshake
    or verification failure is a failure too. Never raises. The result
    carries `expires_in_days` (None when unknown). `_now` is for tests."""
    name = check_name(check, "tls")
    result: dict[str, Any] = {
        "name": name, "type": "tls", "ok": False, "latency_seconds": None, "detail": "", "expires_in_days": None,
    }
    host, port = check.get("host"), check.get("port", 443)
    if not isinstance(host, str) or not host or isinstance(port, bool) or not isinstance(port, int) \
            or not 1 <= port <= 65535:
        result["detail"] = "invalid host/port"
        return result
    warn_days = check.get("warn_days", DEFAULT_TLS_WARN_DAYS)
    if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 0:
        warn_days = DEFAULT_TLS_WARN_DAYS
    server_name = check.get("server_name") or host

    start = time.monotonic()
    try:
        context = ssl.create_default_context(cafile=check.get("ca_file") or None)
        with socket.create_connection((host, port), timeout=_timeout(check)) as sock, \
                context.wrap_socket(sock, server_hostname=server_name) as tls:
            cert = tls.getpeercert() or {}
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["latency_seconds"] = round(time.monotonic() - start, 3)
        reason = getattr(exc, "verify_message", None) or getattr(exc, "reason", None) or exc
        result["detail"] = f"TLS handshake failed: {reason}"[:200]
        return result
    result["latency_seconds"] = round(time.monotonic() - start, 3)

    not_after = cert.get("notAfter")
    if not not_after:
        result["detail"] = "certificate has no expiry date"
        return result
    expires_at = ssl.cert_time_to_seconds(not_after)
    now = _now if _now is not None else time.time()
    days_left = (expires_at - now) / 86400
    result["expires_in_days"] = round(days_left, 1)
    expiry_date = time.strftime("%Y-%m-%d", time.gmtime(expires_at))
    if days_left < 0:
        result["detail"] = f"certificate EXPIRED {abs(days_left):.0f} day(s) ago ({expiry_date})"
    elif days_left <= warn_days:
        result["detail"] = f"certificate expires in {days_left:.0f} day(s) ({expiry_date}), warn_days={warn_days}"
    else:
        result["ok"] = True
        result["detail"] = f"certificate valid for {days_left:.0f} more day(s) ({expiry_date})"
    return result


def run_dns_check(check: dict[str, Any], _resolve: Any = None) -> dict[str, Any]:
    """Resolves `hostname` (IPv4 and IPv6, via the system resolver). Fails
    if it doesn't resolve or, when `expect` is given, if any expected
    address is missing from the answer. Never raises. `_resolve` is for
    tests."""
    name = check_name(check, "dns")
    result: dict[str, Any] = {"name": name, "type": "dns", "ok": False, "latency_seconds": None, "detail": ""}
    hostname = check.get("hostname")
    if not isinstance(hostname, str) or not hostname:
        result["detail"] = "invalid hostname"
        return result
    resolve = _resolve or socket.getaddrinfo
    start = time.monotonic()
    try:
        answers = sorted({info[4][0] for info in resolve(hostname, None, 0, socket.SOCK_STREAM)})
    except (OSError, UnicodeError) as exc:
        result["latency_seconds"] = round(time.monotonic() - start, 3)
        result["detail"] = f"does not resolve: {exc}"[:200]
        return result
    result["latency_seconds"] = round(time.monotonic() - start, 3)
    expect = check.get("expect")
    expected = [expect] if isinstance(expect, str) else (expect if isinstance(expect, list) else [])
    missing = [a for a in expected if a not in answers]
    shown = ", ".join(answers[:4]) + (" ..." if len(answers) > 4 else "")
    if missing:
        result["detail"] = f"resolves to {shown} - missing expected {', '.join(map(str, missing))}"
        return result
    result["ok"] = True
    result["detail"] = f"resolves to {shown}"
    return result


def run_checks(
    http_checks: list[Any],
    tcp_checks: list[Any],
    tls_checks: list[Any] | None = None,
    dns_checks: list[Any] | None = None,
) -> list[dict[str, Any]]:
    """Runs every configured HTTP, TCP, TLS and DNS check in parallel
    (bounded), so a few slow endpoints can't stretch a poll by the sum of
    their timeouts. Malformed entries are skipped. Results keep config
    order (http, tcp, tls, dns)."""
    jobs: list[tuple[Any, dict[str, Any]]] = []
    for fn, checks in ((run_http_check, http_checks), (run_tcp_check, tcp_checks),
                       (run_tls_check, tls_checks), (run_dns_check, dns_checks)):
        for check in checks if isinstance(checks, list) else []:
            if isinstance(check, dict):
                jobs.append((fn, check))
    if not jobs:
        return []
    with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL_CHECKS, len(jobs))) as pool:
        futures = [pool.submit(fn, check) for fn, check in jobs]
        return [f.result() for f in futures]


def find_missing_processes(names: list[Any], process_iter: Any = None) -> list[str]:
    """Returns the entries of `names` with no running process. A process
    matches if its name, or the basename of its executable (argv[0]),
    equals the entry - so both "postgres" and "gunicorn" work even when
    the latter shows up as "python3" in the process name."""
    wanted = [n for n in names if isinstance(n, str) and n] if isinstance(names, list) else []
    if not wanted:
        return []
    if process_iter is None:
        import psutil
        process_iter = psutil.process_iter
    running: set[str] = set()
    for proc in process_iter(["name", "cmdline"]):
        info = getattr(proc, "info", None) or {}
        if info.get("name"):
            running.add(info["name"])
        cmdline = info.get("cmdline") or []
        if cmdline:
            running.add(os.path.basename(str(cmdline[0])))
    return [n for n in wanted if n not in running]


def validate_checks(
    http_checks: Any,
    tcp_checks: Any,
    watched_processes: Any,
    errors: list[str],
    warnings: list[str],
    tls_checks: Any = None,
    dns_checks: Any = None,
) -> None:
    """Config validation for --validate-config (pure: appends to the given
    lists, never raises or prints)."""
    names: dict[str, str] = {}

    def _common(label: str, check: dict[str, Any], kind: str) -> None:
        timeout = check.get("timeout_seconds")
        if timeout is not None and (
            isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0
        ):
            errors.append(f"'{label}.timeout_seconds' must be a positive number, got {timeout!r}")
        elif isinstance(timeout, (int, float)) and timeout > MAX_CHECK_TIMEOUT_SECONDS:
            warnings.append(f"'{label}.timeout_seconds' is capped at {MAX_CHECK_TIMEOUT_SECONDS}s")
        name = check_name(check, kind)
        if name in names:
            errors.append(f"'{label}' has the same name as {names[name]} ('{name}') - check names must be unique")
        else:
            names[name] = f"'{label}'"

    if not isinstance(http_checks, list):
        errors.append("'http_checks' must be a list of {url, name?, expect_status?, contains?, timeout_seconds?}")
    else:
        for i, check in enumerate(http_checks):
            label = f"http_checks[{i}]"
            if not isinstance(check, dict):
                errors.append(f"'{label}' must be a mapping with a 'url' key")
                continue
            url = check.get("url")
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                errors.append(f"'{label}.url' must start with http:// or https://, got {url!r}")
            expect = check.get("expect_status")
            if expect is not None:
                codes = expect if isinstance(expect, list) else [expect]
                if not codes or not all(
                    isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in codes
                ):
                    errors.append(f"'{label}.expect_status' must be an HTTP status code or a list of them")
            if "contains" in check and not isinstance(check["contains"], str):
                errors.append(f"'{label}.contains' must be a string")
            if "follow_redirects" in check and not isinstance(check["follow_redirects"], bool):
                errors.append(f"'{label}.follow_redirects' must be true or false")
            for key in check:
                if key not in {"name", "url", "expect_status", "contains", "timeout_seconds", "follow_redirects"}:
                    warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
            _common(label, check, "http")

    if not isinstance(tcp_checks, list):
        errors.append("'tcp_checks' must be a list of {host, port, name?, timeout_seconds?}")
    else:
        for i, check in enumerate(tcp_checks):
            label = f"tcp_checks[{i}]"
            if not isinstance(check, dict):
                errors.append(f"'{label}' must be a mapping with 'host' and 'port' keys")
                continue
            if not isinstance(check.get("host"), str) or not check.get("host"):
                errors.append(f"'{label}.host' must be a non-empty string")
            port = check.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                errors.append(f"'{label}.port' must be an integer between 1 and 65535, got {port!r}")
            for key in check:
                if key not in {"name", "host", "port", "timeout_seconds"}:
                    warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
            _common(label, check, "tcp")

    if tls_checks is not None:
        if not isinstance(tls_checks, list):
            errors.append("'tls_checks' must be a list of {host, port?, name?, warn_days?, server_name?, ca_file?, timeout_seconds?}")
        else:
            for i, check in enumerate(tls_checks):
                label = f"tls_checks[{i}]"
                if not isinstance(check, dict):
                    errors.append(f"'{label}' must be a mapping with a 'host' key")
                    continue
                if not isinstance(check.get("host"), str) or not check.get("host"):
                    errors.append(f"'{label}.host' must be a non-empty string")
                port = check.get("port", 443)
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    errors.append(f"'{label}.port' must be an integer between 1 and 65535, got {port!r}")
                warn_days = check.get("warn_days", DEFAULT_TLS_WARN_DAYS)
                if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 0:
                    errors.append(f"'{label}.warn_days' must be an integer >= 0, got {warn_days!r}")
                ca_file = check.get("ca_file")
                if ca_file is not None and (not isinstance(ca_file, str) or not os.path.isfile(ca_file)):
                    warnings.append(f"'{label}.ca_file' {ca_file!r} does not exist on this host")
                if "server_name" in check and not isinstance(check["server_name"], str):
                    errors.append(f"'{label}.server_name' must be a string")
                for key in check:
                    if key not in {"name", "host", "port", "warn_days", "server_name", "ca_file", "timeout_seconds"}:
                        warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
                _common(label, check, "tls")

    if dns_checks is not None:
        if not isinstance(dns_checks, list):
            errors.append("'dns_checks' must be a list of {hostname, expect?, name?}")
        else:
            for i, check in enumerate(dns_checks):
                label = f"dns_checks[{i}]"
                if not isinstance(check, dict):
                    errors.append(f"'{label}' must be a mapping with a 'hostname' key")
                    continue
                if not isinstance(check.get("hostname"), str) or not check.get("hostname"):
                    errors.append(f"'{label}.hostname' must be a non-empty string")
                expect = check.get("expect")
                if expect is not None and not (
                    isinstance(expect, str)
                    or (isinstance(expect, list) and expect and all(isinstance(a, str) and a for a in expect))
                ):
                    errors.append(f"'{label}.expect' must be an address or a non-empty list of addresses")
                if "timeout_seconds" in check:
                    warnings.append(
                        f"'{label}.timeout_seconds' is ignored - DNS lookups use the system resolver's timeout"
                    )
                for key in check:
                    if key not in {"name", "hostname", "expect", "timeout_seconds"}:
                        warnings.append(f"'{label}' has unknown key '{key}' (typo?) - it will be ignored")
                _common(label, check, "dns")

    if not isinstance(watched_processes, list) or not all(
        isinstance(p, str) and p for p in watched_processes
    ):
        errors.append("'watched_processes' must be a list of non-empty process names")
