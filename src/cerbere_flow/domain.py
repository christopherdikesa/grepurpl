"""Conservative external web-surface assessment for an explicitly supplied domain.

The built-in check requests only the supplied origin. The optional ZAP baseline engine
uses a bounded passive spider; active scanning, payload injection and exploit attempts
are disabled. Deployments must enforce outbound network policy at the worker/container
boundary to prevent SSRF and DNS rebinding.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from cerbere_flow.engines import EngineResult, _digest
from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity

TIMEOUT = httpx.Timeout(12.0, connect=5.0)
MAX_BODY_BYTES = 256_000


def normalize_domain_url(value: str) -> tuple[str, str]:
    """Accept only a public HTTP(S) origin; reject credentials, IP literals and custom ports."""
    raw = value.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid domain URL")
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS domain URLs are supported")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Domain URL must not contain credentials")
    if parsed.port not in (None, 80, 443):
        raise ValueError("Custom ports are not supported")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if host in {"localhost", "localhost.localdomain"} or "." not in host:
        raise ValueError("A public fully-qualified domain is required")
    if host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
        raise ValueError("Private or reserved domain suffixes are not allowed")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Use a public DNS hostname, not an IP address")
    origin = urlunsplit((parsed.scheme.lower(), host, "/", "", ""))
    return origin, host


def _assert_public_dns(host: str) -> None:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Domain DNS lookup failed") from exc
    addresses = {record[4][0] for record in records}
    if not addresses:
        raise ValueError("Domain has no DNS addresses")
    for raw in addresses:
        address = ipaddress.ip_address(raw)
        if not address.is_global:
            raise ValueError("Domain resolves to a non-public IP address; scan refused")


def _finding(host: str, commit_sha: str, rule: str, severity: Severity,
             description: str, evidence_text: str) -> Finding:
    digest = hashlib.sha256(f"{host}|{rule}|{evidence_text}".encode()).hexdigest()
    return Finding(
        finding_id="sha256:" + digest,
        title=rule,
        severity=severity,
        status=FindingStatus.DETECTED,
        description=description,
        evidence=Evidence(
            source="grepurpl-domain",
            rule_id=rule,
            scanner_version="builtin-1",
            commit_sha=commit_sha,
            evidence_hash="sha256:" + digest,
            fingerprint="sha256:" + digest,
        ),
    )


def scan_domain(url: str, *, commit_sha: str, client: httpx.Client | None = None) -> EngineResult:
    """Inspect basic HTTPS/HTTP response hardening for a single origin."""
    if os.environ.get("GREPURPL_DOMAIN_SCAN_EGRESS_GUARD") != "1":
        return EngineResult(
            "domain_surface", "builtin-1", "unavailable", (),
            "Domain scanning is disabled until the worker outbound network policy is configured.",
        )
    try:
        origin, host = normalize_domain_url(url)
        _assert_public_dns(host)
    except ValueError as exc:
        return EngineResult("domain_surface", "builtin-1", "error", (), str(exc))

    own_client = client is None
    findings: list[Finding] = []
    try:
        session = client or httpx.Client(
            timeout=TIMEOUT, follow_redirects=False, trust_env=False,
            headers={"User-Agent": "GrePurpl-Security-Audit/1.0"},
            verify=True,
        )
        with session.stream("GET", origin) as response:
            # Read only a bounded prefix; the page body is not stored or parsed.
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total >= MAX_BODY_BYTES:
                    break
            headers = response.headers
            https = urlsplit(origin).scheme == "https"
            checks = (
                ("http.hsts-missing", Severity.MEDIUM,
                 "HTTPS response does not include Strict-Transport-Security.",
                 https and "strict-transport-security" not in headers),
                ("http.csp-missing", Severity.MEDIUM,
                 "Response does not include Content-Security-Policy.",
                 "content-security-policy" not in headers),
                ("http.nosniff-missing", Severity.LOW,
                 "Response does not set X-Content-Type-Options: nosniff.",
                 headers.get("x-content-type-options", "").lower() != "nosniff"),
                ("http.frame-protection-missing", Severity.LOW,
                 "Response has neither X-Frame-Options nor a CSP frame-ancestors directive.",
                 "x-frame-options" not in headers
                 and "frame-ancestors" not in headers.get("content-security-policy", "").lower()),
                ("http.referrer-policy-missing", Severity.LOW,
                 "Response does not define a Referrer-Policy.",
                 "referrer-policy" not in headers),
                ("http.permissions-policy-missing", Severity.INFO,
                 "Response does not define a Permissions-Policy.",
                 "permissions-policy" not in headers),
                ("http.server-version-disclosure", Severity.LOW,
                 "Server response discloses a server banner that may reveal "
                 "implementation details.",
                 bool(headers.get("server", "").strip())),
                ("http.powered-by-disclosure", Severity.LOW,
                 "X-Powered-By discloses application technology.",
                 bool(headers.get("x-powered-by", "").strip())),
            )
            for rule, severity, description, matched in checks:
                if matched:
                    findings.append(
                        _finding(host, commit_sha, rule, severity, description, "header-check")
                    )
            cookies = headers.get_list("set-cookie")
            for index, cookie in enumerate(cookies):
                lower = cookie.lower()
                if https and "; secure" not in lower:
                    findings.append(_finding(
                        host, commit_sha, "cookie.secure-missing", Severity.MEDIUM,
                        "A cookie set over HTTPS is missing the Secure attribute.",
                        f"cookie-{index}-secure",
                    ))
                if "; httponly" not in lower:
                    findings.append(_finding(
                        host, commit_sha, "cookie.httponly-missing", Severity.LOW,
                        "A cookie is missing the HttpOnly attribute.",
                        f"cookie-{index}-httponly",
                    ))
                if "samesite=" not in lower:
                    findings.append(_finding(
                        host, commit_sha, "cookie.samesite-missing", Severity.LOW,
                        "A cookie does not declare a SameSite policy.",
                        f"cookie-{index}-samesite",
                    ))
            if response.status_code >= 500:
                findings.append(_finding(
                    host, commit_sha, "http.server-error", Severity.INFO,
                    f"The supplied origin returned HTTP {response.status_code}.",
                    str(response.status_code),
                ))
            if response.is_redirect:
                location = response.headers.get("location", "")
                findings.append(_finding(
                    host, commit_sha, "http.redirect-not-followed", Severity.INFO,
                    "The origin redirects. GrePurpl did not follow the redirect; "
                    "assess the destination separately.",
                    location[:200],
                ))
        return EngineResult("domain_surface", "builtin-1", "success", tuple(findings))
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return EngineResult(
            "domain_surface", "builtin-1", "error", tuple(findings),
            f"Domain inspection could not be completed: {type(exc).__name__}",
        )
    finally:
        if own_client and "session" in locals():
            session.close()


def _zap_severity(raw: object) -> Severity:
    return {
        "0": Severity.INFO,
        "1": Severity.LOW,
        "2": Severity.MEDIUM,
        "3": Severity.HIGH,
        "4": Severity.CRITICAL,
    }.get(str(raw), Severity.UNKNOWN)


def parse_zap_payload(
    payload: dict[str, object],
    *,
    host: str,
    commit_sha: str,
    scanner_version: str,
) -> EngineResult:
    """Convert ZAP baseline JSON alerts to normalized findings; discard query values."""
    sites = payload.get("site")
    if not isinstance(sites, list):
        return EngineResult(
            "owasp_zap", scanner_version, "error", (),
            "Invalid ZAP report: site must be an array",
        )
    findings: dict[str, Finding] = {}
    malformed = 0
    for site in sites:
        if not isinstance(site, dict):
            malformed += 1
            continue
        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            malformed += 1
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                malformed += 1
                continue
            plugin_id = alert.get("pluginid")
            name = alert.get("alert")
            if not isinstance(plugin_id, str) or not isinstance(name, str):
                malformed += 1
                continue
            instances = alert.get("instances", [])
            instance = (
                instances[0]
                if isinstance(instances, list) and instances and isinstance(instances[0], dict)
                else {}
            )
            raw_uri = instance.get("uri", "")
            path = "/"
            if isinstance(raw_uri, str):
                try:
                    parsed = urlsplit(raw_uri)
                    path = parsed.path or "/"
                except ValueError:
                    path = "/"
            confidence = str(alert.get("confidence") or "Unknown")
            description = str(alert.get("desc") or alert.get("description") or name)[:3000]
            evidence_hash = _digest(f"zap|{host}|{plugin_id}|{path}|{confidence}")
            fingerprint = _digest(f"zap|{plugin_id}|{path}")
            cwe = alert.get("cweid")
            cwe_ids = (f"CWE-{cwe}",) if str(cwe).isdigit() and str(cwe) != "0" else ()
            findings.setdefault(evidence_hash, Finding(
                finding_id=evidence_hash,
                title=name[:300],
                severity=_zap_severity(alert.get("riskcode")),
                status=FindingStatus.DETECTED,
                description=description,
                evidence=Evidence(
                    source="owasp-zap", rule_id=plugin_id,
                    scanner_version=scanner_version, commit_sha=commit_sha,
                    evidence_hash=evidence_hash, file_path=path,
                    fingerprint=fingerprint,
                ),
                cwe_ids=cwe_ids,
            ))
    if malformed:
        return EngineResult(
            "owasp_zap", scanner_version, "partial_failure", tuple(findings.values()),
            f"ZAP report may be incomplete: {malformed} malformed record(s)",
        )
    return EngineResult("owasp_zap", scanner_version, "success", tuple(findings.values()))


def run_zap_baseline(
    url: str,
    *,
    commit_sha: str,
    timeout_seconds: int = 240,
    scanner_version: str = "2.17.1",
) -> EngineResult:
    """Run a bounded, passive ZAP spider against one exact host using a loopback-only API."""
    if os.environ.get("GREPURPL_DOMAIN_SCAN_EGRESS_GUARD") != "1":
        return EngineResult(
            "owasp_zap", scanner_version, "unavailable", (),
            "ZAP domain assessment is disabled until worker outbound network policy is configured.",
        )
    try:
        origin, host = normalize_domain_url(url)
        _assert_public_dns(host)
    except ValueError as exc:
        return EngineResult("owasp_zap", scanner_version, "error", (), str(exc))

    zap_binary = shutil.which("zap.sh")
    if zap_binary is None:
        return EngineResult(
            "owasp_zap", scanner_version, "unavailable", (),
            "OWASP ZAP runtime is not installed",
        )

    process: subprocess.Popen[bytes] | None = None
    scan_findings: tuple[Finding, ...] = ()
    try:
        with tempfile.TemporaryDirectory(prefix="grepurpl-zap-") as temporary:
            temp = Path(temporary)
            zap_home = temp / "zap-home"
            zap_home.mkdir(mode=0o700)
            log_path = temp / "zap.log"
            with log_path.open("wb") as log_handle:
                port_socket = socket.socket()
                try:
                    port_socket.bind(("127.0.0.1", 0))
                    port = int(port_socket.getsockname()[1])
                finally:
                    port_socket.close()

                api_key = secrets.token_urlsafe(32)
                command = [
                    zap_binary, "-daemon", "-host", "127.0.0.1", "-port", str(port),
                    "-config", f"api.key={api_key}",
                    "-config", "api.disablekey=false",
                    "-config", "api.addrs.addr.name=127.0.0.1",
                    "-config", "api.addrs.addr.regex=false",
                    "-config", "spider.maxDuration=1",
                    "-silent", "-dir", str(zap_home),
                ]
                child_env = {
                    "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                    "HOME": str(temp),
                    "LANG": "C.UTF-8",
                    "JAVA_TOOL_OPTIONS": "-Djava.awt.headless=true",
                }
                process = subprocess.Popen(
                    command,
                    cwd=temp,
                    env=child_env,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                api_base = f"http://127.0.0.1:{port}"
                client = httpx.Client(
                    timeout=httpx.Timeout(5.0, connect=2.0),
                    trust_env=False,
                )

                def api(
                    component: str, kind: str, operation: str, **params: str
                ) -> dict[str, Any]:
                    response = client.get(
                        f"{api_base}/JSON/{component}/{kind}/{operation}/",
                        params={"apikey": api_key, **params},
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if not isinstance(payload, dict):
                        raise ValueError("ZAP returned an invalid API response")
                    return payload

                try:
                    ready_deadline = time.monotonic() + 30
                    while time.monotonic() < ready_deadline:
                        if process.poll() is not None:
                            raise RuntimeError("ZAP process exited during startup")
                        try:
                            api("core", "view", "version")
                            break
                        except (httpx.HTTPError, ValueError):
                            time.sleep(1)
                    else:
                        raise TimeoutError("ZAP API did not become ready")

                    context_name = "GrePurpl"
                    api("context", "action", "newContext", contextName=context_name)
                    explicit_port = urlsplit(origin).port
                    port_pattern = (
                        re.escape(f":{explicit_port}")
                        if explicit_port is not None
                        else r"(?::(?:80|443))?"
                    )
                    scope_regex = (
                        rf"^https?://{re.escape(host)}{port_pattern}(?:/.*)?$"
                    )
                    api(
                        "context", "action", "includeInContext",
                        contextName=context_name, regex=scope_regex,
                    )
                    scan = api(
                        "spider", "action", "scan",
                        url=origin,
                        contextName=context_name,
                        subtreeOnly="true",
                        maxChildren="50",
                        recurse="true",
                    )
                    scan_id = str(scan.get("scan", "0"))
                    spider_deadline = time.monotonic() + min(90, timeout_seconds // 2)
                    while time.monotonic() < spider_deadline:
                        if process.poll() is not None:
                            raise RuntimeError("ZAP process exited during spider scan")
                        status = int(
                            api("spider", "view", "status", scanId=scan_id).get("status", "0")
                        )
                        if status >= 100:
                            break
                        time.sleep(1)
                    else:
                        raise TimeoutError("ZAP spider exceeded its one-minute scan window")

                    passive_deadline = time.monotonic() + min(90, timeout_seconds // 2)
                    while time.monotonic() < passive_deadline:
                        if process.poll() is not None:
                            raise RuntimeError("ZAP process exited during passive analysis")
                        pending = int(
                            api("pscan", "view", "recordsToScan").get("recordsToScan", "0")
                        )
                        if pending == 0:
                            break
                        time.sleep(1)
                    else:
                        raise TimeoutError("ZAP passive scan queue did not drain")

                    raw_alerts: list[dict[str, Any]] = []
                    page_size = 500
                    for offset in range(0, 2000, page_size):
                        page = api(
                            "core", "view", "alerts",
                            baseurl=origin, start=str(offset), count=str(page_size),
                        ).get("alerts", [])
                        if not isinstance(page, list):
                            raise ValueError("ZAP returned an invalid alerts collection")
                        raw_alerts.extend(item for item in page if isinstance(item, dict))
                        if len(page) < page_size:
                            break
                    truncated = len(raw_alerts) >= 2000
                    scoped_alerts = []
                    for item in raw_alerts:
                        raw_alert_url = item.get("url")
                        if not isinstance(raw_alert_url, str):
                            continue
                        try:
                            if urlsplit(raw_alert_url).hostname != host:
                                continue
                        except ValueError:
                            continue
                        scoped_alerts.append(item)
                    normalized_alerts = [{
                        "pluginid": str(item.get("pluginId") or item.get("pluginid") or ""),
                        "alert": str(item.get("alert") or item.get("name") or ""),
                        "riskcode": str(item.get("riskcode") or "0"),
                        "confidence": item.get("confidence", "Unknown"),
                        "desc": item.get("description") or item.get("desc") or "",
                        "cweid": item.get("cweid", "0"),
                        "instances": [{"uri": item.get("url", origin)}],
                    } for item in scoped_alerts]
                    result = parse_zap_payload(
                        {"site": [{"alerts": normalized_alerts}]},
                        host=host, commit_sha=commit_sha, scanner_version=scanner_version,
                    )
                    scan_findings = result.findings
                    if result.status != "success":
                        return result
                    if truncated:
                        return EngineResult(
                            "owasp_zap", scanner_version, "partial_failure", scan_findings,
                            "ZAP alert limit reached; additional alerts may not be included.",
                        )
                    return result
                finally:
                    client.close()
    except FileNotFoundError:
        return EngineResult(
            "owasp_zap", scanner_version, "unavailable", (),
            "OWASP ZAP runtime is not installed",
        )
    except TimeoutError as exc:
        return EngineResult("owasp_zap", scanner_version, "timeout", scan_findings, str(exc))
    except (httpx.HTTPError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        return EngineResult(
            "owasp_zap", scanner_version, "error", scan_findings,
            f"OWASP ZAP assessment failed: {type(exc).__name__}",
        )
    finally:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
