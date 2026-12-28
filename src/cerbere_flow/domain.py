"""Conservative external web-surface assessment for an explicitly supplied domain.

Only the supplied origin is requested. No crawling, port scanning, payloads, brute
force or exploit attempts are performed. Deployments must also enforce outbound
network policy at the worker/container boundary to prevent SSRF and DNS rebinding.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
from urllib.parse import urlsplit, urlunsplit

import httpx

from cerbere_flow.engines import EngineResult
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
