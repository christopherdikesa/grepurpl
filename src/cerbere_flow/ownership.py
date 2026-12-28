"""Proof that an account controls a domain or a GitHub repository."""
from __future__ import annotations

import os

import httpx

from cerbere_flow.domain import _assert_public_dns, normalize_domain_url
from cerbere_flow.repository import parse_public_github_url

PREFIX = "grepurpl-verify="
DOH_URL = "https://cloudflare-dns.com/dns-query"


def normalize_target(kind: str, value: str) -> str:
    if kind == "domain":
        return normalize_domain_url(value)[1]
    if kind == "github":
        url = value if "://" in value else f"https://github.com/{value}"
        return parse_public_github_url(url).full_name.lower()
    raise ValueError("kind must be 'domain' or 'github'")


def instructions(kind: str, target: str, token: str) -> dict[str, str]:
    value = PREFIX + token
    if kind == "github":
        return {"file": ".grepurpl-verify (default branch root)", "content": value}
    return {
        "dns_name": f"_grepurpl-challenge.{target}",
        "dns_type": "TXT",
        "content": value,
        "file_alternative": f"https://{target}/.well-known/grepurpl-verify.txt",
    }


def _fetch(client: httpx.Client, url: str) -> str:
    """Bounded GET; redirects are never followed."""
    try:
        with client.stream("GET", url) as response:
            if response.status_code != 200:
                return ""
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 4096:
                    return ""
            return bytes(body).decode("utf-8", "replace")
    except httpx.HTTPError:
        return ""


def check(kind: str, target: str, token: str, client: httpx.Client | None = None) -> bool:
    expected = PREFIX + token
    own = client is None
    session = client or httpx.Client(timeout=8.0, follow_redirects=False, trust_env=False)
    try:
        if kind == "github":
            url = f"https://raw.githubusercontent.com/{target}/HEAD/.grepurpl-verify"
            return expected in _fetch(session, url).split()
        try:
            answer = session.get(
                DOH_URL,
                params={"name": f"_grepurpl-challenge.{target}", "type": "TXT"},
                headers={"accept": "application/dns-json"},
            ).json()
            if any(
                record.get("type") == 16 and record.get("data", "").strip('"') == expected
                for record in answer.get("Answer", [])
            ):
                return True
        except (httpx.HTTPError, ValueError, AttributeError):
            pass
        try:
            _assert_public_dns(target)
        except ValueError:
            return False
        url = f"https://{target}/.well-known/grepurpl-verify.txt"
        return expected in _fetch(session, url).split()
    finally:
        if own:
            session.close()


def head_sha(repository: str) -> str | None:
    headers = {"accept": "application/vnd.github.sha"}
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["authorization"] = f"Bearer {token}"
    try:
        response = httpx.get(
            f"https://api.github.com/repos/{repository}/commits/HEAD",
            headers=headers,
            timeout=8.0,
            trust_env=False,
        )
    except httpx.HTTPError:
        return None
    return response.text.strip() if response.status_code == 200 else None
