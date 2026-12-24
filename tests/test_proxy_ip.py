from fastapi import Request

from cerbere_flow.api_extra import client_ip


def request_with_ip(peer: str, forwarded: str = "") -> Request:
    headers = [(b"x-forwarded-for", forwarded.encode())] if forwarded else []
    return Request({
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": headers,
        "client": (peer, 1234),
        "server": ("test", 80),
    })


def test_forwarded_ip_is_ignored_without_an_explicit_proxy_allowlist() -> None:
    request = request_with_ip("198.51.100.20", "203.0.113.99")
    assert client_ip(request, True) == "198.51.100.20"


def test_forwarded_chain_is_walked_from_trusted_edge_not_leftmost() -> None:
    request = request_with_ip(
        "10.0.0.2",
        "198.51.100.99, 203.0.113.10",
    )
    assert client_ip(request, True, ("10.0.0.0/8",)) == "203.0.113.10"


def test_untrusted_direct_peer_cannot_supply_forwarded_ip() -> None:
    request = request_with_ip("198.51.100.20", "203.0.113.99")
    assert client_ip(request, True, ("10.0.0.0/8",)) == "198.51.100.20"
