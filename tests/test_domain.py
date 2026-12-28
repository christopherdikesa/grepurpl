import httpx

from cerbere_flow.domain import normalize_domain_url, scan_domain


def test_normalize_domain_url() -> None:
    assert normalize_domain_url("acme.com") == ("https://acme.com/", "acme.com")
    assert normalize_domain_url("https://www.acme.com/path") == (
        "https://www.acme.com/path", "www.acme.com"
    )


def test_reject_unsafe_domain_inputs() -> None:
    for value in ("http://127.0.0.1", "http://localhost", "https://user:pass@acme.com",
                  "https://acme.com:8443", "file:///etc/passwd", "https://service.internal"):
        try:
            normalize_domain_url(value)
        except ValueError:
            continue
        raise AssertionError(f"unsafe input accepted: {value}")


def test_scan_domain_reports_missing_headers(monkeypatch) -> None:
    monkeypatch.setenv("GREPURPL_DOMAIN_SCAN_EGRESS_GUARD", "1")
    monkeypatch.setattr("cerbere_flow.domain._assert_public_dns", lambda host: None)
    response = httpx.Response(200, headers={"server": "nginx/1.2"}, request=httpx.Request("GET", "https://acme.com"))
    class FakeClient:
        def stream(self, *args, **kwargs):
            class Context:
                def __enter__(self):
                    return response
                def __exit__(self, *args):
                    return None
            return Context()
    result = scan_domain("https://acme.com", commit_sha="c" * 64, client=FakeClient())  # type: ignore[arg-type]
    assert result.status == "success"
    assert "http.csp-missing" in {item.evidence.rule_id for item in result.findings}
