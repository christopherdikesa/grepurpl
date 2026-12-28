import httpx

import cerbere_flow.domain as domain
from cerbere_flow.domain import (
    normalize_domain_url,
    parse_zap_payload,
    run_zap_baseline,
    scan_domain,
)


def test_normalize_domain_url() -> None:
    assert normalize_domain_url("acme.com") == ("https://acme.com/", "acme.com")
    assert normalize_domain_url("https://www.acme.com/path") == (
        "https://www.acme.com/", "www.acme.com"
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


def test_zap_parser_normalizes_alert_and_drops_query_string() -> None:
    payload = {
        "site": [{
            "alerts": [{
                "pluginid": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "riskcode": "1",
                "confidence": "High",
                "desc": "Header is missing.",
                "cweid": "693",
                "instances": [{"uri": "https://acme.com/account?token=secret"}],
            }],
        }],
    }
    result = parse_zap_payload(
        payload, host="acme.com", commit_sha="c" * 64, scanner_version="2.17.1"
    )
    assert result.status == "success"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity.value == "low"
    assert finding.evidence.file_path == "/account"
    assert finding.evidence.source == "owasp-zap"
    assert "secret" not in finding.description


def test_zap_is_disabled_without_worker_egress_guard(monkeypatch) -> None:
    monkeypatch.delenv("GREPURPL_DOMAIN_SCAN_EGRESS_GUARD", raising=False)
    result = run_zap_baseline("https://acme.com", commit_sha="c" * 64)
    assert result.status == "unavailable"
    assert "egress" in (result.error or "")


def test_zap_reports_unavailable_when_runtime_is_missing(monkeypatch) -> None:
    monkeypatch.setenv("GREPURPL_DOMAIN_SCAN_EGRESS_GUARD", "1")
    monkeypatch.setattr(domain, "_assert_public_dns", lambda host: None)
    monkeypatch.setattr(domain.shutil, "which", lambda binary: None)
    result = run_zap_baseline("https://acme.com", commit_sha="c" * 64)
    assert result.status == "unavailable"
    assert "runtime is not installed" in (result.error or "")
