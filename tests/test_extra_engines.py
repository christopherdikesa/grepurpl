import json

import httpx
import pytest

from cerbere_flow.extra_engines import parse_guarddog, run_ai_review


def test_guarddog_ignores_capabilities_and_keeps_threats():
    payload = [{"dependency": "x", "version": "1", "result": {"errors": {}, "results": {
        "capability-network-outbound": [1], "threat-network-exfiltration": [1],
        "typosquatting": None}}}]
    findings, errors = parse_guarddog(payload, "requirements.txt", "abc")
    assert [f.title for f in findings] == ["threat-network-exfiltration"] and errors == 0


def test_ai_review_redacts_secrets_and_drops_invented_locations(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    (tmp_path / "api.py").write_text('API_KEY = "supersecretvalue"\nprint(1)\n')
    sent = {}

    def handler(request):
        sent["body"] = request.content.decode()
        items = [{"file": "api.py", "line": 2, "rule": "idor", "severity": "high"},
                 {"file": "ghost.py", "line": 1}, {"file": "api.py", "line": 99}]
        return httpx.Response(200, json={"stop_reason": "end_turn", "content": [
            {"type": "text", "text": json.dumps(items)}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = run_ai_review(tmp_path, commit_sha="abc", client=client)
    assert result.status == "success" and len(result.findings) == 1
    assert "supersecretvalue" not in sent["body"]


@pytest.mark.parametrize("provider", ["openrouter", "deepseek"])
def test_ai_review_openai_compatible_providers(tmp_path, monkeypatch, provider):
    monkeypatch.setenv("GREPURPL_AI_PROVIDER", provider)
    monkeypatch.setenv(f"{provider.upper()}_API_KEY", "k")
    (tmp_path / "api.py").write_text("print(1)\n")
    finish = {"value": "stop"}

    def handler(request):
        assert provider in request.url.host
        assert request.headers["authorization"] == "Bearer k"
        return httpx.Response(200, json={"choices": [
            {"finish_reason": finish["value"], "message": {"content": "[]"}}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert run_ai_review(tmp_path, commit_sha="a", client=client).status == "success"
    finish["value"] = "length"
    assert run_ai_review(tmp_path, commit_sha="a", client=client).status == "error"
