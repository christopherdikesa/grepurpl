from __future__ import annotations

import json

import httpx
import pytest

from cerbere_flow.deepseek_remediation import (
    DeepSeekError,
    propose_code_patch,
)

PATCH = (
    "--- a/src/api.ts\n"
    "+++ b/src/api.ts\n"
    "@@ -1,2 +1,2 @@\n"
    "-const query = req.query.id;\n"
    "+const query = validateId(req.query.id);\n"
)


def test_deepseek_returns_a_narrow_patch_and_redacts_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    monkeypatch.delenv("GREPURPL_AI_MODEL", raising=False)
    source = tmp_path / "src"
    source.mkdir()
    (source / "api.ts").write_text(
        'const token = "ghp_12345678901234567890";\nconst query = req.query.id;\n',
        encoding="utf-8",
    )
    captured = {}

    def handler(request):
        captured["body"] = request.content.decode()
        assert request.url.host == "api.deepseek.com"
        assert request.headers["authorization"] == "Bearer test-key"
        payload = {"summary": "Validate the query identifier", "patch": PATCH}
        return httpx.Response(200, json={"choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps(payload)},
        }]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    proposal = propose_code_patch(
        tmp_path,
        file_path="src/api.ts",
        line=2,
        finding_title="Untrusted query input",
        finding_description="Validate user-controlled identifiers.",
        client=client,
    )
    assert proposal.file_path == "src/api.ts"
    assert proposal.model == "deepseek-chat"
    assert proposal.patch == PATCH
    assert len(proposal.source_sha256) == 64
    assert "ghp_12345678901234567890" not in captured["body"]
    assert "[REDACTED]" in captured["body"]


@pytest.mark.parametrize("path", ["../outside.ts", "/tmp/outside.ts", "src/../api.ts", "package.json"])
def test_deepseek_rejects_unsafe_or_unsupported_paths(tmp_path, monkeypatch, path):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    with pytest.raises(DeepSeekError):
        propose_code_patch(
            tmp_path,
            file_path=path,
            line=1,
            finding_title="finding",
            finding_description="details",
            client=httpx.Client(transport=httpx.MockTransport(
                lambda request: httpx.Response(200, json={})
            )),
        )


def test_deepseek_rejects_patch_for_another_file(tmp_path, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    (tmp_path / "api.ts").write_text("const x = 1;\n", encoding="utf-8")
    other = PATCH.replace("src/api.ts", "src/other.ts")

    def handler(request):
        return httpx.Response(200, json={"choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({"summary": "wrong file", "patch": other})},
        }]})

    with pytest.raises(DeepSeekError, match="finding file"):
        propose_code_patch(
            tmp_path,
            file_path="api.ts",
            line=1,
            finding_title="finding",
            finding_description="details",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )


def test_deepseek_rejects_incomplete_completion(tmp_path, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    (tmp_path / "api.ts").write_text("const x = 1;\n", encoding="utf-8")

    def handler(request):
        return httpx.Response(200, json={"choices": [{
            "finish_reason": "length",
            "message": {"content": "{}"},
        }]})

    with pytest.raises(DeepSeekError, match="incomplete"):
        propose_code_patch(
            tmp_path,
            file_path="api.ts",
            line=1,
            finding_title="finding",
            finding_description="details",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
