"""Regression: the production factory must read JSON bodies and build its OpenAPI schema."""

from fastapi.testclient import TestClient

from cerbere_flow import server


def test_github_app_check_reads_json_body(monkeypatch) -> None:
    monkeypatch.setattr(server, "PostgresPlatformStore", lambda _url: object())
    monkeypatch.setattr(server, "create_oidc_actor_dependency", lambda **_: lambda: "user")
    app = server.create_app_from_env(
        {
            "CERBERE_DATABASE_URL": "postgresql://u:s@localhost/d",
            "CERBERE_OIDC_ISSUER": "https://issuer.example",
            "CERBERE_OIDC_AUDIENCE": "api",
            "CERBERE_OIDC_JWKS_URL": "https://issuer.example/jwks",
        }
    )
    client = TestClient(app)

    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    assert "requestBody" in schema.json()["paths"]["/v1/github/app/check"]["post"]

    response = client.post(
        "/v1/github/app/check", json={"repository_url": "https://github.com/octo/demo"}
    )
    assert response.status_code == 503  # body accepted; GitHub App not configured
