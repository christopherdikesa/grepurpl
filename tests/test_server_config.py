import pytest

from cerbere_flow.server import _validate_production_env


def production_env() -> dict[str, str]:
    return {
        "CERBERE_ENV": "production",
        "CERBERE_DATABASE_URL": "postgresql://app:strong-password@db.internal:5432/app",
        "CERBERE_OIDC_ISSUER": "https://identity.example.com/",
        "CERBERE_OIDC_AUDIENCE": "grepurpl",
        "CERBERE_OIDC_JWKS_URL": "https://identity.example.com/.well-known/jwks.json",
    }


def test_production_rejects_development_database_password() -> None:
    env = production_env()
    env["CERBERE_DATABASE_URL"] = "postgresql://postgres:dev@db:5432/postgres"
    with pytest.raises(RuntimeError, match="development password"):
        _validate_production_env(env)


def test_production_requires_https_oidc_endpoints() -> None:
    env = production_env()
    env["CERBERE_OIDC_ISSUER"] = "http://identity.example.com/"
    with pytest.raises(RuntimeError, match="HTTPS"):
        _validate_production_env(env)


def test_production_requires_trusted_proxy_cidrs_when_proxy_trust_is_enabled() -> None:
    env = production_env()
    env["GREPURPL_TRUST_PROXY"] = "1"
    with pytest.raises(RuntimeError, match="TRUSTED_PROXY_CIDRS"):
        _validate_production_env(env)


def test_production_rejects_invalid_trusted_proxy_cidrs() -> None:
    env = production_env()
    env["GREPURPL_TRUST_PROXY"] = "1"
    env["GREPURPL_TRUSTED_PROXY_CIDRS"] = "not-a-cidr"
    with pytest.raises(RuntimeError, match="invalid network"):
        _validate_production_env(env)


def test_valid_production_configuration_passes() -> None:
    env = production_env()
    env["GREPURPL_TRUST_PROXY"] = "1"
    env["GREPURPL_TRUSTED_PROXY_CIDRS"] = "10.0.0.0/8,2001:db8::/32"
    env["GREPURPL_IP_SALT"] = "s" * 40
    _validate_production_env(env)


def test_non_production_configuration_keeps_local_development_defaults() -> None:
    _validate_production_env({"CERBERE_ENV": "development"})
