import pytest

from cerbere_flow.repository import parse_public_github_url


def test_parse_public_repository_url() -> None:
    repo = parse_public_github_url("https://github.com/psf/requests")
    assert repo.owner == "psf"
    assert repo.name == "requests"
    assert repo.full_name == "psf/requests"


def test_parse_git_suffix() -> None:
    assert parse_public_github_url("https://github.com/psf/requests.git").name == "requests"


@pytest.mark.parametrize("url", [
    "http://github.com/psf/requests",
    "https://github.com.evil.test/psf/requests",
    "https://user:pass@github.com/psf/requests",
    "https://github.com:8443/psf/requests",
    "https://github.com/psf/requests/issues",
    "https://github.com/psf/requests?x=1",
    "https://github.com/psf/requests#readme",
    "https://evil.test/psf/requests",
])
def test_reject_unsafe_or_non_repository_urls(url: str) -> None:
    with pytest.raises(ValueError):
        parse_public_github_url(url)
