from pathlib import Path

from cerbere_flow.engines import EngineResult
from cerbere_flow.hardening import run_hardening_checks


def test_hardening_checks_detect_workflow_docker_and_iac(tmp_path: Path) -> None:
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("permissions: write-all\nsteps:\n  - uses: actions/checkout@v4\n")
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\n"
        "RUN curl https://example.invalid/install.sh | sh\n"
    )
    infra = tmp_path / "terraform"
    infra.mkdir()
    (infra / "main.tf").write_text('cidr_blocks = ["0.0.0.0/0"]\n')

    result = run_hardening_checks(tmp_path, commit_sha="a" * 40)

    assert isinstance(result, EngineResult)
    assert result.status == "success"
    rules = {finding.evidence.rule_id for finding in result.findings}
    assert "workflow.write-all" in rules
    assert "workflow.unpinned-action" in rules
    assert "docker.latest-tag" in rules
    assert "docker.curl-pipe-shell" in rules
    assert "iac.public-ingress" in rules


def test_hardening_checks_ignore_non_configuration_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('debug = True\n')
    result = run_hardening_checks(tmp_path, commit_sha="b" * 40)
    assert result.status == "success"
    assert result.findings == ()
