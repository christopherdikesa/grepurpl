from pathlib import Path

import pytest

from cerbere_flow.sandbox import SandboxScenario, build_docker_argv

IMAGE = "ghcr.io/cerbere/harness@sha256:" + "a" * 64


def test_docker_argv_uses_restricted_defaults(tmp_path: Path) -> None:
    argv = build_docker_argv(
        image=IMAGE,
        workspace=tmp_path,
        scenario=SandboxScenario.SQL_INJECTION,
    )
    assert argv[0:2] == ("docker", "run")
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges:true" in argv
    assert "--memory=512m" in argv
    assert "--cpus=1.0" in argv
    assert "--pids-limit=64" in argv
    assert f"--mount=type=bind,src={tmp_path.resolve()},dst=/workspace,readonly" in argv
    assert argv[-3:] == (IMAGE, "--scenario", "sql-injection")
    assert "/cerbere-harness" in argv


def test_image_must_be_pinned_by_digest(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="sha256 digest"):
        build_docker_argv(
            image="ghcr.io/cerbere/harness:latest",
            workspace=tmp_path,
            scenario=SandboxScenario.SQL_INJECTION,
        )


def test_workspace_must_exist_and_be_a_directory(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        build_docker_argv(
            image=IMAGE,
            workspace=missing,
            scenario=SandboxScenario.SQL_INJECTION,
        )
    file_path = tmp_path / "source.txt"
    file_path.write_text("source", encoding="utf-8")
    with pytest.raises(ValueError, match="directory"):
        build_docker_argv(
            image=IMAGE,
            workspace=file_path,
            scenario=SandboxScenario.SQL_INJECTION,
        )


def test_docker_binary_is_not_shell_interpreted(tmp_path: Path) -> None:
    argv = build_docker_argv(
        image=IMAGE,
        workspace=tmp_path,
        scenario=SandboxScenario.SQL_INJECTION,
        docker_binary="/usr/bin/docker",
    )
    assert argv[0] == "/usr/bin/docker"
    assert all(";" not in item for item in argv)
