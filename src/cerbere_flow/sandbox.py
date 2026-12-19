"""Build a constrained Docker invocation for Cerbere-owned validation harnesses.

This module does not execute Docker and is not itself a security boundary. The
worker must use a rootless, isolated Docker daemon configured by the operator.
"""

from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path

_IMAGE_DIGEST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./:_-]*@sha256:[0-9a-f]{64}$")
_HARNESS_ENTRYPOINT = "/cerbere-harness"


class SandboxScenario(StrEnum):
    """Validation scenarios implemented by a trusted Cerbere harness."""

    SQL_INJECTION = "sql-injection"


def build_docker_argv(
    *,
    image: str,
    workspace: Path,
    scenario: SandboxScenario,
    docker_binary: str = "docker",
    container_name: str | None = None,
    repository: str = "",
    commit_sha: str = "",
    harness_digest: str = "",
) -> tuple[str, ...]:
    """Return a hardened Docker argv; never invokes a shell or user command."""
    if not _IMAGE_DIGEST.fullmatch(image):
        raise ValueError("Sandbox image must be pinned by an immutable sha256 digest")
    if not docker_binary or "\x00" in docker_binary:
        raise ValueError("Invalid Docker executable")

    source = workspace.resolve(strict=True)
    if not source.is_dir():
        raise ValueError("Sandbox workspace must be an existing directory")
    source_text = str(source)
    # Docker's --mount CSV syntax cannot represent commas in source paths safely.
    if "," in source_text:
        raise ValueError("Sandbox workspace path must not contain commas")

    if container_name is not None and not re.fullmatch(
        r"cerbere-validation-[0-9a-f]{32}", container_name
    ):
        raise ValueError("Invalid validation container name")
    identity_values = (repository, commit_sha, harness_digest)
    if any(identity_values) and (
        not repository.strip()
        or not commit_sha.strip()
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", harness_digest)
    ):
        raise ValueError("Complete repository, commit, and harness digest are required")

    args = [
        docker_binary,
        "run",
        "--rm",
        "--init",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=64",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=1.0",
        "--ulimit=nofile=256:256",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m",
        f"--mount=type=bind,src={source_text},dst=/workspace,readonly",
        "--workdir=/workspace",
        "--entrypoint",
        _HARNESS_ENTRYPOINT,
    ]
    if container_name is not None:
        args.extend(["--name", container_name])
    args.extend([image, "--scenario", scenario.value])
    if all(identity_values):
        args.extend(
            [
                "--repository", repository,
                "--commit-sha", commit_sha,
                "--harness-digest", harness_digest,
            ]
        )
    return tuple(args)
