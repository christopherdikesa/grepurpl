"""Execute Cerbere-owned validation harnesses in a constrained Docker worker.

This runner is opt-in infrastructure code. It never executes repository code;
the mounted workspace is data only. Production use still requires a dedicated
rootless daemon and host-level isolation as documented in the threat model.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO

from cerbere_flow.sandbox import SandboxScenario, build_docker_argv
from cerbere_flow.validation import (
    AuthorizationGrant,
    ValidationEvidence,
    _indeterminate,
    interpret_sql_injection_result,
    validate_authorization,
)

_CONTAINER_NAME = re.compile(r"^cerbere-validation-[0-9a-f]{32}$")


def _read_bounded(stream: BinaryIO, limit: int) -> bytes:
    stream.seek(0, 2)
    size = stream.tell()
    if size > limit:
        raise ValueError("Harness output exceeded configured size limit")
    stream.seek(0)
    return stream.read(limit + 1)


def run_sql_injection_validation(
    *,
    image: str,
    workspace: Path,
    repository: str,
    commit_sha: str,
    grant: AuthorizationGrant,
    harness_digest: str,
    timeout_seconds: int = 45,
    max_output_bytes: int = 64 * 1024,
    docker_binary: str = "docker",
) -> ValidationEvidence:
    """Run the trusted SQL harness and interpret its bounded JSON report.

    The image must be digest-pinned. The grant is checked before any Docker
    process is started. All infrastructure errors produce INDETERMINATE.
    """
    scenario = SandboxScenario.SQL_INJECTION
    try:
        validate_authorization(
            grant,
            repository=repository,
            commit_sha=commit_sha,
            scenario=scenario.value,
        )
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", harness_digest):
            raise ValueError("Invalid harness digest")
        if timeout_seconds < 1 or max_output_bytes < 1:
            raise ValueError("Timeout and output limit must be positive")
        container_name = "cerbere-validation-" + uuid.uuid4().hex
        argv = build_docker_argv(
            image=image,
            workspace=workspace,
            scenario=scenario,
            docker_binary=docker_binary,
            container_name=container_name,
            repository=repository,
            commit_sha=commit_sha,
            harness_digest=harness_digest,
        )
    except (OSError, ValueError, PermissionError) as exc:
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=scenario.value,
            reason=f"Validation was not started: {str(exc)[:240]}",
        )

    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        process: subprocess.Popen[bytes] | None = None
        failure: str | None = None
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                shell=False,
                close_fds=True,
            )
            try:
                return_code = process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                failure = "Docker harness timed out."
                return _indeterminate(
                    repository=repository,
                    commit_sha=commit_sha,
                    scenario=scenario.value,
                    reason=failure,
                )

            stdout = _read_bounded(stdout_file, max_output_bytes)
            stderr = _read_bounded(stderr_file, min(max_output_bytes, 4096))
            if return_code != 0:
                detail = stderr.decode("utf-8", "replace").strip()[-240:]
                failure = f"Docker harness exited with code {return_code}."
                if detail:
                    failure += f" {detail}"
                return _indeterminate(
                    repository=repository,
                    commit_sha=commit_sha,
                    scenario=scenario.value,
                    reason=failure,
                )
            payload = json.loads(stdout.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Harness JSON root must be an object")
            if payload.get("repository") != repository:
                raise ValueError("Harness repository identity does not match the authorized target")
            return interpret_sql_injection_result(
                payload, repository=repository, commit_sha=commit_sha,
            )
        except (
            OSError,
            subprocess.SubprocessError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
        ) as exc:
            return _indeterminate(
                repository=repository,
                commit_sha=commit_sha,
                scenario=scenario.value,
                reason=f"Harness execution or report failure: {str(exc)[:240]}",
            )
        finally:
            # --rm is the normal cleanup path. This best-effort removal also
            # covers client timeout/termination where the container may remain.
            try:
                subprocess.run(
                    [docker_binary, "rm", "-f", container_name],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                    timeout=10,
                    check=False,
                    close_fds=True,
                )
            except (OSError, subprocess.SubprocessError):
                pass
