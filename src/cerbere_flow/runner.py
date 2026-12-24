"""Execute Cerbere-owned validation harnesses in a constrained Docker worker.

This runner is opt-in infrastructure code. It never executes repository code;
the mounted workspace is data only. Production use still requires a dedicated
rootless daemon and host-level isolation as documented in the threat model.
"""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time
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


def _drain_bounded(
    stream: BinaryIO,
    limit: int,
    overflow: threading.Event,
    chunks: list[bytes],
) -> None:
    """Drain a child pipe while retaining no more than limit bytes."""
    retained = 0
    try:
        while chunk := stream.read(8192):
            remaining = limit - retained
            if remaining > 0:
                kept = chunk[:remaining]
                chunks.append(kept)
                retained += len(kept)
            if len(chunk) > remaining:
                overflow.set()
    finally:
        stream.close()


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

    The image must be digest-pinned and match the expected harness digest.
    The grant is checked before any Docker process is started. All
    infrastructure errors produce INDETERMINATE.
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
        if not image.endswith(f"@{harness_digest}"):
            raise ValueError("Image digest does not match the expected harness digest")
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

    # Docker's command-line restrictions are not a boundary if the daemon is
    # rootful. Fail closed unless the selected daemon explicitly reports rootless.
    try:
        daemon = subprocess.run(
            [docker_binary, "info", "--format", "{{json .SecurityOptions}}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            close_fds=True,
            timeout=10,
            check=True,
        )
        security_options = json.loads(daemon.stdout)
        if not isinstance(security_options, list) or not any(
            isinstance(item, str) and "name=rootless" in item.lower()
            for item in security_options
        ):
            raise RuntimeError("Docker daemon is not running in rootless mode")
    except (
        OSError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
        RuntimeError,
    ) as exc:
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=scenario.value,
            reason=f"Rootless Docker preflight failed: {str(exc)[:200]}",
        )

    process: subprocess.Popen[bytes] | None = None
    failure: str | None = None
    overflow = threading.Event()
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
        )
        assert process.stdout is not None
        assert process.stderr is not None
        stdout_thread = threading.Thread(
            target=_drain_bounded,
            args=(process.stdout, max_output_bytes, overflow, stdout_chunks),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_drain_bounded,
            args=(process.stderr, min(max_output_bytes, 4096), overflow, stderr_chunks),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        deadline = time.monotonic() + timeout_seconds
        while process.poll() is None:
            if overflow.is_set():
                failure = "Docker harness output exceeded configured size limit."
                process.kill()
                break
            if time.monotonic() >= deadline:
                failure = "Docker harness timed out."
                process.kill()
                break
            time.sleep(0.02)

        return_code = process.wait()
        stdout_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
        if stdout_thread.is_alive() or stderr_thread.is_alive():
            failure = "Docker harness output streams did not close."
        if overflow.is_set():
            failure = "Docker harness output exceeded configured size limit."
        if failure:
            return _indeterminate(
                repository=repository,
                commit_sha=commit_sha,
                scenario=scenario.value,
                reason=failure,
            )

        stderr = b"".join(stderr_chunks)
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

        payload = json.loads(b"".join(stdout_chunks).decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Harness JSON root must be an object")
        if payload.get("repository") != repository:
            raise ValueError("Harness repository identity does not match the authorized target")
        if payload.get("harness_digest") != harness_digest:
            raise ValueError("Harness report digest does not match the expected image digest")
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
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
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
