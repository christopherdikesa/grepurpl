import os
import pathlib
import subprocess

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "run-rootless-worker.sh"


def _fake_docker(tmp_path: pathlib.Path, security_options: str) -> pathlib.Path:
    binary = tmp_path / "docker"
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "info" ]; then printf \'%s\\n\' "$SECURITY_OPTIONS"; exit 0; fi\n'
        'if [ "$1" = "compose" ] && [ "$2" = "-f" ]; then exit 0; fi\n'
        'echo "unexpected docker arguments" >&2; exit 90\n',
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary


def test_rootless_worker_script_refuses_rootful_daemon(tmp_path: pathlib.Path) -> None:
    _fake_docker(tmp_path, '["name=seccomp,profile=builtin"]')
    env = os.environ | {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}",
        "SECURITY_OPTIONS": '["name=seccomp,profile=builtin"]',
    }
    result = subprocess.run(
        ["sh", str(SCRIPT)], cwd=SCRIPT.parents[1], env=env,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "not rootless" in result.stderr


def test_rootless_worker_script_validates_compose_then_starts(tmp_path: pathlib.Path) -> None:
    _fake_docker(tmp_path, '["name=rootless"]')
    env = os.environ | {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}",
        "SECURITY_OPTIONS": '["name=rootless"]',
    }
    result = subprocess.run(
        ["sh", str(SCRIPT)], cwd=SCRIPT.parents[1], env=env,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0
