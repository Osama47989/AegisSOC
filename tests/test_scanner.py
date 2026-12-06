import json
import subprocess
import pytest

from aegis.scanner import (
    PROJECT_ROOT,
    validate_repository_path,
    resolve_trivy_executable,
    scan_repository
)


def test_authorised_repository():

    target = validate_repository_path(PROJECT_ROOT)

    assert target == PROJECT_ROOT


def test_unauthorised_repository(tmp_path):

    with pytest.raises(PermissionError):

        validate_repository_path(tmp_path)


def test_invalid_repository():

    with pytest.raises(ValueError):

        validate_repository_path(
            PROJECT_ROOT / "nonexistent_directory"
        )


def test_missing_trivy(monkeypatch):

    monkeypatch.setattr(
        "aegis.scanner.shutil.which",
        lambda name: None
    )

    with pytest.raises(RuntimeError):

        resolve_trivy_executable()


def test_secure_subprocess_execution(monkeypatch):

    monkeypatch.setattr(
        "aegis.scanner.resolve_trivy_executable",
        lambda: "trivy"
    )

    def mock_run(command, **kwargs):

        assert isinstance(command, list)

        assert kwargs["shell"] is False

        assert kwargs["timeout"] == 300

        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps({"Results": []}),
            stderr=""
        )

    monkeypatch.setattr(
        "aegis.scanner.subprocess.run",
        mock_run
    )

    result = scan_repository(PROJECT_ROOT)

    assert result == {"Results": []}


def test_invalid_scanner_output(monkeypatch):

    monkeypatch.setattr(
        "aegis.scanner.resolve_trivy_executable",
        lambda: "trivy"
    )

    monkeypatch.setattr(
        "aegis.scanner.subprocess.run",
        lambda *args, **kwargs:
        subprocess.CompletedProcess(
            args[0],
            0,
            stdout="invalid JSON",
            stderr=""
        )
    )

    with pytest.raises(RuntimeError):

        scan_repository(PROJECT_ROOT)


def test_scanner_timeout(monkeypatch):

    monkeypatch.setattr(
        "aegis.scanner.resolve_trivy_executable",
        lambda: "trivy"
    )

    def mock_timeout(*args, **kwargs):

        raise subprocess.TimeoutExpired(
            cmd="trivy",
            timeout=300
        )

    monkeypatch.setattr(
        "aegis.scanner.subprocess.run",
        mock_timeout
    )

    with pytest.raises(RuntimeError):

        scan_repository(PROJECT_ROOT)