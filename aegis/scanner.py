import json
import shutil
import subprocess
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SCAN_TIMEOUT = 300


def validate_repository_path(repository_path):

    target = Path(repository_path).resolve()

    if not target.is_dir():
        raise ValueError("Invalid repository directory")

    if not target.is_relative_to(PROJECT_ROOT):
        raise PermissionError(
            "Scanning outside the authorised project directory is prohibited"
        )

    return target


def resolve_trivy_executable():

    executable = shutil.which("trivy")

    if executable is None:
        raise RuntimeError("Trivy is not installed")

    executable = Path(executable).resolve()

    if not executable.is_file():
        raise RuntimeError("Invalid Trivy executable")

    return str(executable)


def scan_repository(repository_path="."):

    target = validate_repository_path(repository_path)

    executable = resolve_trivy_executable()

    command = [
        executable,
        "fs",
        "--scanners", "vuln",
        "--skip-dirs", ".venv",
        "--skip-dirs", ".git",
        "--skip-dirs", "reports",
        "--skip-dirs", "trivy-cache",
        "--format", "json",
        str(target)
    ]

    try:

        result = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=SCAN_TIMEOUT,
            check=True
        )

    except subprocess.TimeoutExpired as error:

        raise RuntimeError(
            "Vulnerability scan exceeded its execution timeout"
        ) from error

    except subprocess.CalledProcessError as error:

        raise RuntimeError(
            f"Trivy scan failed with exit code {error.returncode}"
        ) from error

    except OSError as error:

        raise RuntimeError(
            "Unable to execute Trivy"
        ) from error

    try:

        scan_result = json.loads(result.stdout)

    except json.JSONDecodeError as error:

        raise RuntimeError(
            "Trivy returned invalid JSON"
        ) from error

    if not isinstance(scan_result, dict):

        raise RuntimeError(
            "Invalid vulnerability scan report"
        )

    return scan_result


def extract_vulnerabilities(scan_result):

    findings = []

    for result in scan_result.get("Results", []):

        target = result.get("Target")

        for vulnerability in result.get(
            "Vulnerabilities"
        ) or []:

            findings.append({
                "vulnerability_id": vulnerability.get(
                    "VulnerabilityID"
                ),
                "package": vulnerability.get("PkgName"),
                "installed_version": vulnerability.get(
                    "InstalledVersion"
                ),
                "fixed_version": vulnerability.get(
                    "FixedVersion"
                ),
                "severity": vulnerability.get("Severity"),
                "title": vulnerability.get("Title"),
                "target": target,
                "scanner": "Trivy"
            })

    return findings