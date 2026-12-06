import json
import shutil
import subprocess
from pathlib import Path


def scan_repository(repository_path="."):

    if not shutil.which("trivy"):
        raise RuntimeError("Trivy is not installed")

    target = Path(repository_path).resolve()

    if not target.is_dir():
        raise ValueError("Invalid repository directory")

    command = [
        "trivy",
        "fs",
        "--scanners", "vuln",
        "--skip-dirs", ".venv",
        "--skip-dirs", ".git",
        "--skip-dirs", "reports",
        "--format", "json",
        str(target)
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=True
    )

    return json.loads(result.stdout)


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