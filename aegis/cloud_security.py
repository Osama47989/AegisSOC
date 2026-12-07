import json
import shutil
import subprocess

from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_TARGETS = {
    "vulnerable": PROJECT_ROOT / "samples/cloud_lab/vulnerable",
    "hardened": PROJECT_ROOT / "samples/cloud_lab/hardened"
}

SEVERITIES = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNKNOWN"
)

SCAN_TIMEOUT = 300


def scan_cloud_configuration(target_name="hardened"):

    if target_name not in ALLOWED_TARGETS:
        raise PermissionError(
            "Cloud assessment target is not authorised"
        )

    target = ALLOWED_TARGETS[target_name].resolve()

    if not target.is_relative_to(PROJECT_ROOT):
        raise PermissionError(
            "Cloud assessment target is outside project"
        )

    if not target.is_dir():
        raise FileNotFoundError(
            "Cloud configuration directory unavailable"
        )

    if not list(target.rglob("*.tf")):
        raise RuntimeError(
            "No Terraform configurations available"
        )

    executable = shutil.which("trivy")

    if not executable:
        raise RuntimeError("Trivy is not installed")

    with TemporaryDirectory(prefix="aegis-cloud-") as directory:

        output = Path(directory) / "cloud_scan.json"

        command = [
            str(Path(executable).resolve()),
            "config",
            "--format", "json",
            "--exit-code", "0",
            "--output", str(output),
            str(target)
        ]

        try:

            subprocess.run(
                command,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=SCAN_TIMEOUT,
                check=True,
                cwd=str(PROJECT_ROOT)
            )

        except subprocess.TimeoutExpired as error:

            raise RuntimeError(
                "Cloud security assessment timed out"
            ) from error

        except (subprocess.CalledProcessError, OSError) as error:

            raise RuntimeError(
                "Cloud security assessment failed"
            ) from error

        if not output.is_file():

            raise RuntimeError(
                "Cloud assessment report unavailable"
            )

        try:

            report = json.loads(
                output.read_text(encoding="utf-8-sig")
            )

        except json.JSONDecodeError as error:

            raise RuntimeError(
                "Invalid cloud assessment JSON"
            ) from error

    if not isinstance(report, dict):

        raise RuntimeError(
            "Invalid cloud assessment structure"
        )

    if not isinstance(report.get("Results"), list):

        raise RuntimeError(
            "Cloud assessment results unavailable"
        )

    return report


def extract_cloud_findings(report):

    findings = []

    for target in report["Results"]:

        if not isinstance(target, dict):
            raise RuntimeError("Invalid scan target")

        misconfigurations = target.get(
            "Misconfigurations"
        ) or []

        if not isinstance(misconfigurations, list):
            raise RuntimeError(
                "Invalid misconfiguration records"
            )

        for finding in misconfigurations:

            if not isinstance(finding, dict):
                raise RuntimeError(
                    "Invalid misconfiguration"
                )

            if finding.get("Status") != "FAIL":
                continue

            severity = finding.get(
                "Severity", "UNKNOWN"
            )

            if severity not in SEVERITIES:
                severity = "UNKNOWN"

            metadata = finding.get(
                "CauseMetadata"
            ) or {}

            findings.append({
                "finding_id": finding.get("ID"),
                "title": finding.get("Title"),
                "severity": severity,
                "status": finding.get("Status"),
                "description": finding.get("Description"),
                "message": finding.get("Message"),
                "resolution": finding.get("Resolution"),
                "target": target.get("Target"),
                "configuration_type": target.get("Type"),
                "resource": metadata.get("Resource"),
                "start_line": metadata.get("StartLine"),
                "end_line": metadata.get("EndLine"),
                "reference": finding.get("PrimaryURL"),
                "scanner": "Trivy",
                "category": "Cloud Misconfiguration"
            })

    return findings


def generate_cloud_security_report(
    target_name="hardened"
):

    raw_report = scan_cloud_configuration(
        target_name
    )

    findings = extract_cloud_findings(raw_report)

    severity_counts = {
        severity: 0
        for severity in SEVERITIES
    }

    for finding in findings:

        severity_counts[finding["severity"]] += 1

    blocking_findings = (
        severity_counts["CRITICAL"]
        + severity_counts["HIGH"]
    )

    unique_ids = {
        finding["finding_id"]
        for finding in findings
        if finding["finding_id"]
    }

    findings.sort(
        key=lambda finding: SEVERITIES.index(
            finding["severity"]
        )
    )

    return {
        "platform": "AegisSOC",
        "scanner": "Trivy",
        "scan_type": "Cloud IaC Security Assessment",
        "cloud_provider": "AWS",
        "infrastructure_type": "Terraform",
        "target": target_name,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_findings": len(findings),
        "unique_misconfiguration_ids": len(unique_ids),
        "severity_counts": severity_counts,
        "blocking_findings": blocking_findings,
        "security_quality_gate": (
            "failed"
            if blocking_findings
            else "passed"
        ),
        "findings": findings,
        "human_review_required": True,
        "automatic_remediation_executed": False,
        "cloud_resources_deployed": False
    }