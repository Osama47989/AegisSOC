import json
import sys
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from aegis.scanner import validate_repository_path


SCAN_TIMEOUT = 300


def scan_source_code(repository_path="."):

    target = validate_repository_path(repository_path)

    scan_targets = []

    for name in ("aegis", "dashboard.py"):

        path = target / name

        if path.exists():
            scan_targets.append(str(path))

    if not scan_targets:
        raise ValueError("No supported source targets found")

    with TemporaryDirectory(prefix="aegis-sast-") as directory:

        output_file = Path(directory) / "bandit_report.json"

        command = [
            sys.executable,
            "-m", "bandit",
            "-r",
            *scan_targets,
            "-f", "json",
            "-o", str(output_file),
            "-q"
        ]

        try:

            result = subprocess.run(
                command,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(target),
                timeout=SCAN_TIMEOUT
            )

        except subprocess.TimeoutExpired as error:

            raise RuntimeError(
                "SAST scan exceeded its execution timeout"
            ) from error

        except OSError as error:

            raise RuntimeError(
                "Unable to execute Bandit"
            ) from error

        if result.returncode not in (0, 1):

            raise RuntimeError(
                f"Bandit failed with exit code {result.returncode}"
            )

        if not output_file.is_file():

            raise RuntimeError(
                "Bandit did not generate a JSON report"
            )

        try:

            report = json.loads(
                output_file.read_text(encoding="utf-8-sig")
            )

        except json.JSONDecodeError as error:

            raise RuntimeError(
                "Bandit returned invalid JSON"
            ) from error

    if not isinstance(report, dict):

        raise RuntimeError("Invalid SAST report")

    if report.get("errors"):

        raise RuntimeError("Bandit reported scanning errors")

    if not isinstance(report.get("results"), list):

        raise RuntimeError("Missing SAST results")

    return report


def extract_sast_findings(report):

    findings = []

    for issue in report["results"]:

        findings.append({
            "finding_id": issue.get("test_id"),
            "title": issue.get("issue_text"),
            "severity": issue.get("issue_severity"),
            "confidence": issue.get("issue_confidence"),
            "file": issue.get("filename"),
            "line": issue.get("line_number"),
            "cwe": (issue.get("issue_cwe") or {}).get("id"),
            "reference": issue.get("more_info"),
            "scanner": "Bandit",
            "category": "SAST"
        })

    return findings


def generate_sast_report(repository_path="."):

    raw_report = scan_source_code(repository_path)

    findings = extract_sast_findings(raw_report)

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    for finding in findings:

        severity = finding.get("severity")

        if severity not in severity_counts:
            severity = "UNKNOWN"

        severity_counts[severity] += 1

    return {
        "scanner": "Bandit",
        "scan_type": "Static Application Security Testing",
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "human_review_required": True
    }