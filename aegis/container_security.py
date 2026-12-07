import json
from pathlib import Path
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parent.parent

REPORTS = PROJECT_ROOT / "reports"

ALLOWED_REPORTS = {
    "baseline": REPORTS / "container_baseline.json",
    "hardened": REPORTS / "container_hardened.json",
    "current": REPORTS / "container_scan.json"
}


def load_container_report(report_name="hardened"):

    if report_name not in ALLOWED_REPORTS:

        raise PermissionError(
            "Container report is not authorised"
        )

    path = ALLOWED_REPORTS[report_name]

    if not path.is_file():

        raise FileNotFoundError(
            "Container security report unavailable"
        )

    try:

        report = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

    except json.JSONDecodeError as error:

        raise RuntimeError(
            "Invalid container security report"
        ) from error

    if not isinstance(report, dict):

        raise RuntimeError("Invalid report structure")

    if not isinstance(report.get("Results"), list):

        raise RuntimeError("Missing container scan results")

    return report


def extract_container_findings(report):

    findings = []

    valid_severities = {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN"
    }

    for target in report["Results"]:

        for vulnerability in target.get(
            "Vulnerabilities"
        ) or []:

            severity = vulnerability.get(
                "Severity", "UNKNOWN"
            )

            if severity not in valid_severities:

                severity = "UNKNOWN"

            fixed_version = (
                vulnerability.get("FixedVersion") or ""
            ).strip()

            findings.append({
                "vulnerability_id": vulnerability.get(
                    "VulnerabilityID"
                ),
                "package": vulnerability.get("PkgName"),
                "installed_version": vulnerability.get(
                    "InstalledVersion"
                ),
                "fixed_version": fixed_version,
                "severity": severity,
                "title": vulnerability.get("Title"),
                "target": target.get("Target"),
                "package_type": target.get("Type"),
                "package_class": target.get("Class"),
                "fix_available": bool(fixed_version),
                "reference": vulnerability.get("PrimaryURL"),
                "scanner": "Trivy",
                "category": "Container Security"
            })

    return findings


def generate_container_security_report(
    report_name="hardened"
):

    raw_report = load_container_report(report_name)

    findings = extract_container_findings(raw_report)

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    for finding in findings:

        severity_counts[finding["severity"]] += 1

    fixable = [
        finding for finding in findings
        if finding["fix_available"]
    ]

    fixable_high_critical = [
        finding for finding in fixable
        if finding["severity"] in {
            "HIGH", "CRITICAL"
        }
    ]

    high_critical = [
        finding for finding in findings
        if finding["severity"] in {
            "HIGH", "CRITICAL"
        }
    ]

    unique_cves = {
        finding["vulnerability_id"]
        for finding in findings
        if finding["vulnerability_id"]
    }

    metadata = raw_report.get("Metadata") or {}

    operating_system = metadata.get("OS") or {}

    return {
        "platform": "AegisSOC",
        "scanner": "Trivy",
        "scan_type": "Container Security Assessment",
        "source": "Imported container scan",
        "report_name": report_name,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "original_scan_timestamp": raw_report.get(
            "CreatedAt"
        ),
        "image": raw_report.get("ArtifactName"),
        "image_id": metadata.get("ImageID"),
        "operating_system": operating_system,
        "total_findings": len(findings),
        "unique_vulnerability_ids": len(unique_cves),
        "severity_counts": severity_counts,
        "fixable_findings": len(fixable),
        "high_critical_findings": len(high_critical),
        "fixable_high_critical": len(
            fixable_high_critical
        ),
        "security_quality_gate": (
            "failed"
            if fixable_high_critical
            else "passed"
        ),
        "findings": findings,
        "human_review_required": True,
        "remediation_executed": False
    }