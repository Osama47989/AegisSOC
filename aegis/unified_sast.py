from datetime import datetime, timezone

from aegis.sast import generate_sast_report
from aegis.semgrep_scanner import generate_semgrep_report


def generate_unified_sast_report():

    scanner_reports = []
    scanner_errors = []

    scanners = {
        "Bandit": generate_sast_report,
        "Semgrep": generate_semgrep_report
    }

    for scanner_name, scanner_function in scanners.items():

        try:

            report = scanner_function()

            scanner_reports.append(report)

        except (RuntimeError, OSError, ValueError) as error:

            scanner_errors.append({
                "scanner": scanner_name,
                "error": str(error)
            })

    findings = []

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    scanner_summary = []

    for report in scanner_reports:

        scanner_summary.append({
            "scanner": report["scanner"],
            "total_findings": report["total_findings"],
            "status": "completed",
            "source": report.get(
                "source", "Live assessment"
            )
        })

        for finding in report["findings"]:

            findings.append(finding)

            severity = finding.get(
                "severity", "UNKNOWN"
            )

            if severity not in severity_counts:
                severity = "UNKNOWN"

            severity_counts[severity] += 1

    severity_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "UNKNOWN": 4
    }

    findings.sort(
        key=lambda finding: severity_order.get(
            finding.get("severity"),
            4
        )
    )

    if not scanner_reports:

        status = "failed"

    elif scanner_errors:

        status = "partial"

    else:

        status = "completed"

    return {
        "platform": "AegisSOC",
        "scan_type": "Unified SAST Assessment",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": status,
        "scanners_configured": len(scanners),
        "scanners_completed": len(scanner_reports),
        "scanners_failed": len(scanner_errors),
        "scanner_summary": scanner_summary,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "errors": scanner_errors,
        "human_review_required": True,
        "remediation_executed": False
    }