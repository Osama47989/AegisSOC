import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

REPORT_PATH = PROJECT_ROOT / "reports" / "semgrep_scan.json"


def load_semgrep_report():

    if not REPORT_PATH.is_file():
        raise FileNotFoundError(
            "Semgrep report does not exist"
        )

    try:

        report = json.loads(
            REPORT_PATH.read_text(
                encoding="utf-8-sig"
            )
        )

    except json.JSONDecodeError as error:

        raise RuntimeError(
            "Invalid Semgrep JSON report"
        ) from error

    if not isinstance(report, dict):
        raise RuntimeError("Invalid Semgrep report")

    if report.get("errors"):
        raise RuntimeError("Semgrep reported scanning errors")

    if not isinstance(report.get("results"), list):
        raise RuntimeError("Missing Semgrep results")

    return report


def extract_semgrep_findings(report):

    findings = []

    severity_mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "CRITICAL": "CRITICAL"
    }

    for issue in report["results"]:

        extra = issue.get("extra") or {}

        metadata = extra.get("metadata") or {}

        severity = extra.get("severity", "UNKNOWN")

        findings.append({
            "finding_id": issue.get("check_id"),
            "title": extra.get("message"),
            "severity": severity_mapping.get(
                severity,
                "UNKNOWN"
            ),
            "original_severity": severity,
            "confidence": metadata.get(
                "confidence",
                "UNKNOWN"
            ),
            "file": issue.get("path"),
            "line": (issue.get("start") or {}).get("line"),
            "cwe": metadata.get("cwe"),
            "references": metadata.get("references", []),
            "scanner": "Semgrep",
            "category": "SAST"
        })

    return findings


def generate_semgrep_report():

    raw_report = load_semgrep_report()

    findings = extract_semgrep_findings(raw_report)

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    for finding in findings:

        severity_counts[finding["severity"]] += 1

    return {
        "scanner": "Semgrep",
        "scan_type": "Static Application Security Testing",
        "source": "Imported Semgrep report",
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "human_review_required": True
    }