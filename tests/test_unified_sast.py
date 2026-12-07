import pytest

from aegis.unified_sast import generate_unified_sast_report


def make_report(scanner, severities):

    findings = [
        {
            "finding_id": f"{scanner}-{index}",
            "severity": severity,
            "scanner": scanner
        }
        for index, severity in enumerate(severities)
    ]

    return {
        "scanner": scanner,
        "total_findings": len(findings),
        "findings": findings
    }


def configure_scanners(
    monkeypatch,
    bandit_severities,
    semgrep_severities
):

    monkeypatch.setattr(
        "aegis.unified_sast.generate_sast_report",
        lambda: make_report(
            "Bandit",
            bandit_severities
        )
    )

    monkeypatch.setattr(
        "aegis.unified_sast.generate_semgrep_report",
        lambda: make_report(
            "Semgrep",
            semgrep_severities
        )
    )


def scanner_failure():

    raise RuntimeError("Scanner unavailable")


def test_combined_findings(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["LOW", "LOW"],
        ["HIGH"]
    )

    report = generate_unified_sast_report()

    assert report["total_findings"] == 3
    assert report["scanners_completed"] == 2


def test_successful_assessment(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["LOW"],
        []
    )

    report = generate_unified_sast_report()

    assert report["status"] == "completed"
    assert report["errors"] == []


def test_clean_assessment(monkeypatch):

    configure_scanners(
        monkeypatch,
        [],
        []
    )

    report = generate_unified_sast_report()

    assert report["total_findings"] == 0


def test_severity_classification(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["LOW", "MEDIUM"],
        ["HIGH", "CRITICAL"]
    )

    report = generate_unified_sast_report()

    assert report["severity_counts"] == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
        "UNKNOWN": 0
    }


def test_severity_ordering(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["LOW", "MEDIUM"],
        ["HIGH", "CRITICAL"]
    )

    report = generate_unified_sast_report()

    assert [
        finding["severity"]
        for finding in report["findings"]
    ] == [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW"
    ]


def test_unknown_severity(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["UNRECOGNISED"],
        []
    )

    report = generate_unified_sast_report()

    assert report["severity_counts"]["UNKNOWN"] == 1


def test_bandit_failure(monkeypatch):

    configure_scanners(
        monkeypatch,
        [],
        ["HIGH"]
    )

    monkeypatch.setattr(
        "aegis.unified_sast.generate_sast_report",
        scanner_failure
    )

    report = generate_unified_sast_report()

    assert report["status"] == "partial"
    assert report["scanners_failed"] == 1
    assert report["total_findings"] == 1


def test_semgrep_failure(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["LOW"],
        []
    )

    monkeypatch.setattr(
        "aegis.unified_sast.generate_semgrep_report",
        scanner_failure
    )

    report = generate_unified_sast_report()

    assert report["status"] == "partial"
    assert report["total_findings"] == 1


def test_all_scanners_fail(monkeypatch):

    monkeypatch.setattr(
        "aegis.unified_sast.generate_sast_report",
        scanner_failure
    )

    monkeypatch.setattr(
        "aegis.unified_sast.generate_semgrep_report",
        scanner_failure
    )

    report = generate_unified_sast_report()

    assert report["status"] == "failed"
    assert report["scanners_failed"] == 2
    assert len(report["errors"]) == 2


def test_human_review_required(monkeypatch):

    configure_scanners(
        monkeypatch,
        [],
        []
    )

    report = generate_unified_sast_report()

    assert report["human_review_required"] is True


def test_no_automatic_remediation(monkeypatch):

    configure_scanners(
        monkeypatch,
        ["HIGH"],
        ["CRITICAL"]
    )

    report = generate_unified_sast_report()

    assert report["remediation_executed"] is False