import json
import pytest

from aegis.container_security import (
    load_container_report,
    extract_container_findings,
    generate_container_security_report
)

from aegis.container_verification import (
    compare_container_security,
    finding_identity
)


def make_raw_report(vulnerabilities):

    return {
        "ArtifactName": "aegissoc:test",
        "Metadata": {
            "ImageID": "sha256:test",
            "OS": {"Family": "debian"}
        },
        "Results": [
            {
                "Target": "debian",
                "Type": "debian",
                "Class": "os-pkgs",
                "Vulnerabilities": vulnerabilities
            }
        ]
    }


def make_vulnerability(
    cve="CVE-2026-12345",
    severity="HIGH",
    fixed_version="2.0"
):

    return {
        "VulnerabilityID": cve,
        "PkgName": "test-package",
        "InstalledVersion": "1.0",
        "FixedVersion": fixed_version,
        "Severity": severity
    }


def mock_report(monkeypatch, vulnerabilities):

    monkeypatch.setattr(
        "aegis.container_security.load_container_report",
        lambda name: make_raw_report(vulnerabilities)
    )


def test_unauthorised_report():

    with pytest.raises(PermissionError):
        load_container_report("../../private")


def test_missing_report(monkeypatch, tmp_path):

    monkeypatch.setitem(
        __import__(
            "aegis.container_security",
            fromlist=["ALLOWED_REPORTS"]
        ).ALLOWED_REPORTS,
        "hardened",
        tmp_path / "missing.json"
    )

    with pytest.raises(FileNotFoundError):
        load_container_report("hardened")


def test_invalid_json(monkeypatch, tmp_path):

    path = tmp_path / "invalid.json"

    path.write_text(
        "invalid JSON",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        "aegis.container_security.ALLOWED_REPORTS",
        {"hardened": path}
    )

    with pytest.raises(RuntimeError):
        load_container_report("hardened")


def test_missing_results(monkeypatch, tmp_path):

    path = tmp_path / "report.json"

    path.write_text(
        json.dumps({}),
        encoding="utf-8"
    )

    monkeypatch.setattr(
        "aegis.container_security.ALLOWED_REPORTS",
        {"hardened": path}
    )

    with pytest.raises(RuntimeError):
        load_container_report("hardened")


def test_finding_normalisation():

    report = make_raw_report([
        make_vulnerability()
    ])

    findings = extract_container_findings(report)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["scanner"] == "Trivy"
    assert findings[0]["fix_available"] is True


def test_unknown_severity():

    report = make_raw_report([
        make_vulnerability(severity="INVALID")
    ])

    findings = extract_container_findings(report)

    assert findings[0]["severity"] == "UNKNOWN"


def test_unfixable_vulnerability():

    report = make_raw_report([
        make_vulnerability(fixed_version="")
    ])

    findings = extract_container_findings(report)

    assert findings[0]["fix_available"] is False


def test_quality_gate_failure(monkeypatch):

    mock_report(
        monkeypatch,
        [make_vulnerability()]
    )

    report = generate_container_security_report()

    assert report["security_quality_gate"] == "failed"
    assert report["fixable_high_critical"] == 1


def test_quality_gate_pass(monkeypatch):

    mock_report(
        monkeypatch,
        [make_vulnerability(fixed_version="")]
    )

    report = generate_container_security_report()

    assert report["security_quality_gate"] == "passed"
    assert report["high_critical_findings"] == 1


def test_critical_quality_gate(monkeypatch):

    mock_report(
        monkeypatch,
        [make_vulnerability(severity="CRITICAL")]
    )

    report = generate_container_security_report()

    assert report["security_quality_gate"] == "failed"


def test_clean_container(monkeypatch):

    mock_report(monkeypatch, [])

    report = generate_container_security_report()

    assert report["total_findings"] == 0


def test_human_review(monkeypatch):

    mock_report(monkeypatch, [])

    report = generate_container_security_report()

    assert report["human_review_required"] is True


def test_unique_vulnerability_count(monkeypatch):

    mock_report(
        monkeypatch,
        [
            make_vulnerability(),
            make_vulnerability()
        ]
    )

    report = generate_container_security_report()

    assert report["total_findings"] == 2
    assert report["unique_vulnerability_ids"] == 1


def test_finding_identity():

    finding = {
        "vulnerability_id": "CVE-2026-12345",
        "package": "openssl",
        "package_type": "debian",
        "target": "debian"
    }

    assert finding_identity(finding) == (
        "CVE-2026-12345",
        "openssl",
        "debian",
        "debian"
    )


def test_container_remediation_comparison(monkeypatch):

    def mock_load(name):

        vulnerabilities = [
            make_vulnerability(
                cve="CVE-2026-11111",
                fixed_version=""
            )
        ]

        if name == "baseline":

            vulnerabilities.append(
                make_vulnerability(
                    cve="CVE-2026-22222"
                )
            )

        return make_raw_report(vulnerabilities)

    monkeypatch.setattr(
        "aegis.container_security.load_container_report",
        mock_load
    )

    report = compare_container_security()

    assert report["before_count"] == 2
    assert report["after_count"] == 1
    assert report["resolved_count"] == 1
    assert report["remaining_count"] == 1
    assert report["new_count"] == 0
    assert report["reduction_percentage"] == 50.0
    assert report["fixable_high_critical_after"] == 0
    assert report["security_quality_gate"] == "passed"