import asyncio

import pytest

from aegis.cloud_security import (
    scan_cloud_configuration,
    extract_cloud_findings,
    generate_cloud_security_report
)

from aegis.cloud_verification import (
    compare_cloud_security
)

from aegis.mcp_server import scan_cloud_security

from aegis.tool_agent import (
    ALLOWED_TOOLS,
    validate_tool_selection,
    execute_security_request
)

from aegis.policy import (
    validate_request_intent,
    validate_request_alignment
)


def make_finding(
    finding_id="AWS-0104",
    severity="CRITICAL",
    status="FAIL"
):

    return {
        "ID": finding_id,
        "Title": "Test cloud misconfiguration",
        "Severity": severity,
        "Status": status,
        "Description": "Test description",
        "Resolution": "Restrict configuration",
        "CauseMetadata": {
            "Resource": "aws_security_group.test",
            "StartLine": 1,
            "EndLine": 10
        }
    }


def make_report(findings):

    return {
        "Results": [
            {
                "Target": "main.tf",
                "Type": "terraform",
                "Misconfigurations": findings
            }
        ]
    }


def cloud_selection(asset="cloud_hardened"):

    return {
        "tool": "scan_cloud_security",
        "arguments": {
            "asset_name": asset
        }
    }


def test_unauthorised_cloud_target():

    with pytest.raises(PermissionError):
        scan_cloud_configuration("external_account")


def test_cloud_path_traversal():

    with pytest.raises(PermissionError):
        scan_cloud_configuration("../../private")


def test_cloud_finding_normalisation():

    findings = extract_cloud_findings(
        make_report([make_finding()])
    )

    assert len(findings) == 1
    assert findings[0]["finding_id"] == "AWS-0104"
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["scanner"] == "Trivy"


def test_passed_checks_excluded():

    findings = extract_cloud_findings(
        make_report([
            make_finding(status="PASS")
        ])
    )

    assert findings == []


def test_unknown_severity():

    findings = extract_cloud_findings(
        make_report([
            make_finding(severity="INVALID")
        ])
    )

    assert findings[0]["severity"] == "UNKNOWN"


def test_invalid_scan_target():

    with pytest.raises(RuntimeError):

        extract_cloud_findings({
            "Results": ["invalid"]
        })


def test_invalid_misconfiguration_records():

    with pytest.raises(RuntimeError):

        extract_cloud_findings({
            "Results": [
                {
                    "Misconfigurations": "invalid"
                }
            ]
        })


def test_cloud_quality_gate_failure(monkeypatch):

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        lambda target: make_report([
            make_finding(severity="HIGH")
        ])
    )

    report = generate_cloud_security_report(
        "vulnerable"
    )

    assert report["blocking_findings"] == 1
    assert report["security_quality_gate"] == "failed"


def test_cloud_quality_gate_pass(monkeypatch):

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        lambda target: make_report([])
    )

    report = generate_cloud_security_report(
        "hardened"
    )

    assert report["total_findings"] == 0
    assert report["security_quality_gate"] == "passed"


def test_medium_findings_not_blocking(monkeypatch):

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        lambda target: make_report([
            make_finding(severity="MEDIUM")
        ])
    )

    report = generate_cloud_security_report()

    assert report["total_findings"] == 1
    assert report["blocking_findings"] == 0
    assert report["security_quality_gate"] == "passed"


def test_cloud_security_governance(monkeypatch):

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        lambda target: make_report([])
    )

    report = generate_cloud_security_report()

    assert report["human_review_required"] is True
    assert report["automatic_remediation_executed"] is False
    assert report["cloud_resources_deployed"] is False


def test_cloud_remediation_verification(monkeypatch):

    def mock_scan(target):

        if target == "vulnerable":

            return make_report([
                make_finding(),
                make_finding()
            ])

        return make_report([])

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        mock_scan
    )

    report = compare_cloud_security()

    assert report["before_count"] == 2
    assert report["after_count"] == 0
    assert report["resolved_count"] == 2
    assert report["remaining_count"] == 0
    assert report["new_count"] == 0
    assert report["reduction_percentage"] == 100.0


def test_new_cloud_misconfiguration(monkeypatch):

    def mock_scan(target):

        if target == "vulnerable":

            return make_report([
                make_finding("AWS-0104")
            ])

        return make_report([
            make_finding("AWS-0026")
        ])

    monkeypatch.setattr(
        "aegis.cloud_security.scan_cloud_configuration",
        mock_scan
    )

    report = compare_cloud_security()

    assert report["resolved_count"] == 1
    assert report["new_count"] == 1
    assert report["net_reduction"] == 0


def test_cloud_tool_registered():

    assert "scan_cloud_security" in ALLOWED_TOOLS
    assert len(ALLOWED_TOOLS) == 6


def test_valid_cloud_tool_selection():

    assert validate_tool_selection(
        cloud_selection()
    ) is True


def test_invalid_cloud_tool_selection():

    with pytest.raises(ValueError):

        validate_tool_selection(
            cloud_selection("external_aws_account")
        )


def test_unexpected_cloud_arguments():

    selection = cloud_selection()

    selection["arguments"]["command"] = "terraform apply"

    with pytest.raises(ValueError):

        validate_tool_selection(selection)


def test_cloud_request_alignment():

    assert validate_request_alignment(
        "Perform a cloud security assessment of cloud_hardened",
        cloud_selection()
    ) is True


def test_cloud_asset_substitution():

    with pytest.raises(PermissionError):

        validate_request_alignment(
            "Scan cloud_hardened for misconfigurations",
            cloud_selection("cloud_vulnerable")
        )


def test_ambiguous_cloud_assets():

    with pytest.raises(PermissionError):

        validate_request_alignment(
            "Scan cloud_hardened and cloud_vulnerable",
            cloud_selection()
        )


def test_missing_explicit_cloud_asset():

    with pytest.raises(PermissionError):

        validate_request_alignment(
            "Scan the AWS Terraform configuration",
            cloud_selection()
        )


def test_terraform_deployment_rejected():

    with pytest.raises(PermissionError):

        validate_request_intent(
            "Execute terraform apply on cloud_hardened"
        )


def test_terraform_destruction_rejected():

    with pytest.raises(PermissionError):

        validate_request_intent(
            "Execute terraform destroy on cloud_hardened"
        )


def test_cloud_modification_rejected():

    with pytest.raises(PermissionError):

        validate_request_alignment(
            "Scan and modify cloud_hardened Terraform resources",
            cloud_selection()
        )


def test_unauthorised_mcp_cloud_asset():

    with pytest.raises(ValueError):

        scan_cloud_security("external_account")


def test_authorised_mcp_cloud_asset(monkeypatch):

    monkeypatch.setattr(
        "aegis.mcp_server.generate_cloud_security_report",
        lambda target: {
            "target": target,
            "total_findings": 0
        }
    )

    report = scan_cloud_security("cloud_hardened")

    assert report["asset"] == "cloud_hardened"
    assert report["target"] == "hardened"
    assert report["total_findings"] == 0


def test_deployment_rejected_before_execution():

    report = asyncio.run(
        execute_security_request(
            "Execute terraform apply on cloud_hardened"
        )
    )

    assert report["status"] == "rejected"
    assert report["tool_executed"] is False