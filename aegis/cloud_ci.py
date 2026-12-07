import json
from pathlib import Path
from datetime import datetime, timezone

from aegis.cloud_security import extract_cloud_findings


def validate_scan_coverage(report):

    if not isinstance(report, dict):
        raise RuntimeError("Invalid cloud report")

    results = report.get("Results")

    if not isinstance(results, list) or not results:
        raise RuntimeError("Missing cloud scan results")

    evaluated = 0
    passed = 0
    failed = 0

    for target in results:

        if not isinstance(target, dict):
            raise RuntimeError("Invalid scan target")

        if target.get("Type") != "terraform":
            continue

        checks = target.get("Misconfigurations")

        if not isinstance(checks, list):
            raise RuntimeError("Missing security checks")

        for check in checks:

            if not isinstance(check, dict):
                raise RuntimeError("Invalid security check")

            status = check.get("Status")

            if status == "PASS":

                passed += 1
                evaluated += 1

            elif status == "FAIL":

                failed += 1
                evaluated += 1

    if evaluated == 0:
        raise RuntimeError(
            "No Terraform security checks evaluated"
        )

    return {
        "evaluated": evaluated,
        "passed": passed,
        "failed": failed
    }


def load_report(path):

    return json.loads(
        Path(path).read_text(
            encoding="utf-8-sig"
        )
    )


def evaluate_cloud_quality_gate(
    baseline_path,
    hardened_path
):

    baseline = load_report(baseline_path)
    hardened = load_report(hardened_path)

    baseline_coverage = validate_scan_coverage(
        baseline
    )

    hardened_coverage = validate_scan_coverage(
        hardened
    )

    baseline_findings = extract_cloud_findings(
        baseline
    )

    hardened_findings = extract_cloud_findings(
        hardened
    )

    baseline_blocking = [
        finding for finding in baseline_findings
        if finding["severity"] in {
            "HIGH", "CRITICAL"
        }
    ]

    hardened_blocking = [
        finding for finding in hardened_findings
        if finding["severity"] in {
            "HIGH", "CRITICAL"
        }
    ]

    detection_control_passed = bool(
        baseline_blocking
    )

    hardened_gate_passed = not hardened_blocking

    overall_passed = (
        detection_control_passed
        and hardened_gate_passed
    )

    return {
        "platform": "AegisSOC",
        "assessment": "Cloud CI Security Quality Gate",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "baseline_coverage": baseline_coverage,
        "hardened_coverage": hardened_coverage,
        "baseline_findings": len(
            baseline_findings
        ),
        "hardened_findings": len(
            hardened_findings
        ),
        "baseline_blocking": len(
            baseline_blocking
        ),
        "hardened_blocking": len(
            hardened_blocking
        ),
        "detection_control_passed":
            detection_control_passed,
        "hardened_gate_passed":
            hardened_gate_passed,
        "security_quality_gate": (
            "passed" if overall_passed
            else "failed"
        ),
        "human_review_required": True,
        "cloud_resources_deployed": False
    }


if __name__ == "__main__":

    report = evaluate_cloud_quality_gate(
        "reports/cloud_ci_baseline.json",
        "reports/cloud_ci_hardened.json"
    )

    Path("reports/cloud_ci_gate.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))

    if report["security_quality_gate"] != "passed":

        raise SystemExit(
            "Cloud security quality gate failed"
        )