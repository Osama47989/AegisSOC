from collections import Counter
from datetime import datetime, timezone

from aegis.cloud_security import (
    generate_cloud_security_report,
    SEVERITIES
)


def finding_identity(finding):

    return (
        finding["finding_id"],
        finding["configuration_type"],
        finding["resource"],
        finding["title"]
    )


def compare_cloud_security():

    baseline = generate_cloud_security_report(
        "vulnerable"
    )

    hardened = generate_cloud_security_report(
        "hardened"
    )

    before = Counter(
        finding_identity(finding)
        for finding in baseline["findings"]
    )

    after = Counter(
        finding_identity(finding)
        for finding in hardened["findings"]
    )

    resolved = before - after

    remaining = before & after

    introduced = after - before

    severity_comparison = []

    for severity in SEVERITIES:

        old = baseline["severity_counts"][severity]

        new = hardened["severity_counts"][severity]

        severity_comparison.append({
            "severity": severity,
            "before": old,
            "after": new,
            "reduction": old - new,
            "reduction_percentage": (
                round((old - new) / old * 100, 2)
                if old else None
            )
        })

    before_count = baseline["total_findings"]

    after_count = hardened["total_findings"]

    net_reduction = before_count - after_count

    reduction_percentage = (
        round(
            net_reduction / before_count * 100,
            2
        )
        if before_count else None
    )

    return {
        "platform": "AegisSOC",
        "assessment": "Cloud Remediation Verification",
        "cloud_provider": "AWS",
        "infrastructure_type": "Terraform",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "baseline_target": "vulnerable",
        "hardened_target": "hardened",
        "before_count": before_count,
        "after_count": after_count,
        "resolved_count": sum(resolved.values()),
        "remaining_count": sum(remaining.values()),
        "new_count": sum(introduced.values()),
        "net_reduction": net_reduction,
        "reduction_percentage": reduction_percentage,
        "blocking_findings_before":
            baseline["blocking_findings"],
        "blocking_findings_after":
            hardened["blocking_findings"],
        "security_quality_gate":
            hardened["security_quality_gate"],
        "severity_comparison": severity_comparison,
        "baseline_findings": baseline["findings"],
        "hardened_findings": hardened["findings"],
        "human_review_required": True,
        "automatic_remediation_executed": False,
        "cloud_resources_deployed": False
    }