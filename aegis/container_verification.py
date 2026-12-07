from datetime import datetime, timezone

from aegis.container_security import (
    generate_container_security_report
)


def finding_identity(finding):

    return (
        finding["vulnerability_id"],
        finding["package"],
        finding["package_type"],
        finding["target"]
    )


def compare_container_security():

    baseline = generate_container_security_report(
        "baseline"
    )

    hardened = generate_container_security_report(
        "hardened"
    )

    before = {
        finding_identity(finding): finding
        for finding in baseline["findings"]
    }

    after = {
        finding_identity(finding): finding
        for finding in hardened["findings"]
    }

    resolved = [
        finding
        for identity, finding in before.items()
        if identity not in after
    ]

    remaining = [
        finding
        for identity, finding in after.items()
        if identity in before
    ]

    new_findings = [
        finding
        for identity, finding in after.items()
        if identity not in before
    ]

    severity_comparison = []

    for severity in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN"
    ):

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
        "assessment": "Container Remediation Verification",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "baseline_image": baseline["image"],
        "hardened_image": hardened["image"],
        "baseline_image_id": baseline["image_id"],
        "hardened_image_id": hardened["image_id"],
        "before_count": before_count,
        "after_count": after_count,
        "net_reduction": net_reduction,
        "reduction_percentage": reduction_percentage,
        "resolved_count": len(resolved),
        "remaining_count": len(remaining),
        "new_count": len(new_findings),
        "fixable_high_critical_before":
            baseline["fixable_high_critical"],
        "fixable_high_critical_after":
            hardened["fixable_high_critical"],
        "security_quality_gate":
            hardened["security_quality_gate"],
        "severity_comparison": severity_comparison,
        "resolved": resolved,
        "remaining": remaining,
        "new_findings": new_findings,
        "human_review_required": True,
        "automatic_remediation_executed": False
    }