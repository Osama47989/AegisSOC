from datetime import datetime, timezone

from aegis.scanner import (
    scan_repository,
    extract_vulnerabilities
)


def capture_vulnerability_baseline(repository):

    findings = extract_vulnerabilities(
        scan_repository(repository)
    )

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "repository": str(repository),
        "total_findings": len(findings),
        "findings": findings
    }


def finding_key(finding):

    return (
        finding["vulnerability_id"],
        finding["package"].lower(),
        finding["target"]
    )


def compare_scan_results(before, after):

    previous = {
        finding_key(f): f
        for f in before["findings"]
    }

    current = {
        finding_key(f): f
        for f in after["findings"]
    }

    resolved = previous.keys() - current.keys()

    remaining = previous.keys() & current.keys()

    introduced = current.keys() - previous.keys()

    total_before = len(previous)

    reduction = (
        len(resolved) / total_before * 100
        if total_before else 0
    )

    return {
        "before_count": total_before,
        "after_count": len(current),

        "resolved_count": len(resolved),
        "remaining_count": len(remaining),
        "new_count": len(introduced),

        "resolution_percentage": round(reduction, 2),

        "resolved": [
            previous[key]
            for key in sorted(resolved)
        ],

        "remaining": [
            current[key]
            for key in sorted(remaining)
        ],

        "new_findings": [
            current[key]
            for key in sorted(introduced)
        ]
    }