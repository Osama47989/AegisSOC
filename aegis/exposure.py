import re
import time
import requests

from aegis.scanner import (
    scan_repository,
    extract_vulnerabilities
)

from aegis.intelligence import enrich_vulnerability
from aegis.risk import calculate_risk


SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0
}


def analyse_exposure(
    repository_path,
    internet_exposed=False,
    asset_criticality=5,
    limit=5
):

    scan_result = scan_repository(repository_path)

    findings = extract_vulnerabilities(scan_result)

    findings.sort(
        key=lambda finding: SEVERITY_ORDER.get(
            finding["severity"], 0
        ),
        reverse=True
    )

    reports = []
    intelligence_cache = {}

    for finding in findings[:limit]:

        cve_id = finding["vulnerability_id"]

        print(f"[+] Investigating {cve_id}")

        report = {
            "finding": finding,
            "intelligence": None,
            "risk": None,
            "error": None
        }

        if not re.fullmatch(
            r"CVE-\d{4}-\d{4,}", cve_id or ""
        ):
            report["error"] = "Unsupported vulnerability ID"
            reports.append(report)
            continue

        try:

            if cve_id not in intelligence_cache:

                intelligence_cache[cve_id] = (
                    enrich_vulnerability(cve_id)
                )

                time.sleep(6)

            intelligence = intelligence_cache[cve_id]

            if intelligence is None:
                report["error"] = "Intelligence unavailable"

            else:

                report["intelligence"] = intelligence

                report["risk"] = calculate_risk(
                    intelligence,
                    internet_exposed,
                    asset_criticality
                )

        except requests.RequestException as error:

            report["error"] = str(error)

        reports.append(report)

    reports.sort(
        key=lambda report: (
            (report["risk"] or {}).get("risk_score")
            or 0
        ),
        reverse=True
    )

    return {
        "repository": str(repository_path),
        "total_findings": len(findings),
        "analysed_findings": len(reports),
        "remaining_findings": len(findings) - len(reports),
        "reports": reports
    }