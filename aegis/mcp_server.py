import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from aegis.intelligence import enrich_vulnerability
from aegis.incidents import (
    list_incidents,
    get_incident_history
)
from aegis.scanner import (
    scan_repository,
    extract_vulnerabilities
)
from aegis.sast import generate_sast_report
from aegis.cloud_security import generate_cloud_security_report


mcp = FastMCP("AegisSOC")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_TARGETS = {
    "vulnerable_fixture":
        PROJECT_ROOT / "samples" / "vulnerable_app"
}

ALLOWED_SOURCE_TARGETS = {
    "aegissoc_source": PROJECT_ROOT
}

ALLOWED_CLOUD_TARGETS = {
    "cloud_vulnerable": "vulnerable",
    "cloud_hardened": "hardened"
}


@mcp.tool()
def lookup_vulnerability(cve_id: str) -> dict:
    """Retrieve vulnerability intelligence for a CVE."""

    return enrich_vulnerability(cve_id)


@mcp.tool()
def get_security_incidents() -> list:
    """Retrieve registered security incidents."""

    incidents = list_incidents()

    return [
        {
            "incident_id": incident["incident_id"],
            "title": incident["title"],
            "severity": incident["severity"],
            "status": incident["status"]
        }
        for incident in incidents
    ]


@mcp.tool()
def get_incident_evidence(incident_id: str) -> dict:
    """Retrieve evidence for a security incident."""

    for incident in list_incidents():

        if incident["incident_id"] == incident_id:

            return {
                "incident_id": incident_id,
                "evidence": json.loads(
                    incident["evidence"]
                ),
                "history": get_incident_history(
                    incident_id
                )
            }

    return {"error": "Incident not found"}


@mcp.tool()
def scan_authorised_asset(asset_name: str) -> dict:
    """Scan an explicitly authorised local test asset."""

    if asset_name not in ALLOWED_TARGETS:

        return {
            "error": "Asset is not authorised"
        }

    target = ALLOWED_TARGETS[asset_name]

    result = scan_repository(target)

    findings = extract_vulnerabilities(result)

    return {
        "asset": asset_name,
        "total_findings": len(findings),
        "findings": findings
    }


@mcp.tool()
def scan_source_security(asset_name: str) -> dict:
    """Perform SAST on the authorised aegissoc_source asset."""

    if asset_name not in ALLOWED_SOURCE_TARGETS:

        raise ValueError(
            "Source asset is not authorised"
        )

    target = ALLOWED_SOURCE_TARGETS[asset_name]

    report = generate_sast_report(target)

    return {
        "asset": asset_name,
        **report
    }


@mcp.tool()
def scan_cloud_security(asset_name: str) -> dict:
    """
    Perform static AWS Terraform security assessment.

    Authorised assets:
    cloud_vulnerable
    cloud_hardened

    No infrastructure is deployed or modified.
    """

    if asset_name not in ALLOWED_CLOUD_TARGETS:

        raise ValueError(
            "Cloud asset is not authorised"
        )

    target = ALLOWED_CLOUD_TARGETS[asset_name]

    report = generate_cloud_security_report(target)

    return {
        "asset": asset_name,
        **report
    }


if __name__ == "__main__":

    mcp.run(transport="stdio")