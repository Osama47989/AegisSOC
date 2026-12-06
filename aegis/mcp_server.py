import json

from pathlib import Path
from mcp.server.fastmcp import FastMCP

from aegis.intelligence import enrich_vulnerability
from aegis.incidents import list_incidents
from aegis.incidents import get_incident_history
from aegis.scanner import scan_repository
from aegis.scanner import extract_vulnerabilities


mcp = FastMCP("AegisSOC")

PROJECT_ROOT = Path(__file__).resolve().parents[1]

ALLOWED_TARGETS = {
    "vulnerable_fixture":
        PROJECT_ROOT / "samples" / "vulnerable_app"
}


@mcp.tool()
def lookup_vulnerability(cve_id: str) -> dict:
    """Retrieve CVSS, EPSS and KEV intelligence."""

    result = enrich_vulnerability(cve_id)

    if result is None:
        return {"error": "Vulnerability not found"}

    return result


@mcp.tool()
def get_security_incidents() -> list[dict]:
    """Retrieve stored security incidents."""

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


if __name__ == "__main__":
    mcp.run(transport="stdio")