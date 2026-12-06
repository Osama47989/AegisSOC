import json
import sys
import asyncio

from typing import TypedDict
from datetime import datetime, timezone

from langgraph.graph import StateGraph, START, END

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from aegis.tool_agent import validate_tool_selection
from aegis.risk import calculate_risk


class AutonomousState(TypedDict, total=False):

    asset_name: str
    findings: list
    intelligence: list
    risks: list
    errors: list
    final_report: dict


async def call_security_tool(tool, arguments):

    validate_tool_selection({
        "tool": tool,
        "arguments": arguments
    })

    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "aegis.mcp_server"]
    )

    async with stdio_client(server) as streams:

        async with ClientSession(
            streams[0], streams[1]
        ) as session:

            await session.initialize()

            result = await session.call_tool(
                tool,
                arguments=arguments
            )

            if result.isError:
                raise RuntimeError("MCP tool execution failed")

            records = [
                json.loads(content.text)
                for content in result.content
                if content.type == "text"
            ]

            if len(records) == 1:

                record = records[0]

                if isinstance(record, dict) and record.get("error"):
                    raise RuntimeError(record["error"])

                return record

            return records


async def scanner_node(state):

    print("[+] Scanning authorised asset")

    result = await call_security_tool(
        "scan_authorised_asset",
        {
            "asset_name": state["asset_name"]
        }
    )

    return {
        "findings": result["findings"],
        "errors": []
    }


async def intelligence_node(state):

    intelligence = []
    errors = []
    seen = set()

    findings = sorted(
        state["findings"],
        key=lambda f: {
            "CRITICAL": 4,
            "HIGH": 3,
            "MEDIUM": 2,
            "LOW": 1
        }.get(f["severity"], 0),
        reverse=True
    )

    for finding in findings:

        cve_id = finding["vulnerability_id"]

        if not cve_id or not cve_id.startswith("CVE-"):
            continue

        if cve_id in seen:
            continue

        if len(seen) >= 3:
            break

        seen.add(cve_id)

        print(f"[+] Retrieving intelligence: {cve_id}")

        try:

            result = await call_security_tool(
                "lookup_vulnerability",
                {"cve_id": cve_id}
            )

            intelligence.append({
                "finding": finding,
                "intelligence": result
            })

        except Exception as error:

            errors.append({
                "cve_id": cve_id,
                "error": str(error)
            })

        await asyncio.sleep(6)

    return {
        "intelligence": intelligence,
        "errors": errors
    }


def risk_node(state):

    print("[+] Calculating vulnerability priorities")

    risks = []

    for record in state["intelligence"]:

        risk = calculate_risk(
            record["intelligence"],
            internet_exposed=False,
            asset_criticality=8
        )

        risks.append({
            "finding": record["finding"],
            "risk": risk
        })

    risks.sort(
        key=lambda item: (
            item["risk"].get("risk_score") or 0
        ),
        reverse=True
    )

    return {"risks": risks}


def reporting_node(state):

    print("[+] Generating investigation report")

    return {
        "final_report": {
            "platform": "AegisSOC",
            "asset": state["asset_name"],
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "total_findings": len(state["findings"]),
            "enriched_cves": len(state["intelligence"]),
            "prioritised_findings": state["risks"],
            "errors": state["errors"],
            "asset_context": {
                "internet_exposed": False,
                "criticality": 8,
                "source": "demonstration assumptions"
            },
            "status": "awaiting_human_review",
            "remediation_executed": False
        }
    }


def build_autonomous_workflow():

    graph = StateGraph(AutonomousState)

    graph.add_node("scanner", scanner_node)

    graph.add_node(
        "intelligence",
        intelligence_node
    )

    graph.add_node("risk", risk_node)

    graph.add_node("report", reporting_node)

    graph.add_edge(START, "scanner")

    graph.add_edge("scanner", "intelligence")

    graph.add_edge("intelligence", "risk")

    graph.add_edge("risk", "report")

    graph.add_edge("report", END)

    return graph.compile()


async def run_autonomous_investigation(
    asset_name="vulnerable_fixture"
):

    workflow = build_autonomous_workflow()

    result = await workflow.ainvoke({
        "asset_name": asset_name
    })

    return result["final_report"]