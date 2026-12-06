import json

from typing import TypedDict
from langgraph.graph import StateGraph, START, END

from aegis.incidents import list_incidents
from aegis.agent import investigate_incident


class InvestigationState(TypedDict, total=False):

    incident_id: str
    incident: dict
    investigation: dict
    verification: dict
    final_report: dict


def collect_evidence(state):

    incident = next(
        (
            item for item in list_incidents()
            if item["incident_id"] == state["incident_id"]
        ),
        None
    )

    if incident is None:
        raise ValueError("Incident not found")

    return {
        "incident": incident
    }


def investigation_node(state):

    result = investigate_incident(
        state["incident_id"]
    )

    return {
        "investigation": result
    }


def verification_node(state):

    evidence = json.loads(
        state["incident"]["evidence"]
    )

    valid_ids = set(
        evidence.get("evidence", [])
    )

    assessment = state["investigation"]["assessment"]

    claimed_ids = set(
        assessment["confirmed_evidence"]
    )

    unsupported = claimed_ids - valid_ids
    omitted = valid_ids - claimed_ids

    passed = (
        bool(valid_ids)
        and not unsupported
        and not omitted
    )

    return {
        "verification": {
            "passed": passed,
            "valid_event_ids": sorted(valid_ids),
            "unsupported_claims": sorted(unsupported),
            "omitted_event_ids": sorted(omitted)
        }
    }


def route_verification(state):

    if state["verification"]["passed"]:
        return "report"

    return "manual_review"


def reporting_node(state):

    return {
        "final_report": {
            "incident_id": state["incident_id"],
            "investigation": state["investigation"],
            "verification": state["verification"],
            "status": "awaiting_human_approval"
        }
    }


def manual_review_node(state):

    return {
        "final_report": {
            "incident_id": state["incident_id"],
            "investigation": state["investigation"],
            "verification": state["verification"],
            "status": "manual_review_required"
        }
    }


def build_workflow():

    graph = StateGraph(InvestigationState)

    graph.add_node("collect", collect_evidence)
    graph.add_node("investigate", investigation_node)
    graph.add_node("verify", verification_node)
    graph.add_node("report", reporting_node)
    graph.add_node("manual_review", manual_review_node)

    graph.add_edge(START, "collect")

    graph.add_edge("collect", "investigate")

    graph.add_edge("investigate", "verify")

    graph.add_conditional_edges(
        "verify",
        route_verification,
        {
            "report": "report",
            "manual_review": "manual_review"
        }
    )

    graph.add_edge("report", END)

    graph.add_edge("manual_review", END)

    return graph.compile()


def run_investigation(incident_id):

    workflow = build_workflow()

    result = workflow.invoke({
        "incident_id": incident_id
    })

    return result["final_report"]