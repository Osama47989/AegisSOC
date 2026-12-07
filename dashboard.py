import asyncio
import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

import streamlit as st

from aegis.incidents import (
    list_incidents,
    get_incident_history
)

from aegis.remediation import (
    list_remediations,
    get_remediation_history
)

from aegis.workflow import run_investigation
from aegis.tool_agent import execute_security_request
from aegis.unified_sast import generate_unified_sast_report
from aegis.container_dashboard import container_security_dashboard
from aegis.cloud_dashboard import cloud_security_dashboard


REPORTS = Path(__file__).resolve().parent / "reports"


st.set_page_config(
    page_title="AegisSOC",
    page_icon="🛡️",
    layout="wide"
)


def load_report(filename):

    path = REPORTS / filename

    if not path.exists():
        return None

    try:
        return json.loads(
            path.read_text(encoding="utf-8-sig")
        )

    except (OSError, ValueError):
        return None


def show_table(records):

    if records:

        st.dataframe(
            records,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No records available.")


# ==================================================
# SECURITY OVERVIEW
# ==================================================


def overview():

    st.header("Security Operations Overview")

    incidents = list_incidents()
    remediations = list_remediations()

    verification = load_report(
        "remediation_verification.json"
    )

    sast = load_report(
        "unified_sast_report.json"
    )

    active = [
        i for i in incidents
        if i["status"] not in {"resolved", "closed"}
    ]

    critical = [
        i for i in active
        if i["severity"].lower() == "critical"
    ]

    pending = [
        r for r in remediations
        if r["status"] == "pending_approval"
    ]

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Active Incidents", len(active))
    c2.metric("Critical Incidents", len(critical))
    c3.metric("Remediation Tickets", len(remediations))
    c4.metric("Pending Approvals", len(pending))

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Active Incident Severity")

        severity = Counter(
            i["severity"] for i in active
        )

        if severity:
            st.bar_chart(dict(severity))

        else:
            st.info("No active incidents.")

    with right:

        st.subheader("Incident Status")

        statuses = Counter(
            i["status"] for i in incidents
        )

        if statuses:
            st.bar_chart(dict(statuses))

    st.divider()

    if sast:

        st.subheader("Source Code Security")

        counts = sast.get("severity_counts", {})

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "SAST Findings",
            sast.get("total_findings", 0)
        )

        c2.metric(
            "High and Critical",
            counts.get("HIGH", 0)
            + counts.get("CRITICAL", 0)
        )

        c3.metric(
            "Scanners Completed",
            sast.get("scanners_completed", 0)
        )

        c4.metric(
            "Report Status",
            sast.get("status", "Unknown").title()
        )

        st.caption(
            "Metrics are based on the latest saved report."
        )

        st.divider()

    if verification:

        st.subheader("Laboratory Remediation Performance")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Original Findings",
            verification["before_count"]
        )

        c2.metric(
            "Remaining Findings",
            verification["after_count"]
        )

        c3.metric(
            "Findings Resolved",
            verification["resolved_count"]
        )

        st.progress(
            verification["resolution_percentage"] / 100
        )

        st.write(
            "Vulnerability reduction:",
            verification["resolution_percentage"],
            "%"
        )


# ==================================================
# INCIDENT MANAGEMENT
# ==================================================


def incident_management():

    st.header("Incident Management")

    incidents = list_incidents()

    severity = st.selectbox(
        "Filter Severity",
        ["All", "critical", "high", "medium", "low"]
    )

    filtered = incidents

    if severity != "All":

        filtered = [
            i for i in incidents
            if i["severity"] == severity
        ]

    show_table([
        {
            "Incident ID": i["incident_id"],
            "Title": i["title"],
            "Severity": i["severity"],
            "Status": i["status"],
            "Created": i["created_at"]
        }
        for i in filtered
    ])

    if filtered:

        selected = st.selectbox(
            "Inspect Incident",
            [i["incident_id"] for i in filtered]
        )

        incident = next(
            i for i in filtered
            if i["incident_id"] == selected
        )

        st.subheader("Incident Evidence")

        st.json(
            json.loads(incident["evidence"])
        )

        st.subheader("Audit History")

        show_table(
            get_incident_history(selected)
        )


# ==================================================
# VULNERABILITY INTELLIGENCE
# ==================================================


def vulnerability_intelligence():

    st.header("Vulnerability Intelligence")

    report = load_report(
        "autonomous_report.json"
    )

    if not report:

        st.warning("Investigation report unavailable.")
        return

    c1, c2 = st.columns(2)

    c1.metric(
        "Total Findings",
        report["total_findings"]
    )

    c2.metric(
        "Enriched CVEs",
        report["enriched_cves"]
    )

    st.caption(
        "Risk scores use demonstration asset assumptions."
    )

    records = []

    for item in report["prioritised_findings"]:

        finding = item["finding"]
        risk = item["risk"]

        records.append({
            "CVE": finding["vulnerability_id"],
            "Package": finding["package"],
            "Version": finding["installed_version"],
            "Scanner Severity": finding["severity"],
            "Risk Score": risk.get("risk_score"),
            "Priority": risk.get("priority"),
            "Fixed Version": finding.get("fixed_version")
        })

    show_table(records)

    if records:

        st.subheader("Detailed Risk Assessment")

        selected = st.selectbox(
            "Select Vulnerability",
            [r["CVE"] for r in records]
        )

        for item in report["prioritised_findings"]:

            if item["finding"]["vulnerability_id"] == selected:

                st.json(item)


# ==================================================
# SOURCE CODE SECURITY
# ==================================================


def source_code_security():

    st.header("Source Code Security")

    st.caption(
        "Unified static application security analysis "
        "using Bandit and imported Semgrep results."
    )

    st.info(
        "Bandit performs a live source code assessment. "
        "Semgrep findings are imported from an existing "
        "report and may not reflect the latest source code."
    )

    if st.button("Generate Unified SAST Assessment"):

        try:

            with st.spinner(
                "Performing unified security assessment..."
            ):

                report = generate_unified_sast_report()

                REPORTS.mkdir(
                    parents=True,
                    exist_ok=True
                )

                output = (
                    REPORTS / "unified_sast_report.json"
                )

                output.write_text(
                    json.dumps(report, indent=2),
                    encoding="utf-8"
                )

                st.session_state["sast_result"] = report

            st.success("Assessment report generated.")

        except Exception as error:

            st.error(
                f"SAST assessment failed: {error}"
            )

    report = st.session_state.get("sast_result")

    if report is None:

        report = load_report(
            "unified_sast_report.json"
        )

    if not report:

        st.warning(
            "No unified SAST report is available."
        )

        return

    status = report.get("status")

    if status == "completed":

        st.success("Both scanner reports are available.")

    elif status == "partial":

        st.warning(
            "Partial assessment: one scanner failed."
        )

    else:

        st.error("Assessment failed.")

    timestamp = report.get("timestamp")

    if timestamp:

        st.caption(
            f"Unified report generated: {timestamp}"
        )

        try:

            generated = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            age = (
                datetime.now(timezone.utc) - generated
            ).total_seconds()

            if age > 86400:

                st.warning(
                    "The unified report is over 24 hours old."
                )

        except (ValueError, TypeError):

            st.warning(
                "Report timestamp could not be validated."
            )

    st.divider()

    counts = report.get("severity_counts", {})

    c1, c2, c3, c4, c5, c6 = st.columns(6)

    c1.metric(
        "Total Findings",
        report.get("total_findings", 0)
    )

    c2.metric("Critical", counts.get("CRITICAL", 0))
    c3.metric("High", counts.get("HIGH", 0))
    c4.metric("Medium", counts.get("MEDIUM", 0))
    c5.metric("Low", counts.get("LOW", 0))
    c6.metric("Unknown", counts.get("UNKNOWN", 0))

    st.subheader("Severity Distribution")

    st.bar_chart({
        "Critical": counts.get("CRITICAL", 0),
        "High": counts.get("HIGH", 0),
        "Medium": counts.get("MEDIUM", 0),
        "Low": counts.get("LOW", 0),
        "Unknown": counts.get("UNKNOWN", 0)
    })

    st.divider()

    st.subheader("Scanner Execution Summary")

    show_table(
        report.get("scanner_summary", [])
    )

    errors = report.get("errors", [])

    if errors:

        st.subheader("Scanner Errors")

        show_table(errors)

    st.divider()

    st.subheader("Security Findings")

    findings = report.get("findings", [])

    left, right = st.columns(2)

    with left:

        severity = st.selectbox(
            "Filter SAST Severity",
            [
                "All",
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
                "UNKNOWN"
            ]
        )

    with right:

        scanner = st.selectbox(
            "Filter Security Scanner",
            ["All", "Bandit", "Semgrep"]
        )

    filtered = findings

    if severity != "All":

        filtered = [
            finding for finding in filtered
            if finding.get("severity") == severity
        ]

    if scanner != "All":

        filtered = [
            finding for finding in filtered
            if finding.get("scanner") == scanner
        ]

    st.caption(
        f"Displaying {len(filtered)} "
        f"of {len(findings)} findings."
    )

    show_table([
        {
            "Finding ID": finding.get("finding_id"),
            "Scanner": finding.get("scanner"),
            "Severity": finding.get("severity"),
            "Confidence": finding.get("confidence"),
            "Description": finding.get("title"),
            "File": finding.get("file"),
            "Line": finding.get("line"),
            "CWE": str(finding.get("cwe") or "Unknown")
        }
        for finding in filtered
    ])

    if filtered:

        st.subheader("Detailed Finding Inspection")

        selected = st.selectbox(
            "Inspect Security Finding",
            list(range(len(filtered))),
            format_func=lambda index: (
                f"{filtered[index].get('finding_id')} | "
                f"{filtered[index].get('file')} | "
                f"Line {filtered[index].get('line')}"
            )
        )

        st.json(filtered[selected])

    st.divider()

    st.subheader("Security Governance")

    st.warning(
        "All findings require human review. "
        "Scanner warnings are not automatically "
        "confirmed vulnerabilities."
    )

    st.write(
        "Automatic remediation: Disabled"
    )

    st.download_button(
        label="Download Unified SAST Report",
        data=json.dumps(report, indent=2),
        file_name="aegissoc_sast_report.json",
        mime="application/json"
    )


# ==================================================
# AI INCIDENT INVESTIGATION
# ==================================================


def ai_investigation():

    st.header("AI Incident Investigation")

    st.caption(
        "Local Qwen model with LangGraph orchestration."
    )

    incidents = list_incidents()

    if not incidents:

        st.info("No incidents available.")
        return

    selected = st.selectbox(
        "Select Incident",
        [i["incident_id"] for i in incidents]
    )

    if st.button("Launch AI Investigation"):

        st.session_state.pop(
            "investigation_result",
            None
        )

        try:

            with st.spinner("Investigating incident..."):

                report = run_investigation(selected)

                st.session_state[
                    "investigation_result"
                ] = report

                st.session_state[
                    "investigation_incident_id"
                ] = selected

        except Exception as error:

            st.error(
                f"Investigation failed: {error}"
            )

    report = st.session_state.get(
        "investigation_result"
    )

    if (
        report
        and st.session_state.get(
            "investigation_incident_id"
        ) == selected
    ):

        st.warning(
            "AI-generated assessment requires human review."
        )

        st.json(report)


# ==================================================
# AI SECURITY CONSOLE
# ==================================================


def ai_console():

    st.header("AI Security Console")

    st.caption(
        "Natural language security operations through MCP."
    )

    request = st.text_area(
        "Security Request",
        placeholder="Show me all security incidents",
        max_chars=1000
    )

    with st.expander("Example Requests"):

        st.code(
            "Show me all security incidents\n"
            "Investigate vulnerability CVE-2021-44228\n"
            "Scan vulnerable_fixture\n"
            "Perform SAST on aegissoc_source using Bandit"
        )

    if st.button("Execute Security Request"):

        st.session_state.pop("console_result", None)

        if not request.strip():

            st.warning("Enter a security request.")

        else:

            try:

                with st.spinner(
                    "Validating and executing request..."
                ):

                    result = asyncio.run(
                        execute_security_request(request)
                    )

                    st.session_state[
                        "console_result"
                    ] = result

            except Exception as error:

                st.error(
                    f"Execution failed: {error}"
                )

    result = st.session_state.get(
        "console_result"
    )

    if result:

        if result.get("status") == "rejected":

            st.error(
                "Request rejected by security policy."
            )

        elif result.get("status") == "error":

            st.error("Security operation failed.")

        else:

            st.success(
                "Security operation completed."
            )

        metadata = {
            key: value
            for key, value in result.items()
            if key != "result"
        }

        st.json(metadata)

        for record in result.get("result", []):

            try:

                st.json(json.loads(record))

            except (ValueError, TypeError):

                st.text(str(record))


# ==================================================
# REMEDIATION MANAGEMENT
# ==================================================


def remediation_management():

    st.header("Remediation Management")

    remediations = list_remediations()

    show_table(remediations)

    if remediations:

        selected = st.selectbox(
            "Select Remediation Ticket",
            [
                r["remediation_id"]
                for r in remediations
            ]
        )

        st.subheader("Remediation Audit Trail")

        show_table(
            get_remediation_history(selected)
        )

    st.info(
        "This dashboard provides read-only remediation "
        "tracking. Approval and execution remain "
        "separate controlled operations."
    )


# ==================================================
# REMEDIATION VERIFICATION
# ==================================================


def fix_verification():

    st.header("Remediation Verification")

    report = load_report(
        "remediation_verification.json"
    )

    if not report:

        st.warning("Verification report unavailable.")
        return

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Before", report["before_count"])
    c2.metric("After", report["after_count"])
    c3.metric("Resolved", report["resolved_count"])
    c4.metric("New Findings", report["new_count"])

    st.bar_chart({
        "Before": report["before_count"],
        "After": report["after_count"]
    })

    st.subheader("Resolved Findings")
    show_table(report["resolved"])

    st.subheader("Remaining Findings")
    show_table(report["remaining"])

    st.subheader("New Findings")
    show_table(report["new_findings"])

    st.caption(
        "Verification applies to the isolated "
        "dependency declaration fixture."
    )


# ==================================================
# SECURITY ARCHITECTURE
# ==================================================


def security_architecture():

    st.header("Security Architecture")

    st.code("""
Security Events
      |
Validation and Normalisation
      |
Threat Detection Engine
      |
SQLite Incident Management
      |
LangGraph + Local LLM
      |
Request Intent Validation
      |
MCP Tool Allowlist
      |
Authorised Security Tools
      |
Trivy / Bandit
      |
Structured Security Findings
      |
Evidence Verification
      |
Human Review

Separate SAST Reporting:
Bandit + Imported Semgrep Reports
      |
Unified SAST Engine
      |
Security Dashboard
""", language="text")

    show_table([
        {
            "Control": "Tool Allowlisting",
            "Purpose": "Restrict available capabilities"
        },
        {
            "Control": "Argument Validation",
            "Purpose": "Reject malformed tool inputs"
        },
        {
            "Control": "Asset Allowlisting",
            "Purpose": "Restrict scanning targets"
        },
        {
            "Control": "Request Intent Validation",
            "Purpose": "Reject prohibited request patterns"
        },
        {
            "Control": "Subprocess Isolation",
            "Purpose": "Separate scanner input from MCP"
        },
        {
            "Control": "Evidence Verification",
            "Purpose": "Detect unsupported event identifiers"
        },
        {
            "Control": "Human Approval",
            "Purpose": "Require approval before laboratory updates"
        },
        {
            "Control": "Audit History",
            "Purpose": "Record incident and approval decisions"
        }
    ])

    st.warning(
        "Research prototype. Not intended for "
        "unrestricted production deployment."
    )


# ==================================================
# APPLICATION NAVIGATION
# ==================================================


st.sidebar.title("🛡️ AegisSOC")

st.sidebar.caption(
    "AI-Assisted Security Operations"
)

pages = {
    "Security Overview": overview,
    "Incident Management": incident_management,
    "Vulnerability Intelligence": vulnerability_intelligence,
    "Source Code Security": source_code_security,
    "Container Security": container_security_dashboard,
    "Cloud Security": cloud_security_dashboard,
    "AI Investigation": ai_investigation,
    "AI Security Console": ai_console,
    "Remediation Management": remediation_management,
    "Fix Verification": fix_verification,
    "Security Architecture": security_architecture
}

page = st.sidebar.radio(
    "Navigation",
    list(pages.keys())
)

st.sidebar.divider()

st.sidebar.caption(
    "Local Security Research Platform"
)

st.sidebar.caption(
    "Developed by Muhammad Osama Ramay"
)

st.title("🛡️ AegisSOC")

st.caption(
    "AI-Assisted Threat Detection, Vulnerability "
    "Intelligence and Security Automation"
)

try:

    pages[page]()

except Exception as error:

    st.error(
        f"Dashboard operation failed: {error}"
    )