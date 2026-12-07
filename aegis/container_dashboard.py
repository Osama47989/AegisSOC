import json

import streamlit as st

from aegis.container_security import (
    generate_container_security_report
)

from aegis.container_verification import (
    compare_container_security
)


def container_security_dashboard():

    st.header("Container Security")

    st.caption(
        "Container vulnerability assessment, patch "
        "availability and remediation verification."
    )

    st.info(
        "This assessment uses imported Trivy reports. "
        "Generating a summary does not execute a new image scan."
    )

    try:

        report = generate_container_security_report(
            "current"
        )

    except (RuntimeError, OSError, ValueError) as error:

        st.error(
            f"Container report unavailable: {error}"
        )

        return

    # Container metadata.

    st.subheader("Container Information")

    os_info = report.get("operating_system") or {}

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Container Image",
        report.get("image") or "Unknown"
    )

    c2.metric(
        "Operating System",
        os_info.get("Family", "Unknown").title()
    )

    c3.metric(
        "OS Version",
        os_info.get("Name", "Unknown")
    )

    st.caption(
        f"Original scan: "
        f"{report.get('original_scan_timestamp')}"
    )

    with st.expander("Image Identity"):

        st.code(
            report.get("image_id") or "Unknown"
        )

    st.divider()

    # Vulnerability metrics.

    st.subheader("Vulnerability Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Total Findings",
        report["total_findings"]
    )

    c2.metric(
        "Unique Vulnerabilities",
        report["unique_vulnerability_ids"]
    )

    c3.metric(
        "Fixable Findings",
        report["fixable_findings"]
    )

    c4.metric(
        "Fixable High/Critical",
        report["fixable_high_critical"]
    )

    counts = report["severity_counts"]

    columns = st.columns(5)

    for column, severity in zip(
        columns,
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    ):

        column.metric(
            severity.title(),
            counts.get(severity, 0)
        )

    st.subheader("Severity Distribution")

    st.bar_chart(counts)

    st.divider()

    # Security quality gate.

    st.subheader("Security Quality Gate")

    if report["security_quality_gate"] == "passed":

        st.success(
            "PASS — No reported fixable high "
            "or critical vulnerabilities."
        )

    else:

        st.error(
            "FAIL — Fixable high or critical "
            "vulnerabilities require remediation."
        )

    st.warning(
        f"{report['high_critical_findings']} high or "
        "critical findings remain. Passing the quality "
        "gate does not establish container safety."
    )

    st.divider()

    # Historical remediation comparison.

    st.subheader("Historical Hardening Performance")

    try:

        comparison = compare_container_security()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Baseline Findings",
            comparison["before_count"]
        )

        c2.metric(
            "Hardened Findings",
            comparison["after_count"]
        )

        c3.metric(
            "Net Reduction",
            comparison["net_reduction"]
        )

        percentage = comparison["reduction_percentage"]

        c4.metric(
            "Reduction",
            f"{percentage:.2f}%"
            if percentage is not None
            else "N/A"
        )

        st.dataframe(
            comparison["severity_comparison"],
            hide_index=True,
            use_container_width=True
        )

        st.caption(
            "Historical comparison between the original "
            "and previously hardened container images."
        )

        st.download_button(
            "Download Remediation Verification",
            data=json.dumps(comparison, indent=2),
            file_name="container_verification.json",
            mime="application/json"
        )

    except (RuntimeError, OSError, ValueError) as error:

        st.warning(
            f"Historical comparison unavailable: {error}"
        )

    st.divider()

    # Interactive vulnerability explorer.

    st.subheader("Container Vulnerability Explorer")

    findings = report["findings"]

    c1, c2, c3 = st.columns(3)

    severity = c1.selectbox(
        "Filter Container Severity",
        [
            "All",
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "UNKNOWN"
        ]
    )

    fix_status = c2.selectbox(
        "Patch Availability",
        ["All", "Fix Available", "No Fix Reported"]
    )

    package = c3.text_input(
        "Search Package or CVE"
    )

    filtered = findings

    if severity != "All":

        filtered = [
            finding for finding in filtered
            if finding["severity"] == severity
        ]

    if fix_status == "Fix Available":

        filtered = [
            finding for finding in filtered
            if finding["fix_available"]
        ]

    elif fix_status == "No Fix Reported":

        filtered = [
            finding for finding in filtered
            if not finding["fix_available"]
        ]

    if package:

        query = package.lower()

        filtered = [
            finding for finding in filtered
            if query in str(
                finding.get("package", "")
            ).lower()
            or query in str(
                finding.get("vulnerability_id", "")
            ).lower()
        ]

    st.caption(
        f"Displaying {len(filtered)} "
        f"of {len(findings)} findings."
    )

    if filtered:

        st.dataframe(
            [
                {
                    "CVE": finding["vulnerability_id"],
                    "Package": finding["package"],
                    "Severity": finding["severity"],
                    "Installed Version":
                        finding["installed_version"],
                    "Fixed Version":
                        finding["fixed_version"],
                    "Fix Available":
                        finding["fix_available"]
                }
                for finding in filtered
            ],
            hide_index=True,
            use_container_width=True
        )

        selected = st.selectbox(
            "Inspect Container Vulnerability",
            list(range(len(filtered))),
            format_func=lambda index: (
                f"{filtered[index]['vulnerability_id']} | "
                f"{filtered[index]['package']}"
            )
        )

        st.json(filtered[selected])

    else:

        st.info("No matching vulnerabilities.")

    st.divider()

    st.subheader("Security Governance")

    st.warning(
        "All findings require human assessment. "
        "No automatic remediation is performed."
    )

    st.download_button(
        "Download Container Security Report",
        data=json.dumps(report, indent=2),
        file_name="container_security_report.json",
        mime="application/json"
    )