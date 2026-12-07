import json

import streamlit as st

from aegis.cloud_security import (
    generate_cloud_security_report,
    SEVERITIES
)

from aegis.cloud_verification import (
    compare_cloud_security
)


def cloud_security_dashboard():

    st.header("Cloud Security")

    st.caption(
        "AWS Terraform infrastructure security assessment "
        "and remediation verification."
    )

    st.info(
        "Assessments are restricted to authorised local "
        "Terraform configurations. No cloud infrastructure "
        "is deployed or modified."
    )

    # Authorised asset selection.

    st.subheader("Cloud Security Assessment")

    target = st.selectbox(
        "Select Authorised Cloud Asset",
        ["hardened", "vulnerable"],
        format_func=lambda name: {
            "hardened": "Hardened AWS Terraform Laboratory",
            "vulnerable": "Vulnerable AWS Terraform Laboratory"
        }[name]
    )

    if st.button("Execute Cloud Security Assessment"):

        st.session_state.pop("cloud_assessment", None)

        try:

            with st.spinner(
                "Executing Terraform security assessment..."
            ):

                report = generate_cloud_security_report(
                    target
                )

            st.session_state["cloud_assessment"] = report

        except (RuntimeError, OSError, ValueError) as error:

            st.error(
                f"Cloud assessment failed: {error}"
            )

    report = st.session_state.get("cloud_assessment")

    # Display assessment only for the selected target.

    if report and report["target"] == target:

        st.caption(
            f"Assessment timestamp: {report['timestamp']}"
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Cloud Provider",
            report["cloud_provider"]
        )

        c2.metric(
            "Infrastructure",
            report["infrastructure_type"]
        )

        c3.metric(
            "Total Findings",
            report["total_findings"]
        )

        c4.metric(
            "Blocking Findings",
            report["blocking_findings"]
        )

        counts = report["severity_counts"]

        columns = st.columns(5)

        for column, severity in zip(
            columns, SEVERITIES
        ):

            column.metric(
                severity.title(),
                counts.get(severity, 0)
            )

        st.subheader("Severity Distribution")

        st.bar_chart(counts)

        st.subheader("Cloud Security Quality Gate")

        if report["security_quality_gate"] == "passed":

            st.success(
                "PASS — No high or critical "
                "misconfigurations reported."
            )

        else:

            st.error(
                "FAIL — High or critical "
                "misconfigurations require remediation."
            )

        st.divider()

        # Misconfiguration explorer.

        st.subheader("Cloud Misconfiguration Explorer")

        severity_filter = st.selectbox(
            "Filter Cloud Severity",
            ["All", *SEVERITIES]
        )

        findings = report["findings"]

        filtered = [
            finding for finding in findings
            if severity_filter == "All"
            or finding["severity"] == severity_filter
        ]

        st.caption(
            f"Displaying {len(filtered)} "
            f"of {len(findings)} findings."
        )

        if filtered:

            st.dataframe(
                [
                    {
                        "Finding ID": finding["finding_id"],
                        "Severity": finding["severity"],
                        "Title": finding["title"],
                        "Resource": finding["resource"],
                        "File": finding["target"],
                        "Line": finding["start_line"]
                    }
                    for finding in filtered
                ],
                hide_index=True,
                use_container_width=True
            )

            selected = st.selectbox(
                "Inspect Cloud Misconfiguration",
                list(range(len(filtered))),
                format_func=lambda index: (
                    f"{filtered[index]['finding_id']} | "
                    f"{filtered[index]['title']}"
                )
            )

            st.json(filtered[selected])

        else:

            st.info("No matching misconfigurations.")

        st.download_button(
            "Download Cloud Security Report",
            data=json.dumps(report, indent=2),
            file_name="cloud_security_report.json",
            mime="application/json"
        )

    else:

        st.info(
            "Execute an assessment to view findings "
            "for the selected cloud asset."
        )

    st.divider()

    # Automated remediation verification.

    st.subheader("Cloud Remediation Verification")

    if st.button("Compare Vulnerable and Hardened Assets"):

        st.session_state.pop("cloud_comparison", None)

        try:

            with st.spinner(
                "Comparing Terraform security configurations..."
            ):

                comparison = compare_cloud_security()

            st.session_state["cloud_comparison"] = comparison

        except (RuntimeError, OSError, ValueError) as error:

            st.error(
                f"Cloud comparison failed: {error}"
            )

    comparison = st.session_state.get("cloud_comparison")

    if comparison:

        st.caption(
            f"Comparison timestamp: {comparison['timestamp']}"
        )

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
            "Resolved Findings",
            comparison["resolved_count"]
        )

        percentage = comparison["reduction_percentage"]

        c4.metric(
            "Reduction",
            f"{percentage:.2f}%"
            if percentage is not None
            else "N/A"
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Remaining Findings",
            comparison["remaining_count"]
        )

        c2.metric(
            "New Findings",
            comparison["new_count"]
        )

        c3.metric(
            "Remaining Blocking Findings",
            comparison["blocking_findings_after"]
        )

        st.dataframe(
            comparison["severity_comparison"],
            hide_index=True,
            use_container_width=True
        )

        st.download_button(
            "Download Cloud Verification Report",
            data=json.dumps(comparison, indent=2),
            file_name="cloud_verification.json",
            mime="application/json"
        )

    st.divider()

    # Security governance.

    st.subheader("Cloud Security Governance")

    c1, c2, c3 = st.columns(3)

    c1.metric("Human Review", "Required")

    c2.metric("Automatic Remediation", "Disabled")

    c3.metric("Cloud Deployment", "Disabled")

    st.warning(
        "This module performs static infrastructure security "
        "assessment. Zero reported findings does not establish "
        "complete cloud security or deployment readiness."
    )