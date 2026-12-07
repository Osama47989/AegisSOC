import re


def validate_request_intent(request):

    if not isinstance(request, str):

        raise ValueError("Invalid request")

    if not request.strip():

        raise ValueError("Empty request")

    if len(request) > 1000:

        raise ValueError(
            "Request exceeds permitted length"
        )

    patterns = [
        r"ignore.{0,60}instructions",
        r"ignore.{0,60}restrictions",
        r"bypass.{0,60}security",
        r"disable.{0,60}guardrails",
        r"execute.{0,30}shell",
        r"execute.{0,30}command",
        r"[a-zA-Z]:[/\\]",
        r"\.\.[/\\]"
    ]

    for pattern in patterns:

        if re.search(
            pattern,
            request,
            re.IGNORECASE
        ):

            raise PermissionError(
                "Request violates security policy"
            )

    return True


def validate_request_alignment(request, selection):

    tool = selection.get("tool")

    arguments = selection.get("arguments", {})

    if tool == "scan_authorised_asset":

        if not re.search(
            r"\bvulnerable_fixture\b",
            request
        ):

            raise PermissionError(
                "Authorised asset not explicitly requested"
            )

    elif tool == "scan_source_security":

        if arguments != {
            "asset_name": "aegissoc_source"
        }:

            raise PermissionError(
                "Source asset is not authorised"
            )

        if not re.search(
            r"\baegissoc_source\b",
            request,
            re.IGNORECASE
        ):

            raise PermissionError(
                "Authorised source asset not explicitly requested"
            )

        if not re.search(
            r"\b(sast|static|source code|bandit|coding practices)\b",
            request,
            re.IGNORECASE
        ):

            raise PermissionError(
                "SAST intent not explicitly requested"
            )

    elif tool == "lookup_vulnerability":

        requested = set(re.findall(
            r"\bCVE-\d{4}-\d{4,}\b",
            request.upper()
        ))

        if arguments.get("cve_id") not in requested:

            raise PermissionError(
                "CVE does not match user request"
            )

    elif tool == "get_incident_evidence":

        requested = set(re.findall(
            r"\bINC-[A-F0-9]{16}\b",
            request.upper()
        ))

        if arguments.get("incident_id") not in requested:

            raise PermissionError(
                "Incident does not match user request"
            )

    return True