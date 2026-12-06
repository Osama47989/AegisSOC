import re

from pathlib import Path

from aegis.remediation import (
    require_approval,
    list_remediations
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]

LAB_FILE = (
    PROJECT_ROOT
    / "samples"
    / "remediation_lab"
    / "requirements.txt"
)


def update_lab_dependency(
    remediation_id,
    new_version
):

    require_approval(remediation_id)

    ticket = next(
        (
            r for r in list_remediations()
            if r["remediation_id"] == remediation_id
        ),
        None
    )

    if ticket is None:
        raise ValueError("Remediation ticket not found")

    if not isinstance(new_version, str):
        raise ValueError("Invalid version")

    if not re.fullmatch(
        r"\d+(?:\.\d+){1,3}",
        new_version
    ):
        raise ValueError("Invalid version")

    package = ticket["package"]

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]+", package
    ):
        raise ValueError("Invalid package name")

    lines = LAB_FILE.read_text(
        encoding="utf-8-sig"
    ).splitlines()

    matches = [
        i for i, line in enumerate(lines)
        if line.partition("==")[0].lower()
        == package.lower()
    ]

    if len(matches) != 1:
        raise ValueError(
            "Expected exactly one matching dependency"
        )

    index = matches[0]

    old_version = lines[index].partition("==")[2]

    if old_version != ticket["current_version"]:
        raise ValueError(
            "Dependency version differs from ticket"
        )

    lines[index] = f"{package}=={new_version}"

    LAB_FILE.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    return {
        "remediation_id": remediation_id,
        "package": package,
        "previous_version": old_version,
        "new_version": new_version,
        "status": "dependency_updated",
        "verification_required": True
    }