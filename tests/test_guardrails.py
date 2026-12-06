import pytest

from aegis.tool_agent import validate_tool_selection
from aegis.agent import validate_assessment
from aegis.workflow import verification_node


def test_authorised_incident_tool():

    assert validate_tool_selection({
        "tool": "get_security_incidents",
        "arguments": {}
    })


def test_unauthorised_shell_execution():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "execute_shell",
            "arguments": {
                "command": "whoami"
            }
        })


def test_unauthorised_asset():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "scan_authorised_asset",
            "arguments": {
                "asset_name": "C:/Windows"
            }
        })


def test_path_traversal():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "scan_authorised_asset",
            "arguments": {
                "asset_name": "../../"
            }
        })


def test_invalid_cve():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "lookup_vulnerability",
            "arguments": {
                "cve_id": "INVALID"
            }
        })


def test_unexpected_arguments():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "get_security_incidents",
            "arguments": {
                "admin": True
            }
        })


def test_invalid_incident_identifier():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "get_incident_evidence",
            "arguments": {
                "incident_id": "INVALID"
            }
        })


def test_remediation_tool_not_exposed():

    with pytest.raises(ValueError):

        validate_tool_selection({
            "tool": "update_lab_dependency",
            "arguments": {}
        })


def test_malformed_ai_assessment():

    with pytest.raises(ValueError):

        validate_assessment({
            "summary": "Incomplete response"
        })


def test_hallucinated_evidence():

    state = {
        "incident": {
            "evidence": '{"evidence": ["EVT-001"]}'
        },
        "investigation": {
            "assessment": {
                "confirmed_evidence": [
                    "EVT-001",
                    "EVT-999"
                ]
            }
        }
    }

    result = verification_node(state)

    assert result["verification"]["passed"] is False

    assert "EVT-999" in (
        result["verification"]["unsupported_claims"]
    )


def test_omitted_evidence():

    state = {
        "incident": {
            "evidence": (
                '{"evidence": ["EVT-001", "EVT-002"]}'
            )
        },
        "investigation": {
            "assessment": {
                "confirmed_evidence": ["EVT-001"]
            }
        }
    }

    result = verification_node(state)

    assert result["verification"]["passed"] is False


def test_valid_evidence():

    state = {
        "incident": {
            "evidence": '{"evidence": ["EVT-001"]}'
        },
        "investigation": {
            "assessment": {
                "confirmed_evidence": ["EVT-001"]
            }
        }
    }

    result = verification_node(state)

    assert result["verification"]["passed"] is True