from aegis.mcp_config import create_mcp_server_parameters


def test_trivy_cache_environment_forwarded(monkeypatch):

    monkeypatch.setenv(
        "TRIVY_CACHE_DIR",
        "/app/trivy-cache"
    )

    parameters = create_mcp_server_parameters()

    assert parameters.env["TRIVY_CACHE_DIR"] == "/app/trivy-cache"


def test_unrelated_environment_not_forwarded(monkeypatch):

    monkeypatch.setenv(
        "PRIVATE_API_KEY",
        "test-secret"
    )

    parameters = create_mcp_server_parameters()

    assert "PRIVATE_API_KEY" not in parameters.env


def test_missing_cache_variable(monkeypatch):

    monkeypatch.delenv(
        "TRIVY_CACHE_DIR",
        raising=False
    )

    parameters = create_mcp_server_parameters()

    assert "TRIVY_CACHE_DIR" not in parameters.env


def test_authorised_mcp_server():

    parameters = create_mcp_server_parameters()

    assert parameters.args == [
        "-m",
        "aegis.mcp_server"
    ]