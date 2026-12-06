import os
import sys

from mcp import StdioServerParameters


def create_mcp_server_parameters():

    allowed_variables = (
        "TRIVY_CACHE_DIR",
    )

    environment = {
        name: os.environ[name]
        for name in allowed_variables
        if name in os.environ
    }

    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "aegis.mcp_server"],
        env=environment
    )