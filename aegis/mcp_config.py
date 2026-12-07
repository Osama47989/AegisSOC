import os
import sys

from pathlib import Path
from mcp import StdioServerParameters


PROJECT_ROOT = Path(__file__).resolve().parent.parent


ALLOWED_ENVIRONMENT_VARIABLES = (
    "TRIVY_CACHE_DIR",
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "HOME",
    "LOCALAPPDATA",
    "APPDATA",
    "VIRTUAL_ENV"
)


def create_mcp_server_parameters():

    environment = {
        name: os.environ[name]
        for name in ALLOWED_ENVIRONMENT_VARIABLES
        if name in os.environ
    }

    environment["PYTHONUNBUFFERED"] = "1"

    environment["PYTHONIOENCODING"] = "utf-8"

    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "aegis.mcp_server"],
        env=environment,
        cwd=str(PROJECT_ROOT)
    )