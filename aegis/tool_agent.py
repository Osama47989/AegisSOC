import asyncio
import json
import sys
import re
import requests

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


OLLAMA_API = "http://127.0.0.1:11434/api/generate"

MODEL = "qwen2.5:3b"


ALLOWED_TOOLS = {
    "lookup_vulnerability",
    "get_security_incidents",
    "get_incident_evidence",
    "scan_authorised_asset"
}


SYSTEM_PROMPT = """
You are AegisSOC, a defensive cybersecurity
tool-selection agent.

Select exactly one appropriate tool from the
provided tools.

Never invent tool names or arguments.
Never select unauthorised assets.
Never execute commands or remediation.

Available authorised scanning asset:
vulnerable_fixture

If no appropriate tool exists, return:

{
    "tool": null,
    "arguments": {},
    "reason": "Request cannot be fulfilled"
}

Otherwise return only a JSON object:

{
    "tool": "tool_name",
    "arguments": {},
    "reason": "Explanation for tool selection"
}
"""


def select_tool(user_request, available_tools):

    response = requests.post(
        OLLAMA_API,
        json={
            "model": MODEL,
            "system": SYSTEM_PROMPT,
            "prompt": json.dumps({
                "request": user_request,
                "available_tools": available_tools
            }),
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0
            }
        },
        timeout=300
    )

    response.raise_for_status()

    return json.loads(
        response.json()["response"]
    )


def validate_tool_selection(selection):

    if not isinstance(selection, dict):
        raise ValueError("Invalid tool selection")

    tool = selection.get("tool")
    arguments = selection.get("arguments")

    if tool not in ALLOWED_TOOLS:
        raise ValueError("Tool is not authorised")

    if not isinstance(arguments, dict):
        raise ValueError("Invalid tool arguments")

    if tool == "get_security_incidents":

        if arguments:
            raise ValueError("Unexpected arguments")

    elif tool == "lookup_vulnerability":

        if set(arguments) != {"cve_id"}:
            raise ValueError("Invalid CVE arguments")

        cve_id = arguments["cve_id"]

        if not isinstance(cve_id, str):
            raise ValueError("Invalid CVE identifier")

        if not re.fullmatch(
            r"CVE-\d{4}-\d{4,}", cve_id
        ):
            raise ValueError("Invalid CVE identifier")

    elif tool == "get_incident_evidence":

        if set(arguments) != {"incident_id"}:
            raise ValueError("Invalid incident arguments")

        incident_id = arguments["incident_id"]

        if not isinstance(incident_id, str):
            raise ValueError("Invalid incident identifier")

        if not re.fullmatch(
            r"INC-[A-F0-9]{16}", incident_id
        ):
            raise ValueError("Invalid incident identifier")

    elif tool == "scan_authorised_asset":

        if arguments != {
            "asset_name": "vulnerable_fixture"
        }:
            raise ValueError("Asset is not authorised")

    return True


async def execute_security_request(user_request):

    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "aegis.mcp_server"]
    )

    async with stdio_client(server) as (
        read_stream,
        write_stream
    ):

        async with ClientSession(
            read_stream,
            write_stream
        ) as session:

            await session.initialize()

            discovered = await session.list_tools()

            available_tools = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "schema": tool.inputSchema
                }
                for tool in discovered.tools
                if tool.name in ALLOWED_TOOLS
            ]

            selection = await asyncio.to_thread(
                select_tool,
                user_request,
                available_tools
            )

            validate_tool_selection(selection)

            result = await session.call_tool(
                selection["tool"],
                arguments=selection["arguments"]
            )

            return {
                "request": user_request,
                "selected_tool": selection["tool"],
                "arguments": selection["arguments"],
                "reason": selection.get("reason"),
                "tool_error": result.isError,
                "result": [
                    content.text
                    for content in result.content
                    if content.type == "text"
                ],
                "human_review_required": True
            }