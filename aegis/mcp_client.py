from aegis.mcp_config import create_mcp_server_parameters
import asyncio
import sys

from mcp import ClientSession
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():

    server = create_mcp_server_parameters()

    async with stdio_client(server) as (
        read_stream,
        write_stream
    ):

        async with ClientSession(
            read_stream,
            write_stream
        ) as session:

            await session.initialize()

            tools = await session.list_tools()

            print("\n--- Available MCP Tools ---")

            for tool in tools.tools:

                print(f"[+] {tool.name}")

            result = await session.call_tool(
                "get_security_incidents",
                arguments={}
            )

            print("\n--- MCP Tool Result ---")

            for content in result.content:

                if content.type == "text":

                    print(content.text)


if __name__ == "__main__":
    asyncio.run(main())