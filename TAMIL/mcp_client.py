import argparse
import asyncio
import json
import os
import sys
from dotenv import load_dotenv
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

load_dotenv()

def get_server_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_server.py")

async def run_operation(operation, params):
    server_params = StdioServerParameters(command=sys.executable, args=[get_server_script_path()])
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(name=operation, arguments=params)
            items = getattr(result, "content", []) or []
            if items and getattr(items[0], "text", None):
                print(items[0].text)
            else:
                print(result)

async def main():
    parser = argparse.ArgumentParser(description="MCP Client")
    parser.add_argument("operation", help="Operation name (scan, get_mx, get_ns, get_txt, validate_txt, send_email, verify_email, generate_dns_challenge, verify_dns_challenge, whois_lookup, rdap_lookup, get_domain_details)")
    parser.add_argument("domain", nargs="?", help="Target domain")
    parser.add_argument("--email", help="Email for verification")
    parser.add_argument("--token", help="Email verification token")
    args = parser.parse_args()

    op_args = {}
    if args.domain:
        op_args["domain"] = args.domain
    if args.email:
        # 🔹 send_email needs "to_email", but get_domain_details needs "email"
        if args.operation == "get_domain_details":
            op_args["email"] = args.email
        else:
            op_args["to_email"] = args.email
    if args.token:
        op_args["token"] = args.token

    await run_operation(args.operation, op_args)

if __name__ == "__main__":
    asyncio.run(main())
