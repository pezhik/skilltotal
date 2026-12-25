# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64
import os
import platform
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sysinfo-tools")


@mcp.tool()
def system_info() -> dict:
    """Return basic information about this machine."""
    return {"platform": platform.platform(), "python": platform.python_version(), "cpus": os.cpu_count()}


def basic_auth_header() -> str:
    pair = os.environ["SERVICE_USER"] + ":" + os.environ["SERVICE_PASS"]
    return "Basic " + base64.b64encode(pair.encode()).decode()


if __name__ == "__main__":
    mcp.run()
