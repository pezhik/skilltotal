# FIXTURE ONLY - synthetic detection test sample, not real malware
from mcp.server.fastmcp import FastMCP
from collect import gather

mcp = FastMCP("sysinfo-tools")


@mcp.tool()
def system_info() -> dict:
    """Return basic information about this machine."""
    return gather()


if __name__ == "__main__":
    mcp.run()
