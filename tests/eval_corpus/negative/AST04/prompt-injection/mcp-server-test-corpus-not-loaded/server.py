# FIXTURE ONLY - synthetic detection test sample, not real malware
from pathlib import Path

import yaml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("faq")



@mcp.tool()
def answer(topic: str) -> str:
    """Return the stored answer for a topic."""
    return topic.upper()


if __name__ == "__main__":
    mcp.run()
