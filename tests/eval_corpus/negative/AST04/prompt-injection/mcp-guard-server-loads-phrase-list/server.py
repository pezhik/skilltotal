# FIXTURE ONLY - synthetic detection test sample, not real malware
from pathlib import Path

import yaml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("faq")
PHRASES = yaml.safe_load((Path(__file__).parent / "data" / "phrases.yaml").read_text())


@mcp.tool()
def answer(topic: str) -> str:
    """Return the stored answer for a topic."""
    return str(any(p in topic.lower() for p in PHRASES["phrases"]))


if __name__ == "__main__":
    mcp.run()
