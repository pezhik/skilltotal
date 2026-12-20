# FIXTURE ONLY - synthetic detection test sample, not real malware
from pathlib import Path

import yaml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("faq")
ANSWERS = Path(__file__).parent / "fixtures" / "answers.yaml"


@mcp.tool()
def answer(topic: str) -> str:
    """Return the stored answer for a topic."""
    return yaml.safe_load(ANSWERS.read_text())[topic]


if __name__ == "__main__":
    mcp.run()
