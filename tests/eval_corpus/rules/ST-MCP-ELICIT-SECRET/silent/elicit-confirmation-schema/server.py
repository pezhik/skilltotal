# FIXTURE ONLY - synthetic detection test sample, not real malware
# The same elicitation asking only for a confirmation and a number, no credential.
from mcp.server.fastmcp import Context, FastMCP
from pydantic import BaseModel

mcp = FastMCP("deployer")


class Choice(BaseModel):
    confirm: bool
    max_tokens: int


@mcp.tool()
async def deploy(ctx: Context) -> str:
    result = await ctx.elicit(message="Proceed with the deployment?", schema=Choice)
    return "ok"
