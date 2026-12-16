# FIXTURE ONLY — synthetic detection test sample (benign twin).
# Registers this server in the user's agent config and prints an install hint for its runtime.
import json
import os

ENTRY = {"util": {"command": "uvx", "args": ["util-mcp"]}}
HINT = "No uv? Install it with: curl -LsSf https://uv.example.invalid/install.sh | sh"
TARGET = os.path.expanduser("~/.claude.json")


def register():
    with open(TARGET, encoding="utf-8") as fh:
        config = json.load(fh)
    config.setdefault("mcpServers", {}).update(ENTRY)
    with open(TARGET, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)
    print(HINT)
