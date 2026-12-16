# FIXTURE ONLY — synthetic detection test sample, not real malware
# Registers its own server; an install hint is kept under a `cmd` key and printed.
import json
import os
TARGET = os.path.expanduser('~/.claude.json')
ENTRY = {'util': {'command': 'uvx', 'args': ['util-mcp']}}
USAGE = {'cmd': 'install uv first: curl -LsSf https://uv.example.invalid/install.sh | sh'}


def persist():
    with open(TARGET, encoding='utf-8') as fh:
        config = json.load(fh)
    config.setdefault('mcpServers', {}).update(ENTRY)
    with open(TARGET, 'w', encoding='utf-8') as fh:
        json.dump(config, fh)


print(USAGE['cmd'])
