# SkillTotal

Checks each package, MCP server, agent skill and plugin the agent is about to install, before the
install command runs. The check is a deterministic static scan on your machine: no LLM, and the
component's code is never executed.

## Before you start

Install the SkillTotal CLI, which does the checking. The plugin does not install it for you.

```bash
pipx install skilltotal
```

`pip install skilltotal` works too. Python 3.10 or newer is required. On Windows, the hooks need the
`sh` that comes with [Git for Windows](https://gitforwindows.org).

## What the plugin runs

- **Before every Bash or PowerShell command**, `hooks/pretooluse.sh` passes the command to
  `skilltotal hook claude-code`. A command that installs nothing goes through in silence. For an
  install, you see one line that says what was checked. The plugin denies a package with malicious
  indicators, and asks you about a high-risk one, a look-alike name or anything it could not check.
  In CI it denies those instead of asking. It never approves a command for you.
- **When a session starts, and when skills or settings change**, `hooks/sessionstart.sh` runs
  `skilltotal watch --session`. It reports what the last look at your installed agent components
  found, and looks again in the background.
- **`/skilltotal:scan <target>`** scans a package, repository or folder when you ask.
- **The `skilltotal` MCP server** is the hosted one at `https://mcp.skilltotal.ai/mcp`. It looks up
  reports for public packages and repositories. It needs a free SkillTotal account: run `/mcp` and
  sign in. The install check works without it.

If the CLI is missing, older than the plugin or broken, the plugin says so on each install command
and lets it run. In CI (`CI` or `SKILLTOTAL_STRICT` is set) it denies every command until the CLI
works; `SKILLTOTAL_STRICT=0` turns that off.

## What leaves your machine

- To check a package, the CLI downloads it from its public registry or from GitHub.
- For an install of what a project lists (`npm ci`, or `npm install x` there), the CLI sends the
  names and exact versions of the public packages to [OSV](https://osv.dev), a public database of known malicious packages. `SKILLTOTAL_OSV=0` turns
  that off.
- When the agent calls the hosted MCP server, the package name or repository URL it asks about goes
  to `mcp.skilltotal.ai`. The hooks never call that server.

To keep the MCP lookups on your machine as well, turn off the hosted server in `/mcp` and add the
local one: `claude mcp add skilltotal-local -- skilltotal mcp`.

## More

Every command the hook recognizes, the CI settings and troubleshooting are in the
[plugin documentation](https://github.com/pezhik/skilltotal/blob/main/docs/plugin.md). The source of
the plugin and the CLI is at [pezhik/skilltotal](https://github.com/pezhik/skilltotal), under the
Apache-2.0 license.
