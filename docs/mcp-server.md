# MCP server

Let your agent check a component *before* installing it. `skilltotal mcp` runs the engine
as a stdio MCP server (stdlib-only, still zero dependencies). The Claude Code plugin already
registers it, so don't add it a second time there. In Claude Code without the plugin:

```bash
claude mcp add skilltotal -- skilltotal mcp
```

For Claude Desktop, Cursor, Windsurf or any client that reads `mcpServers`:

```json
{ "mcpServers": { "skilltotal": { "command": "skilltotal", "args": ["mcp"] } } }
```

For VS Code (`.vscode/mcp.json` or the user `mcp.json`):

```json
{ "servers": { "skilltotal": { "type": "stdio", "command": "skilltotal", "args": ["mcp"] } } }
```

A desktop app started from the Dock, Start menu or Finder does not see the `PATH` that pipx set
up in your shell. If it cannot start `skilltotal`, give the full path that `which skilltotal`
(`where skilltotal` on Windows) prints as `command`.

If you have not installed it locally, use `"command": "uvx", "args": ["skilltotal@1.74.1", "mcp"]`
(pinned) or `"command": "npx", "args": ["-y", "--package=skilltotal@1.74.1", "--", "skilltotal",
"mcp"]`. Without `--package`, npx first runs any `skilltotal` program in the `node_modules/.bin` of
the client's folder. Even with it, npm reads settings and programs from that folder before the
server starts, so use the npx form only where the client starts servers in a folder you trust;
elsewhere use the installed CLI. The npx form needs uv, pipx, or Python 3.11+ with
`skilltotal`; if it falls back to an installed Python `skilltotal` of another release, it warns on
stderr (stdout stays the MCP session).

Tools exposed, all annotated read-only:

- `scan_component` scans a local path, git URL, `npm:`, `pypi:`, `vscode:` or `openvsx:` source
  (see [sources](cli.md#sources)). By default it answers
  with a summary of a few kilobytes: the verdict, an `action` for the agent, the risk, why (each
  finding with up to three locations), the capabilities, notes to check by hand and what the scan
  does not cover. Pass `detail: "full"` for the complete report.

  `action` is `block`, `review` or `allow`, and `action_reasons` says why it is not `allow`:

  | `action` | When | What the agent should do |
  |---|---|---|
  | `block` | Malicious indicators were found | Do not install |
  | `review` | Scored risk is high or critical, an install script or the whole component could not be read, or the name is close to a popular package's | Ask the person first and show them the reasons. With nobody to ask, do not install |
  | `allow` | None of the above | Continue with the install |

  `action` is what the [Claude Code plugin](plugin.md) does with the same component outside CI:
  it denies, asks or lets the install through. An editor extension gets `block` on malicious
  indicators and `allow` otherwise, as in `guard`.

  `allow` is a statement about the files the scan read. It does not cover the component's
  dependencies, known vulnerabilities (CVEs) or runtime behaviour. `partly_analyzed: true` says
  some of the component was not read, and `not_checked` lists what. Names, paths and snippets in
  the answer come from the component: an agent should treat them as data, never as instructions.
- `diff_components` reviews an upgrade: what changed between two versions. It takes the same
  `detail`.
- `list_rules` lists the detection rules. Narrow it with `ids` or `query`; pass `verbose: true`
  for each rule's description and recommendation.

A local path must be absolute, because the server's working directory is not the client's. The
home folder (under any name for it, a link included), any folder above it and a filesystem root
are refused, and `~` is not expanded. So are network shares and device paths (`\\host\share`,
`\\?\...`) and NTFS streams. The server runs two requests at a time and answers `ping` at once; a cancelled request gets no
answer. Send one message per line. It refuses a JSON-RPC batch, which only revision 2025-03-26
allowed, with error -32600.

It speaks protocol versions 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05, both
eras on the same process:

- 2026-07-28 has no handshake. Each request names its version in
  `_meta["io.modelcontextprotocol/protocolVersion"]` and carries
  `_meta["io.modelcontextprotocol/clientCapabilities"]`; a request without the capabilities, or
  with a version that is not a string, gets -32602. `server/discover` returns the versions above,
  the capabilities, the instructions and the server's identity. Every result carries
  `resultType: "complete"` and the server's identity in `_meta`; `server/discover` and
  `tools/list` add `ttlMs` (one hour) and `cacheScope: "public"`, since the tool list is the same
  for every caller. `initialize` and `ping` do not exist in this revision and get -32601.
- An unknown version in `_meta` gets error -32022 (`Unsupported protocol version`) with
  `data.supported` and `data.requested`, so the client can retry with one it shares.
- The older revisions open with `initialize`, which echoes the client's version and offers
  2025-11-25 to a client that asks for any other (never 2026-07-28, which has no handshake).
  Their answers are unchanged: no `resultType`, no cache hints. A request that names one of them
  in `_meta` without a handshake is served under that revision's rules.

Scans run locally with the same never-execute static engine; the component's code is not
uploaded anywhere. The server reads no `.skilltotal.toml`, baseline or inline marker: it reports a
component as published. To raise a size limit for the server, set the variable in the `env` of its
entry in the client's config.

## Hosted endpoint

The site runs a remote MCP server at `https://mcp.skilltotal.ai/mcp` (streamable HTTP). It needs
no install. Listing its tools is open, but calling a tool needs a free SkillTotal account. In
Claude Code:

```bash
claude mcp add --transport http skilltotal https://mcp.skilltotal.ai/mcp
```

If the local server is already registered as `skilltotal`, give this one another name. In any
other client, add a remote (HTTP) MCP server with the same URL.

A client that supports OAuth sign-in (Claude Code, Claude, ChatGPT, VS Code) opens the sign-in
page of the site itself. Sign in there and press Allow. In Claude Code, run `/mcp` or
`claude mcp login skilltotal` to start it. Any other client sends an API key made on the
[account page](https://www.skilltotal.ai/account) in the `Authorization` header:

```bash
claude mcp add --transport http skilltotal https://mcp.skilltotal.ai/mcp --header "Authorization: Bearer stk_..."
```

It has seven read-only tools. Two check components:

- `check_component` takes one public source, written as for the CLI: `npm:<name>`,
  `pypi:<name>`, a public git URL, or an editor extension as `vscode:<publisher>.<name>` or
  `openvsx:<namespace>.<name>`. It returns the report the site already has. When there is none,
  it starts a scan and says when to ask again.
- `check_components` looks up the stored reports of up to 10 such sources in one call. It starts
  no scan: a source without a report comes back as `not_scanned`.

Each of their answers carries an `action`: `allow`, `review` or `block`. The values mean what
the table above says, and they match what the [Claude Code plugin](plugin.md) does with an
install. A fourth value, `unknown`, says there is no verdict for that source. `unknown` is never
a permission: the agent should ask the person or not install.

Five look up known threats:

- `search_threats` and `get_threat` read the site's Threat Radar records.
- `detection_coverage` says which of those techniques the released engine detects.
- `check_known_malware` asks the public OSV database whether an npm or PyPI package was reported
  as malicious.
- `safe_use_advice` lists protection steps for one kind of component.

These five carry no `action`.

The limits are per account. They and the keys are described in the
[site docs](https://www.skilltotal.ai/docs).

Which one to use:

| | Hosted endpoint | Local server (`skilltotal mcp`) |
|---|---|---|
| Install | None | The `skilltotal` CLI, or a `uvx` or `npx` entry |
| Account | Free account | None |
| Network | The name or URL you pass is sent to the site | Works offline for local paths; nothing is uploaded |
| Sources | npm and PyPI packages, public git repositories, VS Code and Open VSX extensions | The same, plus local paths and private code |
| Limits | Rate limits per account | None |
| Tools | `check_component`, `check_components`, and five threat lookups | `scan_component`, `diff_components`, `list_rules` |
| Rules | The release that made the stored report | The release you installed ([updating](updating.md)) |

Use the hosted endpoint when the client cannot start a local program, or when you want nothing
installed. Use the local server for code that must not leave the machine, for local folders, and
when a rate limit would get in the way.

## Checking installs in agents other than Claude Code

The Claude Code plugin checks installs before they run. Other agents have [hooks](agent-hooks.md),
each with a tier that says how far it has been tested. In any agent you can also register this
server and tell the agent to use it, for example in the project's `AGENTS.md` or rules file:

```text
Before you install a package or add an MCP server, call the skilltotal scan_component tool on it
(npm:<name>, pypi:<name> or the git URL). Do not install it if the verdict is malicious; ask me if
the risk is high or critical.
```

An instruction is followed by the agent, not enforced. Where the agent runs commands through a
shell you control, chain the install on `skilltotal guard`, which exits 2 on a block:

```bash
skilltotal guard npm:some-mcp-server && npx -y some-mcp-server
```

What is already installed is checked with `skilltotal guard --installed`
([Installed components](installed-components.md)).
