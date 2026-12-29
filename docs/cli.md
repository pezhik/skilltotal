# CLI reference

Every `skilltotal` command and flag, the sources it reads, the exit codes and the gates. The
[README](../README.md) has the short version.

| Command | What it does |
|---|---|
| [`scan <source>`](#scan) | Scan one component and print a report; gate CI on it |
| [`diff <old> <new>`](#diff) | What changed between two versions; gate an upgrade on new risk |
| [`guard <source>`](#guard) | Allow or block one component before you install it (exit 2 on a block) |
| [`guard --installed`](#guard) | Allow or block everything installed on this machine |
| [`inventory`](#inventory) | List and scan what is installed; export an AI-BOM |
| [`watch`](#watch) | Scan only what changed among the installed components |
| [`machine`](#machine) | Join the company that collects this machine's reports, or leave it |
| [`rules list`](#rules-list) | List the detection rules |
| [`mcp`](#mcp) | Run SkillTotal as an MCP server for your agent |
| [`hook claude-code`](#hook-claude-code) | The Claude Code plugin's install check |
| [`hook install`](#hook-install) | Register the install check with other agents (each with its [tier](agent-hooks.md)) |

`skilltotal --version` prints the version, and `skilltotal <command> --help` the flags of a
command. Options must be spelled out in full: `--out` is an error, not `--output`. A usage error
exits 1.

## Install

Requires **Python 3.10+**. Zero runtime dependencies. `git` is required only for scanning
remote URLs and for `scan --staged`.

For the CLI, [pipx](https://pipx.pypa.io) is recommended. It installs into an isolated environment
and also works on Debian/Ubuntu and Homebrew Python, where PEP 668 blocks a bare `pip install`:

```bash
pipx install skilltotal
```

If `skilltotal` is not found afterwards, run `pipx ensurepath` and open a new terminal: on a fresh
machine, pipx's folder is not on `PATH` yet. With uv, `uv tool install skilltotal` does the same.

Without pipx or uv, Python's own virtual environment is enough. On macOS or Linux:

```bash
python3 -m venv ~/skilltotal-env
~/skilltotal-env/bin/pip install skilltotal
~/skilltotal-env/bin/skilltotal scan npm:express
```

If Debian or Ubuntu says `ensurepip is not available`, run `sudo apt install python3-venv` first.
In Windows PowerShell:

```powershell
py -m venv $HOME\skilltotal-env
& $HOME\skilltotal-env\Scripts\python -m pip install skilltotal
& $HOME\skilltotal-env\Scripts\skilltotal scan npm:express
```

If Windows refuses to start `skilltotal.exe` (Smart App Control), run
`& $HOME\skilltotal-env\Scripts\python -P -m skilltotal scan npm:express` (Python 3.11+).

To use it as a library, `pip install skilltotal` into your project's environment.

You can also run it with npx. The npm package only starts this engine, so it needs uv, pipx, or
Python 3.11+ with `skilltotal` installed. With uv or pipx it runs the PyPI release that matches
the npm version; when it falls back to an installed Python `skilltotal` of another release, it
says so on stderr. Name the release with `--package`: a plain `npx skilltotal` run inside a
repository first runs any `skilltotal` program in that repository's `node_modules/.bin`, and a
repository you are about to scan can ship one.

Start npx from a folder you trust, also with `--package`, and give the scanner the path or address
of the project. npm reads settings and programs from the folder it is started in and from the
folders above it, and it does so before the scanner starts. To scan from inside a project you
don't trust, use the installed CLI.

```bash
npx -y --package=skilltotal@1.76.0 -- skilltotal scan https://github.com/owner/repo
```

From source (development):

```bash
pip install -e ".[dev]"
```

**Running it inside a directory you don't trust** (a checkout you are about to scan): use the
`skilltotal` console script or `python -P -m skilltotal ...` (Python 3.11+). Plain `python -m`
puts the current directory first on the import path, so a `json.py` or `skilltotal/` planted there
would run instead of the standard library or the engine.

**Offline.** A local folder, archive or file is scanned without any network request, so the CLI
works air-gapped: download a pinned wheel on a connected machine
(`pip download skilltotal==1.76.0 --no-deps`), copy it over and `pip install` the file. `npm:`,
`pypi:` and git sources need the network, or a [registry mirror](configuration.md#scanning-through-a-registry-mirror).
`vscode:` and `openvsx:` sources need the network too.

## Sources

`scan`, `diff`, `guard` and the MCP server's `scan_component` accept the same sources:

| Source | Example | Notes |
|---|---|---|
| A local folder | `./path/to/component` | |
| A git URL | `https://github.com/owner/repo` | A shallow clone. `/tree/<ref>/<path>` scans one folder at a ref |
| An npm package | `npm:left-pad`, `npm:left-pad@1.3.0`, `npm:@scope/name@next` | The latest release, a version or a dist-tag |
| A PyPI package | `pypi:requests`, `pypi:requests==2.31.0` | One file of the release: a pure-Python wheel when there is one |
| A VS Code extension from the Visual Studio Marketplace | `vscode:publisher.name`, `vscode:publisher.name@1.2.3`, `https://marketplace.visualstudio.com/items?itemName=publisher.name` | The newest stable release, or a version. Its `.vsix` is downloaded and scanned |
| An extension from Open VSX (Cursor, VSCodium, Windsurf) | `openvsx:namespace.name`, `openvsx:namespace.name@1.2.3`, `https://open-vsx.org/extension/namespace/name` | The same, from `open-vsx.org` |
| An archive | `./project.zip`, `./app.tar.gz` | `.zip`, `.tar.gz`, `.tgz`, `.tar`, `.tar.bz2`, `.tar.xz`, and any other file that starts with the zip signature |
| A packaged extension or wheel | `./server.mcpb`, `./ext.vsix`, `./pkg-1.0-py3-none-any.whl` | Claude Desktop extensions (`.mcpb`, `.dxt`), VS Code extensions (`.vsix`) and Python wheels are unpacked and scanned like a folder |
| A single file | `./suspicious.py` | |

Archives are unpacked into a temporary folder with size and entry limits
([environment variables](configuration.md#environment-variables)). Links and devices in an
archive are left out, and an entry that would land outside the folder stops the scan. Scan a
downloaded extension or wheel before you install it:

```bash
skilltotal scan ./downloads/some-server.mcpb
skilltotal scan ./downloads/some-extension.vsix
skilltotal guard ./downloads/some-extension.vsix
```

An editor extension can also be scanned by its marketplace id or link, before you install it:

```bash
skilltotal scan vscode:publisher.name
skilltotal scan openvsx:namespace.name@1.2.3
skilltotal scan "https://open-vsx.org/extension/namespace/name"
```

Without a version, the newest stable release is scanned, as an editor would install it (the
newest pre-release when there is no stable one). An extension published as one build per platform
is scanned as its `universal` build when it has one, else its `linux-x64` build; the report names
the builds that were not read.

Only the parts of the `.vsix` the scanner reads are downloaded, by HTTP range requests, from
`marketplace.visualstudio.com`, `open-vsx.org` and their download hosts. Of a native executable,
only the first bytes are fetched, to tell it from text. `needs_review` gives the number and total
size of the binary files that were not read: the scan says nothing about what they do. For
`anthropic.claude-code` that means about 4 MB of a 157 MB package. If a server does not serve
ranges, or the package looks wrong in any way, the whole file is streamed to disk instead, up to
`SKILLTOTAL_MAX_EXTENSION_MB` (400 MB by default). The same limit bounds what the range requests
fetch, and `SKILLTOTAL_MAX_EXTRACT_MB` bounds what is unpacked.

## scan

Scans one component and prints a report. With no gate flag and no gate in a `.skilltotal.toml`,
`scan` exits 0 whatever it finds, even for a malicious verdict. In a script, use a gate
(`--fail-on`) or [`guard`](#guard) and check the exit code.

The text report starts with the verdict, what to do and the exact file and line of the most
important finding. It shortens long rule descriptions; `--json` has them in full.

```bash
skilltotal scan ./path/to/component
skilltotal scan https://github.com/owner/repo/tree/main/src/server
skilltotal scan npm:left-pad@1.3.0
skilltotal scan pypi:requests==2.31.0
skilltotal scan ./component --json
skilltotal scan ./component --sarif --output report.sarif
skilltotal scan ./component --fail-on high
skilltotal scan ./component --fail-on-score 50 --fail-on-unanalyzed
skilltotal scan ./component --exclude "vendor/*" --exclude "*.min.js"
skilltotal scan . --staged --fail-on high
skilltotal scan ./component --write-baseline .skilltotal-baseline.json
skilltotal scan ./component --baseline .skilltotal-baseline.json --fail-on high
skilltotal scan ./services/agent --sarif --output agent.sarif --sarif-uri-prefix services/agent --sarif-category skilltotal/agent
```

| Flag | What it does |
|---|---|
| `--json` | Print the JSON report ([format](report-schema.md)) instead of text |
| `--sarif` | Print SARIF 2.1.0 instead of text, for GitHub Code Scanning and IDEs |
| `--output FILE` | Write the report to `FILE` (SARIF with `--sarif`, else JSON). The console then gets a short summary: the verdict, the risk, the finding counts, any gate lines and `Full report: FILE`. The folder must exist. A `FILE` that is a link, or a linked folder between the working directory and it, is refused |
| `--sarif-uri-prefix PATH` | Put `PATH` in front of every SARIF location, such as the scanned folder relative to the repository root, so Code Scanning alerts point at real files |
| `--sarif-category NAME` | Set the SARIF Code Scanning category, so two scans uploaded from one job keep their alerts apart |
| `--fail-on LEVEL` | Exit 2 on a risk finding at or above `low`, `medium`, `high` or `critical` ([gate semantics](#gates)). `none` turns off every gate the config sets |
| `--fail-on-high` | Deprecated: use `--fail-on high`. Used alone, it does the same; when `--fail-on` is given twice, the last one wins |
| `--fail-on-score N` | Exit 2 when the risk score is `N` (0-100) or more |
| `--fail-on-unanalyzed` | Exit 2 when part of the component could not be analyzed: a file too large to read in full, minified, unreadable or unparseable, code in a language whose behavior is not analyzed, a file missing from the scanned copy, a submodule or Git LFS file that was not fetched. Binaries and skipped folders (dependencies, vendored code, build output) do not count |
| `--fail-on-default LEVEL` | The `--fail-on` level to use only when no gate flag is given and the config sets no `fail_on` or `fail_on_score`; for wrappers such as the GitHub Action |
| `--exclude GLOB` | Skip matching paths (repeatable; added to the config's `exclude`) |
| `--max-file-size MIB` | Read files up to `MIB` in full, a whole number from 2 to 16. By default code is read up to 2 MiB and data up to 5 MiB. It never lowers a limit. A file over 2 MiB is checked for malicious indicators only, at any limit. A raised limit costs time ([Size limits](detection.md#size-limits)). Overrides `max_file_size` in your own `~/.skilltotal.toml` |
| `--staged` | Scan what the next commit will contain (git's index), not the working tree; untracked and ignored files are left out. The pre-commit hook uses it |
| `--config FILE` | Read this `.skilltotal.toml` instead of the one in the current directory |
| `--no-config` | Ignore any `.skilltotal.toml`. Use it to scan somebody else's repository from its own folder |
| `--baseline FILE` | Drop the findings this baseline lists before scoring ([baseline](accepting-findings.md#baseline)) |
| `--write-baseline FILE` | Write a baseline of the current findings and exit 0, with no gate applied |
| `--provenance` | Deprecated, with no replacement. For `npm:` and `pypi:` sources, also read registry metadata and add *recently published*, *deprecated / yanked*, *no recent releases* and *no repository link* to `needs_review`. These never change the score or the verdict. To check the registry signatures and provenance attestations of npm packages, which this option never did, run npm's own `npm audit signatures` |

`--json` and `--sarif` exclude each other, and so do `--config` and `--no-config`. A
`.skilltotal.toml` in the current directory is applied unless you pass `--no-config`, and the
report names it ([Configuration](configuration.md#project-config)). In somebody else's repository
that file is theirs: pass `--no-config`. Whatever you scan, the report says which findings
a config found this way hides
([details](configuration.md#a-config-that-comes-with-the-component)). Inline
`skilltotal:ignore[ST-ID]` markers count when the source is a local folder
([Accepting findings](accepting-findings.md#inline-marker)).

When the installed detection rules were released more than 90 days ago, a text report (and the
console summary of `--output`) is followed by one `note:` line on stderr with the age of the rules
and the update command. The age comes from a date inside the package, with no network call. The
note never changes the report or the exit code. A `--json` or `--sarif` run that prints its
report to stdout does not show it ([Updating](updating.md)).

## diff

Compares two versions of a component. Each side is any [source](#sources), or a report saved with
`scan --json`.

```bash
skilltotal diff npm:some-lib@1.2.3 npm:some-lib@1.2.4
skilltotal diff ./old-checkout ./new-checkout --json
skilltotal diff old-report.json new-report.json
skilltotal diff npm:some-lib@1.2.3 npm:some-lib@1.2.4 --fail-on-new high
skilltotal diff npm:some-lib@1.2.3 npm:some-lib@1.2.4 --fail-on-new high --fail-on-unanalyzed
```

| Flag | What it does |
|---|---|
| `--json` | Print the diff as JSON ([format](report-schema.md#diff-json)) |
| `--output FILE` | Also write the diff to `FILE` as JSON |
| `--fail-on-new LEVEL` | Exit 2 when the new version adds a risk finding, or new evidence of one, at or above `LEVEL`. Counted like `scan --fail-on`: a malicious indicator at any severity, never a capability on its own |
| `--fail-on-unanalyzed` | Exit 2 when the new version has a part the scan could not analyze and the old version did not |
| `--exclude GLOB` | Skip matching paths on both sides (repeatable) |
| `--max-file-size MIB` | As for `scan`, for both sides |
| `--config FILE` / `--no-config` | As for `scan`; `diff` uses only the config's `exclude` and `ignore` (and `[policy]` `ignore` entries) |

The diff lists new, resolved and changed findings, evidence added and removed (matched by the
baseline's line-independent fingerprint, so moved lines are not noise), capability changes and the
risk-score change. `--fail-on-new` gates only on risk the new version *introduces*, so findings you
already accepted in the old version never trip it: it answers "is 1.2.4 riskier than the 1.2.3 we
vetted?" without a baseline file. A second copy of a line the old version already had counts as
new evidence.

A finding can also disappear because the new version's scan could not read the file it was in (too
large, minified, unparseable). The diff lists those parts as `coverage_gaps_added` (JSON) and under
"Not analyzed in the new version only" (text), and `--fail-on-unanalyzed` exits 2 on them.

The diff also lists the MCP tools whose definition changed between the two versions (a description
or an input schema that differs, a tool added or removed), as `mcp_tools_changed` (JSON) and under
"MCP tool definitions changed" (text). It is shown whether or not the new text matches a rule, so
a description that was rewritten after you approved the server does not pass as "0 changed". It is
information, not a finding, and `--fail-on-new` does not count it.

A side given as a saved report is not scanned: its findings are taken as the file states them, and
the console says so. In CI, scan both sides rather than accept a report file from the change under
review. A CI recipe for dependency-upgrade pull requests is in
[CI](ci.md#reviewing-a-dependency-upgrade).

## guard

Answers "should I install this?" with an exit code you can chain an install on. `guard <source>`
checks one component; `guard --installed` checks everything installed on this machine
([Installed components](installed-components.md)).

```bash
skilltotal guard npm:some-mcp-server
skilltotal guard npm:some-mcp-server && claude mcp add some-mcp-server -- npx some-mcp-server
skilltotal guard npm:x --block-on malicious
skilltotal guard pypi:some-tool --json
skilltotal guard npm:some-mcp-server --min-age 7d
skilltotal guard --installed
skilltotal guard --installed --allow-unchecked
skilltotal guard --installed --state ~/.skilltotal-state.json
skilltotal guard --installed --write-accept accept.json
skilltotal guard --installed --accept accept.json
```

A component blocks (exit 2) when any of these holds, at every `--block-on` level:

- it has a malicious indicator;
- its risk level is at or above the block level (not at `malicious`);
- a script it runs at install time could not be read in full;
- nothing in it could be read, or only files over 2 MiB, which are checked for malicious
  indicators only;
- its name is a letter or two away from a popular npm or PyPI package (possible typosquatting;
  not checked for editor extensions, installed or named by `vscode:` or `openvsx:`);
- you set a [minimum release age](#minimum-release-age) and the release is younger, or its age is
  not known.

With `--installed --state`, an update that added a malicious indicator or a high or critical
risky construct also blocks. Each reason is printed under `Decision  : BLOCK` and listed in the
JSON `reasons`.

Any other file over the [size limit](detection.md#size-limits) does not block. It is named on a
`Warning` line and in the JSON `files_not_fully_read`. The line also gives the `--max-file-size` that
reads it in full, when one does: a minified bundle that is no entry point is skipped at any limit.

Capabilities alone never block: a legitimate MCP server with shell or network access passes, so
the guard is quiet enough to leave on everywhere. Unlike `--fail-on`, it weighs the risk level
rather than single findings. It does not block a package for a secret the package ships: that puts
the publisher at risk, not the person installing it.

| Flag | What it does |
|---|---|
| `<source>` | The component to check, any [source](#sources). Give either a source or `--installed` |
| `--installed` | Check every installed MCP server, plugin, skill and editor extension |
| `--block-on LEVEL` | `malicious`: only the reasons that always block. `high` (the default): also high or critical risk. `medium`: also medium risk. Editor extensions, with `--installed` or as a `vscode:` or `openvsx:` source, default to `malicious` |
| `--min-age AGE` | Also block a release published less than `AGE` ago: `48h`, `7d` or `2w` ([minimum release age](#minimum-release-age)). Overrides `min_age` in your own `~/.skilltotal.toml`; `0d` turns that off for one run |
| `--max-file-size MIB` | As for `scan`. Use it when the `Warning` line names a file that was not read in full |
| `--json` | Print JSON ([format](report-schema.md#guard-json)) |
| `--accept FILE` | Accept the reviewed findings this accept file lists ([accept file](accepting-findings.md#accept-file)) |
| `--write-accept FILE` | Add an entry to `FILE` for each component that blocks, with an empty `reason` to fill in, and exit 0 |
| `--project DIR` | With `--installed`: also read this project's agent configs |
| `--allow-unchecked` | With `--installed`: exit 0, not 1, when a component could not be checked or none was found |
| `--no-extensions` | With `--installed`: leave out editor extensions |
| `--known-malware` | With `--installed`: also look up the exact version of each npm and PyPI component in OSV's list of known malicious releases ([what is sent](installed-components.md#known-malicious-releases)) |
| `--state FILE` | With `--installed`: record versions and risk fingerprints in `FILE` and report [drift](installed-components.md#catching-a-malicious-update) |

`guard` reads no baseline, inline marker or `.skilltotal.toml` of a project or a component: it
judges the component as published. From your own `~/.skilltotal.toml` it reads `min_age` and
`max_file_size`, and nothing else.

### Minimum release age

`--min-age 7d` holds a release back until it has been public for seven days. A compromised release
is often reported and removed within days, and waiting gives others time to find it. Waiting does not
show that a release is safe, so the scan still decides as usual. The check is off by default.

To apply the limit to every `guard` run and to the [install hook](plugin.md#minimum-release-age),
put it in `~/.skilltotal.toml`, in your home folder:

```toml
[policy]
min_age = "7d"
```

`guard` prints the date, the age and the limit, and the JSON has them in
[`release_age`](report-schema.md#release_age):

```text
Age       : published 18 hours ago, on 2026-12-24 (at least 7 days required)
Decision  : BLOCK
  - published 18 hours ago, on 2026-12-24 (at least 7 days required)
```

The age never changes the findings, the risk score or the verdict.

**Where the date comes from.** The registry's own record of the exact version that was scanned: npm,
PyPI, the Visual Studio Marketplace or Open VSX. A PyPI release can gain files later, so its newest
file counts.

**When the age is not known.** The release blocks, with that as the reason, when the registry does not
answer, gives no date, or gives one that cannot be read or is in the future. So does a git
repository, a local folder and an archive: the author of a git commit chooses its date.

**With `--installed`.** A package that a launcher fetches (`npx`, `uvx`) is judged like a `<source>`.
A plugin, skill or editor extension already on disk has only the version it gives itself, so its age
is never known. It is reported as `age not known` and counted as not checked: exit 1 unless you pass
`--allow-unchecked`. The rest of the check still applies to it.

**What it does not cover.** Only the component you name is held to the limit, not its dependencies or
what a lockfile installs.

**Who can change the limit.** Only you: with `--min-age` and the file in your home folder. The
environment counts as yours: `HOME` (`USERPROFILE` on Windows) decides which folder your file is read
from, and `SKILLTOTAL_NPM_REGISTRY` and `SKILLTOTAL_PYPI_INDEX` decide which server supplies the date.
`min_age` in any other `.skilltotal.toml` never changes the limit; a command that reads such a file as
its config stops with an error.

`guard` also stops (exit 1), instead of taking the limit as off, when your own file cannot be opened,
has a key that looks like a misspelled `min_age`, or is not valid TOML and may hold a limit: a key that
reads like an age, or a line under `[policy]` that is not a rule and its action. Any other file that is
not valid TOML, and any other unknown key, such as `cooldown` outside `[policy]`, gets a note on stderr
that no limit was read from it.

To let one exact version through early, for example an urgent security fix, use an accept file
([Letting a new release through](accepting-findings.md#letting-a-new-release-through)).

## inventory

Lists the MCP servers, plugins, skills and editor extensions installed on this machine and scans
each one. It exits 0 whatever it finds; use `guard --installed` for a check that fails. Where it
looks, the per-kind block levels, drift and scheduling are in
[Installed components](installed-components.md).

```bash
skilltotal inventory
skilltotal inventory --json
skilltotal inventory --no-scan
skilltotal inventory --no-extensions
skilltotal inventory --project .
skilltotal inventory --sbom
skilltotal inventory --html inventory.html
skilltotal inventory --snapshot
skilltotal inventory --json --state ~/.skilltotal-state.json --accept accept.json
```

| Flag | What it does |
|---|---|
| `--json` | Print JSON ([format](report-schema.md#inventory-and-guard---installed-json)) |
| `--sbom` | Print a CycloneDX 1.6 AI-BOM with the scan results as properties ([AI-BOM](installed-components.md#ai-bom)) |
| `--html FILE` | Write the inventory to `FILE` as one HTML page to send to someone else ([what is in it](installed-components.md#html-page)). Cannot be combined with `--json`, `--sbom` or `--snapshot` |
| `--snapshot` | Print, as JSON, what this machine can share with others ([what is in it](installed-components.md#a-snapshot-to-share)) |
| `--send` | Send that snapshot, without code lines, to the server this machine joined ([reporting to your company](installed-components.md#reporting-to-your-company), [every day](installed-components.md#reporting-every-day)). Exit code 1 when it was not sent. Cannot be combined with `--snapshot`, `--sbom`, `--json` or `--no-scan` |
| `--no-code-lines` | With `--snapshot`: leave out the code lines shown as evidence for each finding. `--send` always leaves them out |
| `--no-scan` | List only. Cannot be combined with `--state`, `--accept` or `--write-accept` |
| `--project DIR` | Also read this project's agent configs |
| `--no-extensions` | Leave out editor extensions (their scan can take minutes) |
| `--known-malware` | Also look up the exact version of each npm and PyPI component in OSV's list of known malicious releases ([what is sent](installed-components.md#known-malicious-releases)) |
| `--state FILE` | Record versions and risk fingerprints in `FILE` and report drift |
| `--accept FILE` | Accept the reviewed findings this accept file lists |
| `--write-accept FILE` | Deprecated: use `guard --installed --block-on high --write-accept FILE`, which drafts the same entries |

## watch

```bash
skilltotal watch
skilltotal watch --quiet --disable
```

The sentinel: lists what is installed, compares a fingerprint of each component with the last run,
and scans only what is new or changed. It catches what no hook sees, such as an automatic update or
a plugin installed by hand. Exit code 2 while a component is flagged, 1 when a scan failed, else 0.
It changes nothing unless `--disable` is given, which turns off a Claude Code plugin with malicious
indicators. `--quiet` prints only what is flagged and, on stderr, why a scan failed.
`--project DIR`, `--state FILE`, `--no-extensions`, `--accept FILE`, `--block-on` and `--json` work
as in [`guard`](#guard). `--known-malware` is deprecated: it has no effect here and prints a warning.
Use `guard --installed --known-malware` for that check. See
[docs/agent-hooks.md](agent-hooks.md#the-sentinel).

## machine

```bash
skilltotal machine join --server https://panel.example.com
skilltotal machine leave
```

For companies that collect reports. `join` asks for the code an administrator gave you and stores the
key the server answers with; `--name NAME` sets what the company calls this machine. `leave` deletes
the key. Exit code 1 when the command could not do it. A snapshot is sent only by `inventory --send`.
See [reporting to your company](installed-components.md#reporting-to-your-company).

## rules list

```bash
skilltotal rules list
skilltotal rules list --json
```

Prints every detection rule: id, severity, category and title, and with `--json` also the
description, recommendation, capability and threat class.

## mcp

```bash
skilltotal mcp
```

Runs SkillTotal as an MCP server on stdio, with the tools `scan_component`, `diff_components` and
`list_rules`. Client setup and path rules are in [docs/mcp-server.md](mcp-server.md).

## hook claude-code

```bash
skilltotal hook claude-code --help
```

The check the Claude Code plugin runs before each Bash or PowerShell command: it reads one hook
event (JSON) on stdin and prints Claude Code's answer on stdout. It always exits 0; the decision is
in the answer. `--protocol N` names the hook protocol the caller needs, and a CLI that speaks an
older one exits 1, so the plugin can tell that the CLI needs an update. `--help` lists the
environment variables the hook reads. Behavior and settings are in [docs/plugin.md](plugin.md).

## hook install

```bash
skilltotal hook install --dry-run
skilltotal hook install --agent cursor --scope project
skilltotal hook uninstall
skilltotal hook status --json
```

`install` merges SkillTotal's hook into the config of each agent found on this machine, or the one
`--agent` names (`all`, `claude-code`, `cursor`, `windsurf`, `devin`, `codex`, `gemini`, `copilot`),
in your own config or, with `--scope project`, the project's, and leaves every other entry alone.
It prints each agent's [tier](agent-hooks.md) first: how far the hook has been tested in that agent,
or "preview". It is safe to run twice, and it keeps a backup beside the file. `--dry-run` shows the
change as a diff and writes nothing. `uninstall` removes only that entry. `status` lists which
agents are protected, a plugin and CLI whose versions differ, and a hook whose CLI is gone. For Claude Code, `install` says how to get the plugin and writes
nothing. It exits 1 when a config could not be changed.

The hooks themselves are `skilltotal hook cursor`, `windsurf` (deprecated), `devin`, `codex`, `gemini` and
`copilot`. Each reads one hook event on stdin and answers in that agent's format, and Windsurf and
Devin also exit 2 to block. `skilltotal hook cursor` exits 1 for a command it has no opinion on
(`--fail-closed`, for a `hooks.json` that sets `failClosed`, answers `allow` instead). Details are
in [docs/agent-hooks.md](agent-hooks.md).

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No gate tripped and nothing blocked. Also after `--write-baseline` or `--write-accept` has written its file (no gate applies), and for `inventory` whatever it finds |
| 1 | The command could not do its job: an unknown or abbreviated flag, an invalid `.skilltotal.toml` or an unknown rule id in it, an invalid `--accept` or `--state` file, a state file that cannot be written, a missing path, an `--output` folder that does not exist, a failed clone or download, a source over a size limit. `guard --installed` also exits 1 when a component could not be checked or none was found, unless `--allow-unchecked` is given |
| 2 | A gate tripped (`--fail-on`, `--fail-on-score`, `--fail-on-unanalyzed`, a `fail_on`, `fail_on_score`, `fail_on_unanalyzed` or `block` policy in `.skilltotal.toml`, `diff --fail-on-new`/`--fail-on-unanalyzed`), or `guard` blocked a component |

When a gate trips, stderr gets one `gate:` line per gate, naming the gate, the finding that
tripped it and why it counts, for example
`gate: --fail-on high tripped by ST-COMBO-EXFIL (index.js:7), severity critical and 1 more` or
`gate: fail_on = "critical" in .skilltotal.toml tripped by ST-INSTALL-NPM-REMOTE-EXEC
(package.json:1), a malicious indicator`.

### Gates

`--fail-on` trips on the **severity of a single finding**, not on the risk score. It counts risk
findings: a malicious indicator at any severity, and a risky construct or a shipped secret at or above
the level you set. A *capability*, such as shell or network access, is what a component can do; it is
reported but never trips the gate on its own. To forbid one, give its rule a `block` policy. The gate
also fails closed on what the scan could not read: an install script it could not analyze, or a
component with nothing it could read.

A component can therefore report `risk_level: low` and still fail the gate on one high-severity
risky construct. To gate on the score instead, use `--fail-on-score`. To accept known findings, see
[Accepting findings](accepting-findings.md).

Flags override the config. `--fail-on none` turns off every gate the config sets (`fail_on`,
`fail_on_score`, `fail_on_unanalyzed`, `block` policies); gate flags given on the same command
line still apply.

## Status badge

Scan a component on [skilltotal.ai](https://www.skilltotal.ai) and each report offers an
**"Add this badge"** snippet: a small SVG that reflects the website's latest public scan of that
component and links back to the full report.

```markdown
[![SkillTotal](https://www.skilltotal.ai/badge?source=npm:your-package)](https://www.skilltotal.ai)
```

The badge comes from the website's scan, not from your CI, so it works only for components the
website can fetch: published npm/PyPI packages and public repositories. Copy the exact markdown
from the report page; it fills in the badge URL for you.
