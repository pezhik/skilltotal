# Installed components

`skilltotal inventory` and `skilltotal guard --installed` check what is already installed on a
machine: the MCP servers your agents start, Claude Code plugins, skills and editor extensions.
This page covers where they look, what blocks, how to catch a malicious update with `--state`,
how to run the check daily on one machine or a fleet, and the AI-BOM export.

```bash
skilltotal inventory                          # list everything installed and scan it
skilltotal inventory --no-scan                # list only
skilltotal guard --installed                  # allow/block every installed component (exit 2 on a block)
skilltotal guard --installed --project .      # also this project's agent configs
skilltotal guard --installed --state ~/.skilltotal-state.json   # also catch risk gained in an update
skilltotal inventory --sbom                   # AI-BOM: CycloneDX 1.6 JSON
skilltotal inventory --html inventory.html    # one page to send to someone else
```

## The two commands

| | `inventory` | `guard --installed` |
|---|---|---|
| Answers | What is installed, and how risky is each component? | Should anything installed be removed? |
| Output | A table: host, name, kind, source, verdict, risk; then the components that need attention | One line per component (`[ok]`, `[BLOCK]`, `[ACCEPTED]`, `[RISKY]`, ...) and a last line `ALLOW:`, `BLOCK:` or `UNCHECKED:` |
| Exit code | 0 whatever it finds; 1 when it cannot run (a bad `--state` or `--accept` file, a missing `--project` folder, a state file or an `--html` page it cannot write) | 2 when a component blocks; else 1 when a component could not be checked or none was found (`--allow-unchecked` turns that into 0), or when it cannot run; else 0. With `--write-accept`, 0 once the file is written |
| Formats | text, `--json`, `--sbom`, `--html FILE` | text, `--json` |

Use `inventory` to see the stack and to export it. Use `guard --installed` as the check that fails:
in a scheduled job, a login script or a fleet tool. Both apply the same decision to each
component, so `inventory` shows a component as blocked exactly when `guard --installed` would
block it at its default level. [A company's rules](#the-companys-rules) are the exception: only
`guard --installed` applies them.

Both read configuration files and folders and never start a server or an editor. Flags for both
are in the [CLI reference](cli.md#inventory); the JSON they print is in
[Output formats](report-schema.md#inventory-and-guard---installed-json).

## Where they look

| Kind | Host | Read from |
|---|---|---|
| MCP server | Claude Code | `~/.claude.json` (user-scope servers, and local-scope servers per project; also `$CLAUDE_CONFIG_DIR/.claude.json`) |
| MCP server | Claude Code (managed) | An organization's `managed-mcp.json` in `/Library/Application Support/ClaudeCode`, `/etc/claude-code` or `C:\Program Files\ClaudeCode` |
| MCP server | Claude Desktop | `claude_desktop_config.json` in `%APPDATA%\Claude`, `~/Library/Application Support/Claude` or `~/.config/Claude` |
| MCP server | Cursor | `~/.cursor/mcp.json` |
| MCP server | Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| MCP server | VS Code | The user `mcp.json` and `settings.json` (`mcp.servers`) of VS Code and VS Code Insiders |
| MCP server | Gemini CLI | `~/.gemini/settings.json` |
| Plugin | Claude Code plugins | The plugins Claude Code installed (`~/.claude/plugins`). A plugin is scanned as one component (its hooks, skills, commands and server code), and the MCP servers it starts are listed too |
| Skill | Claude skills | Each folder in `~/.claude/skills` (or `$CLAUDE_CONFIG_DIR/skills`) |
| Editor extension | VS Code, VS Code Insiders, Cursor, Windsurf, VSCodium | `~/.vscode/extensions`, `~/.vscode-insiders/extensions`, `~/.cursor/extensions`, `~/.windsurf/extensions`, `~/.vscode-oss/extensions`, and the folder `VSCODE_EXTENSIONS` names |
| Editor extension | VS Code Server, VSCodium Server, Cursor Server | `~/.vscode-server/extensions`, `~/.vscodium-server/extensions`, `~/.cursor-server/extensions` (remote development hosts) |

With `--project DIR` they also read that project's `.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json` and `.claude/skills`. A project skill folder that links outside the project is
listed and not scanned. Claude Code's `~/.claude/settings.json` is not read: it holds permissions
and hooks, not server definitions.

## How each MCP server is checked

A server's launch command is read by the same parser the Claude Code plugin uses, which derives
what to scan: `npx -y some-server@1.2.3` becomes `npm:some-server@1.2.3`, `uvx some-server`
becomes `pypi:some-server`, a `git+https://` source a git URL, and `node ./server.js` the local
folder. A server that cannot be scanned is listed with the reason:

| Decision | Meaning | Counts as checked |
|---|---|---|
| `remote` | Reached at a URL: there is no code on this machine to scan | No |
| `risky` | Its launch command runs a downloaded script (`curl ... \| sh`) each time it starts | No |
| `not scanned` | Nothing scannable could be derived (an unsupported launcher, a container image, a link out of the extensions folder) | No |
| `error` | The scan failed (the package could not be fetched, a size limit) | No |
| `this scanner` | SkillTotal's own MCP server (`skilltotal mcp`) | Yes |

An inline secret in a config entry (an `env` value, an `Authorization` header, a key in a URL) is
reported, redacted.

## What blocks

A component blocks when any of these holds, at every `--block-on` level:

- it has a malicious indicator;
- a script it runs at install time could not be read, or nothing in it could be read;
- its name is a letter or two away from a popular npm or PyPI package (not checked for editor
  extensions, which an editor installs by marketplace id, not by the name in their `package.json`);
- with `--state`, it was updated and the update added a malicious indicator or a high or critical
  risky construct ([drift](#catching-a-malicious-update));
- with `--known-malware`, OSV lists its exact version as malicious
  ([known malicious releases](#known-malicious-releases)).

Its risk level also blocks at or above the block level: `high` (high or critical risk) for MCP
servers, plugins and skills, and `malicious` (risk level alone never blocks) for editor
extensions. Large, legitimate extensions that bundle a language server or a debugger score high
on the risky constructs in their bundled code, so `high` would block widely used extensions on
every machine that has them. `--block-on LEVEL` sets one level for every kind. Capabilities alone
never block.

## Known malicious releases

A package can be reported as malicious weeks after you installed it. By then the registry may have
removed it, which leaves nothing to scan. With `--known-malware`, both commands also look up the exact
version of each npm and PyPI component in [OSV](https://osv.dev)'s list of known malicious releases:

```bash
skilltotal guard --installed --known-malware
skilltotal inventory --known-malware
```

`guard` blocks a listed release at every `--block-on` level (exit code 2), and `inventory` marks it
malicious. Both show its `MAL-` ids, and both do this even if the registry no longer has the release.

- The request sends package names and exact versions to `api.osv.dev` (operated by Google), and
  nothing else. Without the option, these commands do not contact OSV. If `SKILLTOTAL_OSV=0` is set,
  `--known-malware` stops the command with an error.
- If a custom npm registry is configured, npm package names may be private, so they are not sent. The
  same applies to PyPI packages and a custom Python index. A scoped npm package is also not sent when
  `.npmrc` holds a token that could reach a private scope. The output says how many components were
  left out.
- A component whose exact version is not known cannot be looked up, for example `npx tool@latest` when
  its scan failed.
- If any component was left out or could not be looked up, or OSV does not answer, `guard` exits 1 when
  nothing blocks, or 0 with `--allow-unchecked`. `inventory` only reports it and exits 0.
- OSV's answers are kept on your machine for one hour.
- OSV lists only releases that somebody has reported. The lookup does not scan the code, and a clean
  answer does not mean that the package is safe.
- Skills, plugins, git repositories and editor extensions are scanned but not looked up in OSV.

## Editor extensions

Each extension folder with its own `package.json` is one component, named `publisher.name@version`
from that manifest. Folders the editor marked for deletion in `.obsolete`, dot folders and
`extensions.json` are left out: the editor does not load them. An extension folder that links to a
folder outside the extensions folder is listed and not scanned.

An extension is scanned as a `vscode_extension` component: the entry points its `package.json`
names (`main`, `browser` and the others) are read up to 8 MiB even when minified, which is where
a loader added to a bundle sits. Scanning takes time: a machine with a few large extensions (language servers that
ship thousands of type-stub files) can take 15 minutes or more. Run the check daily rather than at
every login. `--no-extensions` leaves extensions out of both commands.

Extensions in a folder an editor was started with (`--extensions-dir`), or in a portable
install's own folder, are not read: that setting exists only inside the editor's process.

### Scan one extension before installing

To check an extension before it is on the machine, name it by its marketplace id or paste its
marketplace link. `vscode:` reads the Visual Studio Marketplace; `openvsx:` reads Open VSX, which
Cursor, VSCodium and Windsurf install from:

```bash
skilltotal guard vscode:publisher.name
skilltotal scan openvsx:namespace.name@1.2.3
```

The same extension can differ between the two marketplaces, so scan the one your editor uses. See
[sources](cli.md#sources) for the version and platform build that is scanned.

`guard` treats these sources like installed extensions: only malicious indicators and the reasons
that always block stop it, and the name is not checked, unless you pass `--block-on`.

A large extension is mostly native binaries. Only their first bytes are downloaded, none of it is
analyzed, and the report lists how many there are and their total size under `needs_review`. Text
files are downloaded by range requests within `SKILLTOTAL_MAX_EXTENSION_MB` (400 MB by default).

## Catching a malicious update

An editor extension updates itself from its marketplace, and an MCP server started with
`npx -y some-server` runs the latest release, so no install command runs that the Claude Code
plugin could check. A scheduled run with `--state FILE` catches such an update the next time it
runs:

1. Each run records every component's version and the fingerprints of its risk findings
   (malicious indicators and risky constructs; capabilities are not recorded) in `FILE`.
2. A component whose version changed and that gained risk findings it did not have before is
   reported as **drift**, with the new rule ids: a `drift:` line in the text, a `drift` object in
   the JSON and a `skilltotal:drift` property in the AI-BOM.
3. Drift that adds a malicious indicator or a high or critical risky construct blocks, whatever
   the block level. Other drift is reported and does not block.

The first run only records. The state file holds component names, versions and fingerprint
hashes, nothing from the scanned files. A file that is not a SkillTotal state file stops the
command with exit 1 and is left as it is; a state file that cannot be written also exits 1.
Components not scanned in a run (a scan error, `--no-extensions`) keep their previous entry.
`--state` with `inventory --no-scan` is an error.

```bash
skilltotal inventory --json --state ~/.skilltotal-state.json
skilltotal guard --installed --state ~/.skilltotal-state.json
```

Drift does not see a change that keeps the version number. A new SkillTotal release with new
rules, installed on the day a component updates, can report drift from those rules.

## Running it every day

The log of each run ends with a `BLOCK:`, `UNCHECKED:` or `ALLOW:` line; exit code 2 means a
component blocked.

Linux and macOS, with cron (`crontab -e`). cron has a short `PATH`, so use the full path that
`which skilltotal` prints:

```bash
0 9 * * * /usr/local/bin/skilltotal guard --installed --state "$HOME/.skilltotal-state.json" >> "$HOME/skilltotal-guard.log" 2>&1
```

Windows, with Task Scheduler:

```powershell
schtasks /Create /SC DAILY /ST 09:00 /TN "SkillTotal guard" /TR "cmd /c skilltotal guard --installed --state %USERPROFILE%\skilltotal-state.json >> %USERPROFILE%\skilltotal-guard.log 2>&1"
```

macOS, with launchd: save this LaunchAgent as `~/Library/LaunchAgents/ai.skilltotal.guard.plist`
and load it with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.skilltotal.guard.plist`.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ai.skilltotal.guard</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>/usr/local/bin/skilltotal guard --installed --state "$HOME/.skilltotal-state.json" >> "$HOME/skilltotal-guard.log" 2>&amp;1</string>
  </array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer></dict>
</dict></plist>
```

## Running it on a fleet

Run `skilltotal guard --installed --json --state FILE` from your fleet or MDM tool on each
machine, **as the signed-in user**. The command reads that user's home folder, so a job running as
root or SYSTEM sees root's or SYSTEM's components, not the user's. Keep one state file per user.

- **Alert on the exit code.** 2: a component blocked. 1: something could not be checked (a remote
  server, a scan error), none was found, or the state or accept file could not be used. Add
  `--allow-unchecked` if only blocks should alert.
- **Send the JSON to your SIEM.** It is one object per component with `host`, `name`, `kind`,
  `source`, `decision`, `risk_level`, `reasons`, and `drift` or `accepted` when they apply
  ([field reference](report-schema.md#inventory-and-guard---installed-json)). Accept-file
  warnings go to stderr: keep stderr in the log.
- **Keep an asset record.** `skilltotal inventory --sbom` writes the same components as a
  CycloneDX AI-BOM ([below](#ai-bom)).

### Sharing an accept file

When a component blocks on a false positive, accept it rather than turn the job off. Keep one
accept file for the team in a git repository:

1. On a machine that shows the block, run the job's command with `--write-accept accept.json`.
   It adds an entry for each blocked component, with an empty `reason`.
2. Open a pull request with the new entries. A reviewer fills in each `reason` (and an `expires`
   date) before it merges; the file is refused while any reason is empty.
3. Ship the reviewed file with the job, the way you ship its command, and add `--accept`:

```bash
skilltotal guard --installed --json --state ~/.skilltotal-state.json --accept /opt/skilltotal/accept.json
```

An entry covers one component at one exact version, so the next update is checked again. Each run
names every accepted malicious indicator, expired entry and stale entry on stderr. The file format
and the rules are in [Accepting findings](accepting-findings.md#accept-file).

## HTML page

`skilltotal inventory --html inventory.html` writes the inventory and its verdicts as one HTML file
you can mail to a manager or an IT team. It opens in any browser, on a phone too, and prints. The
file loads nothing from the network and holds no script.

It shows when it was made and with which engine and rules, how many components got each verdict, and
a table of the components: name, kind, version, the agent that uses each one, and the verdict. For
components with risk findings it adds each finding's title, severity, file and line, and OWASP
category. It also lists what could not be checked and why, and what a static scan cannot tell.

The page has no text from the scanned files and no value of a secret found in a configuration. The
computer's name is not in it, and home folders are shown as `~`. Component names, other folder
paths and the reasons in your accept file are shown as they are, so read the page before you send
it.

`--no-scan`, `--project`, `--no-extensions`, `--known-malware`, `--state` and `--accept` work as they
do with `--json`. `--json` and `--sbom` cannot be given with it. An existing file is replaced; a
symbolic link is refused.

## AI-BOM

`skilltotal inventory --sbom` prints the inventory as a CycloneDX 1.6 JSON document: one
`application` component per installed component, with a `purl` for `npm:` and `pypi:` sources
(and a `version` when the source pins one; an editor extension gets its manifest version), and the scan result as
`skilltotal:*` properties (`skilltotal:verdict`, `skilltotal:risk_level`, `skilltotal:drift`,
`skilltotal:accepted`, ...; the full list is in
[Output formats](report-schema.md#ai-bom-properties)). Any CycloneDX consumer can read it, such as
OWASP Dependency-Track or an asset inventory that imports SBOMs.

```bash
skilltotal inventory --sbom --state ~/.skilltotal-state.json > aibom.json
```

The AI-BOM, like the other outputs, describes the machine it ran on. Run it as the user whose
components you want to record.

## A snapshot to share

`inventory --json` is for the person at the machine: it includes full paths, project folders and
config file locations. `inventory --snapshot` prints the same components in a form you can share,
for example with an IT team:

```bash
skilltotal inventory --snapshot
skilltotal inventory --snapshot --no-code-lines
```

For each component it gives the name, version, package, content hash, risk and findings
([every field](report-schema.md#machine-snapshot-json)). It leaves out:

- paths to the component, project names and config files;
- the commands and environment of MCP servers, and everything in a remote address except the host
  name;
- secrets in config entries, even redacted. The entry is only marked as holding one;
- code lines in which SkillTotal recognizes a secret: a key one of its rules knows, an address with a
  login in it, or 32 or more letters and digits in a row.

The remaining code lines are text from the component. They can hold what SkillTotal does not
recognize, such as a plain password in a command (`--password=...`) or a path on your machine. Read
the snapshot before you share it, or use `--no-code-lines`. `--snapshot` prints the snapshot and does
not send it anywhere.

## Reporting to your company

A company can collect the snapshots of its machines on a server. An administrator gives you the
server's address and a code:

```bash
skilltotal machine join --server https://panel.example.com
skilltotal inventory --snapshot --no-code-lines   # what will be sent
skilltotal inventory --send
```

`machine join` asks for the code. For an automated setup, pass it on standard input or in
`SKILLTOTAL_JOIN_CODE`. There is no command-line option for it, which helps keep it out of the shell
history. The command sends the server the code and the machine's name (`--name`, by default the
computer's name). The server answers with a key, which is stored in `.skilltotal/machine.json` in
your home folder. The command then fetches [the company's rules](#the-companys-rules) and says whether it
got them. If not, the machine has still joined, and the rules are asked for again later.

Only `inventory --send` sends a snapshot, and only to the server the machine joined. It fetches [the
company's rules](#the-companys-rules) in the same run and prints whether they are up to date. The address
must be `https://` (`http://` works only for a server on the same machine), and redirects are not
followed. Code lines are never sent, because nobody reads a scheduled report before it leaves. A
finding is sent with its rule, file and line.

If the snapshot is over 2 MiB, the lists of findings are left out and only their number is sent. If
it is still too large, components are left out as well. The command then says so, and the snapshot
has one more field, `left_out`. `components_total` still counts all components.

The command also adds `rules_number`, the number of the list of company rules stored on this machine. The
company can see from it which computers do not have its newest decisions yet. The field is missing when no
list is stored. Otherwise the command sends what `--snapshot --no-code-lines` prints.

Components are listed in this order: malicious ones, critical risk, high risk, others that need
attention, and the rest. When not all fit, the last ones are left out. Within each group, the first
MCP server of every config file comes before the second server of any file.

SkillTotal uses the key to send this machine's snapshot, to read [the company's
rules](#the-companys-rules) and to ask for a package to be allowed. Whoever gets hold of the key can
do the same in this machine's name, so treat it as a password.

`skilltotal machine leave` deletes the key and the stored rules. The company keeps the last snapshot
until an administrator removes the machine.

### The company's rules

On a machine that joined, the install hooks (the Claude Code plugin and `hook install`), `guard` and
`guard --installed` apply what the company blocked or allowed. A block is a guard against mistakes. It
does not stop an employee who is determined to get around it.

- **A blocked component is refused** with the company's reason: the hook denies the install, and `guard`
  exits with 2. [What is compared](#what-a-block-compares) is listed below.
- **When one release is blocked and it is not known which one would install**, the component is
  refused too. That is so for a range (`foo@^1`), a check that failed, and an MCP server configured
  without an exact version. Name an exact release that is not blocked.
- **An allowed release is not asked about** for its risk, a name close to a popular package's, or
  an install script or content that could not be read. An approval is for that exact release. It never
  lifts malicious indicators, your own [minimum release age](cli.md#minimum-release-age), a
  `--known-malware` hit or an update that gained risk (`--state`).

The rules are fetched from the server the machine joined, and from no other:

- by the install hooks, `guard` and `guard --installed`, when they check something and the stored list is
  over a minute old
- by `machine join` and `inventory --send`, every time
- by `skilltotal machine refresh`, every time. Run it to apply a decision the company has just made. It
  exits with 1 when the server gave no list that can be used or the list could not be stored.

So a new block reaches a machine at its next check, at most a minute late, and later while the server
cannot be reached. It does not remove what is already installed: `guard --installed` finds that. The
request carries the key and says nothing about the install. The list is stored in
`.skilltotal/company-rules.json` in your home folder; no file in a project can set the server or the rules.

If the server does not answer within 5 seconds or its answer cannot be used, the last stored list
applies, however old, and the command gives its age; after 7 days it warns. With no stored list, nothing
is blocked by the company, the component is checked as on any other machine, and the command says so.
After a failure the hooks and `guard` ask the server again a minute later at the earliest.

In Cursor and Windsurf the hook also checks calls to MCP servers. A server that passed is not checked
again for a day, unless the machine gets a new list from the company: then the next call is checked.

#### What a block compares

| What | Hook | `guard <source>` | `guard --installed` |
|---|---|---|---|
| An npm or PyPI package named in the command | yes | yes | yes, for MCP servers |
| An npm archive at a registry's address, `https://<any host>/foo/-/foo-1.0.0.tgz` | yes | yes | no |
| A wheel or source archive at any other address, such as `https://<any host>/foo-1.0.0.tar.gz` | only with blocked PyPI packages | only with blocked PyPI packages | no |
| A remote MCP server, by host | when it is added; in Cursor and Windsurf also when it is called | no | yes |
| The host given to `mcp-remote`, `supergateway` or `mcp-proxy` | in part, see below | no | yes |
| A plugin, skill or editor extension | no | only its installed folder | yes, by name, origin, version and files |

**Folders.** `guard <folder>` compares a folder with the company's list when it is the folder of a component
installed for your user, such as `~/.claude/skills/notes`. The company's decision then applies as in
`guard --installed`. The rest of the check is that of any folder, so the two can still differ: `guard` blocks
the folder of an editor extension for high risk, and `guard --installed` by default does not. A copy elsewhere, a skill you downloaded but did not install, or one in a
project's own `.claude/skills` is not compared, because the name of a folder does not prove what is in it.
When `guard` allows a source that was not compared, it prints a note. To check the components of a
project, run `guard --installed --project DIR`.

**Archives.** Outside an npm registry's address, an archive is read as a PyPI release by its file name:
`foo-1.0.0` with the ending `.tar.gz`, `.tgz`, `.tar.bz2` or `.zip`, or a wheel. A block of the PyPI
package `foo` 1.0.0 therefore also denies `npm i https://example.com/foo-1.0.0.tgz`. A block of the npm
package `foo` does not: the hook asks about that install, and `guard` decides by its scan alone. The same
goes for any archive not recognized, such as a `.tar.xz` or a file under another name.

The hook compares the path even when programs read different hosts in the address. If the path names a
blocked release, the install is refused.

**Programs that connect to a remote server** (`mcp-remote`, `supergateway`, `mcp-proxy`). The hook
compares the host in two cases:

- The command starts with the program: `mcp-remote https://...`.
- The hook finds a package to install in the same command: `npx -y mcp-remote https://...`, also after
  `claude mcp add notes --`.

The hook does not compare it in these cases:

- An installed program is registered as a server: `claude mcp add notes -- mcp-remote https://...`, the
  same with `add-json`, and in Codex and Gemini.
- The program comes later in a command that installs nothing: `cd x && mcp-remote https://...`.
- `npx` runs a copy from the project's `node_modules/.bin`.

Once the server is registered, `guard --installed` compares its host in all these forms, in the
configuration files it reads ([the list](#where-they-look)). Codex's `config.toml` is not one of them, so a
server added with `codex mcp add` is not compared later either. The check of
calls in Cursor and Windsurf follows the two lists above, and only for servers in that editor's own
configuration: it does not see a server added with `claude mcp add`.

**Not covered.** A block does not cover these ways to get the same code:

- a git or GitHub source (`npm i github:acme/foo`, `npm i foo@acme/foo`, `pip install git+https://...`)
- an address whose path does not name the release, or that programs read differently in a way that
  hides the path (`https:host/...`, a `?` before the path): the hook asks about it
- a file or folder on disk, unless it is the folder of an installed component and is given to `guard`
- packages listed in a file: a requirements file, a lockfile or `package.json` (`pip install -r`,
  `npm ci`, `npm install` with no name)
- the dependencies of a package that is not blocked itself
- commands and tools the hook does not watch: a terminal outside the agent, an agent without the hook,
  a program that downloads by itself (`curl`), and a plugin or server added in an app's own settings,
  until `guard --installed` runs

The hook may still check these in its usual way, ask about them or say that it did not check them. They
are not compared with the company's list.

The key and the list belong to the user, who can delete them.

To ask for a package, run `skilltotal machine request npm:name@1.2.3 --reason "what it is for"`. It sends
the company the package, its version and your reason.

### Reporting every day

SkillTotal has no background service. To keep the company's list current, let the system's own
scheduler run `skilltotal inventory --send` once a day.

- **Run it as the user who joined.** The key is in that user's home folder, and the command reads
  that user's components. A job that runs as root or SYSTEM finds neither.
- **Use the full path of the program.** A scheduler's `PATH` is short. `which skilltotal` prints the
  path, in PowerShell `(Get-Command skilltotal).Source`. The path must keep working after the terminal
  closes, so do not use one from a temporary environment.
- **Run it by hand once first.** Exit code 0 means the report was sent, 1 that it was not. The
  output says why.
- **Spread the start** when many machines report. A server that gets too many requests at once
  refuses some of them. The command then waits as long as the server asks, about half a minute at most,
  and tries again, up to three times and for two and a half minutes in all. If that fails too, it exits
  with 1, and the next run sends the report.

**Windows**, with Task Scheduler. Run this in PowerShell as the user who joined:

```powershell
$program = (Get-Command skilltotal).Source
$action = New-ScheduledTaskAction -Execute $program -Argument "inventory --send"
$trigger = New-ScheduledTaskTrigger -Daily -At 10:00 -RandomDelay (New-TimeSpan -Minutes 30)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "SkillTotal report" -Action $action -Trigger $trigger -Settings $settings
```

`-StartWhenAvailable` makes up for a start missed while the computer was off. Without the two battery
settings, a laptop on battery does not report. The task runs only while the user is signed in, and a
console window is open while it runs. `Get-ScheduledTaskInfo "SkillTotal report"` shows the exit code of
the last run.

**macOS**, with launchd. Save this LaunchAgent as
`~/Library/LaunchAgents/ai.skilltotal.report.plist`, with your path to the program, and load it with
`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.skilltotal.report.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ai.skilltotal.report</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>/usr/local/bin/skilltotal inventory --send >> "$HOME/skilltotal-report.log" 2>&amp;1</string>
  </array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>10</integer><key>Minute</key><integer>10</integer></dict>
</dict></plist>
```

If the Mac was asleep at the start time, the job runs when it wakes. If it was off, the job does not
run until the next day.

**Linux**, with a systemd user timer, which also makes up for a missed start (cron does not). Save the
first part as `~/.config/systemd/user/skilltotal-report.service`, with your path to the program, and
the second as `~/.config/systemd/user/skilltotal-report.timer`:

```ini
[Service]
Type=oneshot
ExecStart=/usr/local/bin/skilltotal inventory --send
```

```ini
[Timer]
OnCalendar=*-*-* 10:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now skilltotal-report.timer
journalctl --user -u skilltotal-report      # what the last runs said
```

User timers run while the user is signed in. For a machine nobody signs in to, run
`loginctl enable-linger` once.
