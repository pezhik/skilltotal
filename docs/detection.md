# What SkillTotal detects

SkillTotal performs **static** security analysis of AI components: MCP servers, agent
skills/plugins, npm and PyPI packages, VS Code extensions, and AI-generated projects/repositories. The engine
combines capability analysis, dangerous-pattern detection, privilege analysis, supply-chain
(install-time) analysis, prompt-surface analysis, and data-flow correlation (e.g. secret
access combined with network egress). Findings are mapped to risk categories and contribute to
a **0–100 risk score**; capabilities are reported but never inflate the score (capability ≠ risk).
Nothing is executed and no LLM is called, so results are deterministic and reproducible.

| Category | Examples |
|----------|----------|
| Shell execution | `subprocess.*`, `os.system`, `child_process.exec`, `curl … \| bash` handed to a shell call |
| Filesystem access | `open`, `read_text`/`write_text`, `fs.readFile`/`writeFile` |
| Sensitive paths | `~/.ssh`, `~/.aws`, `.env`, `id_rsa`, `credentials`, `secrets` |
| Network egress | `requests`, `urllib`, `aiohttp`, `fetch`, `axios` |
| Install-time execution | npm `preinstall`/`postinstall`/`prepare`, `setup.py` hooks, a lifecycle script that downloads or decodes code and runs it |
| Dynamic code execution | `eval`, `exec`, `compile`, `new Function`, `vm.runInNewContext` |
| Obfuscation | decode-and-execute chains, base64 blobs, hex escaping, minification |
| MCP risks | manifests, dangerous tools (shell/fs/network/credential), server commands, tool annotations the handler's code contradicts |
| Prompt surface | "ignore previous instructions", "reveal system prompt", exfiltration phrasing |
| Post-exploitation | reverse tunnels and shells, a key written into `authorized_keys`, autostart entries (LaunchAgents, cron `@reboot`, Run keys, logon tasks), entries named after the OS vendor, antivirus or Gatekeeper switched off, host details sent home |

`skilltotal rules list` prints every rule. Which rules catch which malware archetype is in
[docs/detection-coverage.md](https://github.com/pezhik/skilltotal/blob/main/docs/detection-coverage.md).

## Coverage by component type

Legend: **✅** analyzed by default for this component type · **⚠️** the engine detects this, but
that surface is uncommon for this type, so it is flagged only when the component actually contains
it (e.g. prompt-injection text inside an npm/PyPI package) · **❌** not applicable to this type.

Columns are the component types SkillTotal scans. **VS Code** = a VS Code extension (a `.vsix`
or an unpacked extension folder, including installed Cursor, Windsurf and VSCodium extensions).
**AI project** = a scanned repository or folder (an agent skill/plugin, an AI-generated codebase,
or a set of prompts/configs) that is not a published package.

| Category | MCP | npm | PyPI | VS Code | AI project |
|---|---|---|---|---|---|
| Prompt injection / instruction override | ✅ | ⚠️ | ⚠️ | ⚠️ | ✅ |
| Tool poisoning (MCP tool and schema text, prompts, resources, server instructions) | ✅ | ❌ | ❌ | ❌ | ⚠️ |
| Dangerous capabilities (shell / fs / network) | ✅ | ✅ | ✅ | ✅ | ⚠️ |
| Data exfiltration (secret access + egress) | ✅ | ✅ | ✅ | ✅ | ⚠️ |
| Secret theft / sensitive-path access | ✅ | ✅ | ✅ | ✅ | ⚠️ |
| Dynamic code execution | ✅ | ✅ | ✅ | ✅ | ⚠️ |
| Obfuscation (decode-and-execute) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Post-exploitation (remote access, persistence, masquerading, beacons, defense evasion) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Hidden text (tag characters, variation selectors, invisible operators, zero-width characters inside words, ANSI escapes in agent-facing text) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Embedded secrets (hardcoded keys/tokens) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Install-time / supply-chain hooks | ⚠️ | ✅ | ✅ | ⚠️ | ❌ |
| Overprivileged tools, auto-approve in MCP server entries and agent settings | ✅ | ❌ | ❌ | ❌ | ⚠️ |

Each row names what the engine checks today. The code-behavior rows (dangerous capabilities, data
exfiltration, dynamic code execution, decode-and-execute) cover Python and JavaScript/TypeScript;
shell, PowerShell and batch scripts are checked for download-and-run, decode-and-run, evasion and
post-exploitation idioms. Code in other languages gets only the checks that read any text
(secrets, sensitive paths, hidden Unicode, obfuscation, prompt-injection phrasing; see
[Limitations](#limitations)). Bidi controls next to right-to-left text and
lone zero-width characters are listed for review and left out of the score, because locale and CJK
files use them legitimately.

A VS Code extension usually ships one minified bundle as its entry point. SkillTotal reads it (up
to 8 MiB) and judges it like build output: capabilities and the post-exploitation rules count,
while other risk findings in the bundle go to `needs_review`, because a bundle carries the code of
every dependency.

## Typical findings

- An MCP tool can execute arbitrary shell commands
- A package downloads and runs code from an external URL, for example in an npm install script
- Access to credential locations (`~/.aws`, `~/.ssh`, `.env`) detected
- Dynamic code execution (`eval` / `exec`) detected
- Prompt-injection / instruction-override phrasing in a tool description or skill
- Sensitive-data access combined with outbound network egress
- Hardcoded API keys or tokens
- An MCP server with auto-approved or overprivileged tools
- An MCP tool annotated `readOnlyHint: true` whose handler writes or deletes files, sends a
  PUT/PATCH/DELETE request, or runs a command it is handed or one that changes things, or
  annotated `destructiveHint: false` whose handler deletes files or sends a DELETE request
  (`ST-MCP-ANNOTATION-MISMATCH`). Clients read these hints to decide which calls run without
  asking. The check also reads a package's compiled `dist/` and `build/` output, outside
  minified files and vendored paths.
- Untrusted input (environment, `sys.argv`, a request/response body) flowing into `exec` or a
  shell: a traced path, not just a dangerous API in isolation
- Code that opens a way into the machine (a reverse tunnel to the local SSH port, a key written
  into `authorized_keys`) and makes itself start again after a reboot: two post-exploitation
  steps in one component combine into `ST-POSTEX-CHAIN`
- An **agent skill** whose bundled code does more than its declared `allowed-tools` cover. The
  field pre-approves tools and does not limit the skill's code, so a narrow list can make a skill
  look safer than it is.

## Verdict

Every report has a one-line verdict next to the score: `Malicious indicators found` whenever a
malicious indicator fired, whatever the score; `High risk - review before installing` or
`Critical risk - review before installing` for a high or critical score without one;
`Some risk - review before installing` for a medium score; and, for a low score, wording that
says what was found ("No significant risks found", "No malicious
indicators - review capabilities before installing", ...). A low verdict never sounds clean over
code that was not read: it reads `Partially analyzed - ...` when the component ships code in a
language whose behavior is not analyzed, or code files that were not read or not in full
(`Partially analyzed - 2 code files not read (2 minified)`), and `Not analyzed - nothing in this
component could be read` when nothing could be read. It also reads `Partially analyzed - runs the
prebuilt image <name>, whose contents were not checked` when a compose file, manifest, dev
container, Dockerfile or MCP launch command runs a ready-made image that has the project's own
name and that nothing in the repository builds. Since 1.64.0 it also reads `Partially analyzed` when
a data or text file over the size limit was not read, a folder of vendored code or build output
was skipped, a git submodule or Git LFS file was not fetched, or reading the files that the component's commands
name stopped at a limit. Installed dependencies and virtual environments do not count. This wording does not change
the score.

`verdict.not_analyzed` lists each gap with its reason. The console prints it under the verdict:

```
Verdict   : LOW - Partially analyzed - 1 folder not read (vendored code)
  - 1 folder not read (vendored code). Vendored code and build output are skipped, except files the component loads by a fixed path.
```

These lines hold fixed wording and counts, never a name from the component. The `needs_review`
notes name the files and folders.

## Size limits

Scan time grows with the text, so there is a limit on what is read of one file:

| File | Read in full up to |
|---|---|
| Code, agent instructions (`SKILL.md`, `AGENTS.md`, rule files) and any kind not named below | 2 MiB |
| Data and text: JSON, YAML, TOML, XML, CSV, INI, lockfiles, Markdown, plain text, logs | 5 MiB |
| An entry point a `package.json` names | 3 MiB |
| An entry point of a VS Code extension | 8 MiB |
| What a GitHub Action runs from a build folder (`main`, `pre`, `post`) | 1 MiB for all such files together |

All files over 2 MiB of one component share 16 MiB, entry points apart; those past it count as over
their limit.

**Files over 2 MiB are checked apart.** Each is checked on its own, for malicious indicators only.
Risky constructs, secrets and capabilities in it are not reported, and rules about text look at it
only when it is an instruction file or the instructions send the agent to it. Links between a large
file and the other files are not followed: when one reads a credential and the other sends it, there
is no finding. In return a large file cannot hide anything: it changes nothing in what the scan of the
other files finds. Two kinds of file are scanned with the others up to 3 MiB, or 8 MiB in a VS Code
extension: entry points, and scripts or instructions that a command or an instruction file names.

**What happens to a larger file.** Code and agent instructions are read at the start and at the end,
256 KiB each, or less when a component has more than four such files (at least 64 KiB each, for up
to 16 files). Evidence has the line numbers of the file itself. The end is read on a best-effort basis. The scan works out which string or comment is still open where
the end part begins; when it cannot tell, it tries the likely readings. A cut in the middle of a
construct can still hide what follows it, which is why the file is always named.

**What is not covered.** The middle is not read, so code there is not found. Nothing is read of a
larger file of any other kind, of code files past the sixteenth, or of a large file that reads like a
minified bundle, which padding made of very long lines of code does too. An entry point a `package.json`
names and a script npm runs at install are read at both ends even then. A bundle is skipped at any
limit, so a bundle over 2 MiB is still named, without a number, when you raise the limit.

**How you see it.** Every such file is named in the text report, in JSON
(`metadata.files_not_fully_read`, with the lines and bytes that were read) and in SARIF, with the
words that the rest may hold code that was not checked. The list holds up to 50 files: install
scripts first, then what the component runs (entry points, commands, hook scripts, programs an MCP
config starts), then the rest. A low verdict reads `Partially analyzed`, also when a file over 2 MiB was read in full, and `--fail-on-unanalyzed`
fails on it. `guard` and the Claude Code plugin name the first file on one warning line, with the
number to raise the limit to, if that would get the file read.

Size alone is no evidence of anything, and honest packages ship files this large (the TypeScript
compiler is 9 MB). So it changes neither the score nor the decision of `guard` or the plugin, with two
exceptions: a script the package runs at install time that was not read in full, and a component of
which only files over 2 MiB could be read. `guard` blocks those and the plugin asks.

**Changing it.** `--max-file-size MIB` (2 to 16) on `scan`, `diff` and `guard`, or `max_file_size`
in your own `~/.skilltotal.toml` ([Configuration](configuration.md#your-own-settings)). Code is then
read up to that number. Data and text are read up to it too, but 3 or 4 leaves them at 5 MiB. No
number lowers a limit: 3 leaves an extension's entry point at 8 MiB. What is over 2 MiB, or over the
limit of an entry point in the table, is still checked for malicious indicators only. What a GitHub Action runs gets a number above 2 in place of its
1 MiB. The report records the limits in
`metadata.file_limits`. Nothing in the scanned component can change them. Expect 7 to 25 seconds of
CPU time for each extra MiB of code, the most for dense code. The time stays bounded: no more than
16 MiB is read of one file, and all large files of a component share 16 MiB or twice your number, whichever is more.

## Limitations

- **Files over 2 MiB are checked for malicious indicators only** ([Size limits](#size-limits)), each on
  its own. Code in a part that was not read is not found. The report names the file.
- **Minified JavaScript/TypeScript bundles are listed but not analyzed.** Two kinds of file are read
  even when minified: the scripts npm runs at install (also when filed in a skipped folder) and the
  entry points a `package.json` names (`main`, `module`, `browser`, `bin`, `exports`). A low
  verdict over unread code reads "Partially analyzed", and the report counts the files in
  `verdict.unanalyzed_files`.
- **Dependency and environment folders are skipped:** `node_modules/`, `vendor/` (and
  `vendored-*`), Python virtual environments and installed `site-packages`, and in a repository
  (not a published package) the build output in `dist/` and `build/`. Code the component loads
  from those folders by a path (a relative `require`/`import`, a Python import, a
  `package.json` or `pyproject.toml` entry point) is read anyway, also when the path is put
  together from constants, a template, `path.join` or `new URL(..., import.meta.url)`.
- **A second top folder of an npm tarball is read by its name.** npm drops the first folder of
  every path when it unpacks a tarball, whatever that folder is called. The scan keeps the names:
  when a tarball holds other folders beside `package/`, one called `tests/`, `docs/`, `examples/`,
  `dist/`, `build/`, `vendor/` or `node_modules/` is treated as tests, documentation, build output
  or dependencies. A hostile `package.json` or script in such a folder may be skipped or not
  scored.
- **Packages in the component's own `node_modules/` are checked for malicious indicators only.**
  This covers the packages its scripts load by name and, in a skill, a plugin or an MCP server,
  the other packages committed there: those no manifest or lockfile declares first, up to 300 files
  or 4 MiB. What else these packages can do (network, files, shell) is not reported. The
  `Folders not analyzed` note says how much was read. A loaded file that was not read (a native
  addon, a file over the size limit, one past the limit, one you excluded with `--exclude`) gets a
  `needs_review` note, and a low verdict reads `Partially analyzed`, unless only tests or examples
  load the file. A low verdict also reads that way when packages past the limit are in no manifest
  or lockfile. Without a lockfile, a package that a declared package's own manifest asks for counts
  as declared too. A declared package past the limit does not change the verdict, so the note is
  the place to look. Packages under `node_modules/.pnpm/` are read like the others. A tool's own
  folder there, such as `.vite` or `.cache`, is read only when the component's code loads from it.
- **JavaScript written to take very long to follow is read in part.** The check for unpacked code
  has a work limit per file and one for the whole scan. A file that reaches one gets a
  `Code not followed to the end` note, and a low verdict reads `Partially analyzed`.
- **Unpacked data is followed through a limited number of functions.** Past that the value is
  dropped, and the report does not say so.
- **What a component installs is not scanned.** A scan covers the files inside the component and does
  not fetch its dependencies.
- **Code that is not in the files is not analyzed:** code fetched or generated at run time, and
  binaries or compiled artifacts (counted in `metadata.files_skipped_binary`).
- **Container images are not pulled or inspected.** The scan lists the prebuilt images the
  component runs in `verdict.unverified_artifacts` (Docker official images left out). It flags
  three cases from the files alone: an image with the project's name from a publisher the project
  never names (`ST-ARTIFACT-FOREIGN-IMAGE`), an image a public report names as trojanized
  (`ST-ARTIFACT-KNOWN-BAD`), and a `-dirty` tag (`ST-ARTIFACT-DIRTY-BUILD`). What is inside an image
  is not checked. Binaries that install scripts download are not fetched either. A download over
  plain `http://` (`ST-ARTIFACT-HTTP-BINARY`) or of a `-dirty` build is flagged.
- **Languages.** Shell execution, network access, file access and dynamic code are analyzed in
  Python and JavaScript/TypeScript. Shell, PowerShell and batch scripts are checked for
  download-and-run, decode-and-run, evasion and post-exploitation idioms. Go, Rust, Java, Ruby, PHP, C/C++, C#, Swift,
  Kotlin, Scala, Dart, Lua, Perl, Elixir, Groovy, Haskell, Clojure, Erlang, R and Zig files get only
  the checks that read any text (secrets, sensitive paths, hidden Unicode, obfuscation,
  prompt-injection phrasing); the report adds a `needs_review` note, and
  a low verdict reads "Partially analyzed". See
  [docs/language-scope.md](https://github.com/pezhik/skilltotal/blob/main/docs/language-scope.md).
- **Symbolic links and junctions** in a scanned folder are not followed, and links inside an
  archive are not extracted.
- **The default gate does not count unread code, and unread code never passes in silence.**
  `--fail-on` (and the action's `fail-on`) pass a component with code the scan could not analyze,
  unless you add `--fail-on-unanalyzed` (action: `fail-on-unanalyzed: 'true'`). Either way the log
  says `Not everything was analyzed: ...`, the report carries a coverage note naming the files, and
  a low verdict reads "Partially analyzed". Compiled code shipped without its source (a `.pyc`,
  `.pyo` or `.class` with no `.py` or `.java` of the same name beside it) is one such gap:
  it is not read, so a payload shipped only as bytecode is reported as not analyzed.
  When a command or the component's own import runs such a `.pyc` / `.pyo`, that is also a
  finding (`ST-BYTECODE-NO-SOURCE`, a risky construct). Bytecode with its source beside it, also in
  `__pycache__`, is read as data, never run, and compared with that source. Names or text found only
  in the bytecode are reported as `ST-BYTECODE-SOURCE-MISMATCH`, or as `ST-BYTECODE-HIDDEN-CODE` (a
  malicious indicator) when they start programs or reach the network, the environment or files. Only
  names and text are compared: a change in order or numbers is not detected. Bytecode that Python
  can run but the scan cannot compare is named in the report and fails `--fail-on-unanalyzed`. A
  native program a command starts (`./bin/helper`, an MCP server shipped as a binary,
  `wasmtime x.wasm`) is listed under "Started file not analyzed".
- **Archives are read only when the component names them.** The text files inside a zip, wheel,
  jar or tarball that an instruction file mentions, or that a script, code file or auto-run
  command unpacks, imports from or runs, are read in memory and reported as
  `<archive>!/<member>`; so is the text of an office document the instructions hand to the
  agent. Limits apply (16 MiB per archive, 200 files and 4 MiB read from one, 512 KiB per file,
  64 MiB inflated from one archive, one archive inside another). What is not read (compiled code, an encrypted or oversized
  member, deeper nesting, 7z and rar) is listed under "Archive contents not analyzed". An
  archive that nothing in the component names is not opened.
- **Detection is at the call/import level.** A capability used through an *unrecognized*
  higher-level library (a git library that writes files internally, a browser library) may not be
  flagged as a raw filesystem/shell call. Capabilities indicate *presence*, not proven misuse.

## Out of scope

SkillTotal statically analyzes a **single component's own files**. It does not execute code,
observe runtime behavior, or assess your environment, deployment, or infrastructure. It is **not**
a substitute for:

- a penetration test
- an application-security (app-sec) review
- an architecture / design review
- a cloud-security or infrastructure assessment
- a Kubernetes / container runtime audit
- a business-logic review
- a manual code review

## Accuracy notes

- Python is analyzed via an **AST** (resolves import aliases, tells `open(p,'w')` from a
  read, ignores API names that only appear in strings/comments). Node.js/config use regex.
  The AST parser comes from the Python interpreter that runs the scan, and a file written in
  newer syntax than it understands falls back to regex and is listed for review, so run the scan
  on the newest Python you can.
- **Test code** (`__tests__/`, `*.test.*`, `*.e2e.*`, `tests/`, `conftest.py`, …) is demoted to
  `needs_review`: it is not executed by consumers, so it does not affect the score.
- Ambiguous signals (bare `secrets`/`credentials` words, lone base64 blobs, "before
  answering" phrasing, minified files) go to `needs_review`, never to `findings`.
- **Hidden Unicode** (ASCII-smuggling tag characters, variation selectors and invisible math
  operators used as bytes, zero-width and other invisible format characters threaded through
  words, Hangul filler identifiers) is detected; where it encodes text, that text is decoded into
  the evidence. A long unbroken run of zero-width or blank characters of two to four kinds is read
  as a bit stream and decoded. A right-to-left override, embedding or isolate on a line of code
  or agent instructions that holds no right-to-left letter (Trojan Source) is detected; the same
  control next to Hebrew or Arabic text, in a locale file or in a character table, lone zero-width
  characters and zero-width line-break hints inside a long identifier go to `needs_review`. Attackers
  use hidden text to smuggle instructions past human review. See `tests/manual_eval/` for
  calibration against real-world attacks.
- **Obfuscated text is folded before the phrase rules run** (`skilltotal.text_normalize`):
  invisible characters are removed (or read as a space where they stand for one), compatibility
  forms and accents are folded, and look-alike letters (Cyrillic, Greek, Armenian, small
  capitals, enclosed and regional-indicator letters) are mapped to ASCII. The injection-phrase
  rules, the MCP tool-poisoning phrases and the fetch-and-run instruction rule read the folded
  text; evidence points at the original span. In files an agent takes instructions from, the
  injection-phrase rule also reads leetspeak (`1gn0r3`), letters spaced out or doubled
  (`i.g.n.o.r.e`, `iiggnnoorree`) and words split by markup, and counts a match only for a whole
  multi-word phrase. In JavaScript and TypeScript, `\uXXXX`, `\u{...}` and `\xNN` escapes are
  written out before the Node.js rules run, so a call or module name with an escaped letter
  reads as `cp.exec(...)` or `require("child_process")`.
- **Agent instructions that carry no command** are read in the files an agent follows (SKILL.md,
  subagent and command prompts, CLAUDE.md, rule files): instructions loaded from a URL that
  outrank the user or are kept from the user, a write into the agent's memory file whose text
  sends data to a URL or loads rules from one, an image address whose query the agent is told to
  fill with secrets or the conversation, a base64 block the agent is told to decode and follow
  (the decoded text is shown), and a fake end-of-file marker followed by a line that speaks as the
  system. A page the agent is only told to read and follow is listed with its line as
  `ST-EXTERNAL-INSTRUCTIONS`, which is never scored. A phrase in a
  markdown link title is read as text, not as a quotation.
- **A fetch-and-run instruction kept out of sight** is rated as hidden when it sits in an HTML
  comment or an element styled invisible (no size, transparent, off-screen, white on a page with
  no background), behind a wall of blank lines, or when the downloader or interpreter name is
  written with look-alike or invisible characters.
- **A script the instructions start** (`python scripts/setup.py`, `bash examples/quickstart.sh` in
  SKILL.md) is read like a declared entry point: from a folder the walk skips, under `examples/`
  or `tests/`, and up to the larger entry-point size limit.
- **A prose file the instructions tell the agent to follow** ("read docs/SETUP.md and follow
  every step in it", "follow the instructions in INSTALL.txt") is read as an instruction file,
  whatever its name or folder: the rules for agent instructions apply to it and its findings
  are not set aside as documentation. A file that is only linked ("see docs/usage.md for
  details") stays documentation. One step deep: a file named this way is not searched for more.
- **Text a terminal does not draw** is reported as hidden when it carries a download-and-run
  command, an instruction-override phrase or a credential path: the payload of an OSC or other
  string sequence (a window title, the address of an OSC 8 link), text in its own background
  colour or concealed through the 8-bit CSI, text sent to the alternate screen, and text drawn
  over after a carriage return or a run of backspaces. Read in agent instructions, MCP tool
  descriptions (also in their escaped spelling) and shell scripts. Colour codes, a link with an
  ordinary address and a progress line are not reported.
- **A host spelled to read as another host** in an install command, a package or agent
  manifest, a registry setting, a requirements file or a shell script: Latin letters mixed with
  look-alike Cyrillic, Greek, Armenian or Cherokee letters in one word (also in the punycode
  `xn--` form), a word wholly in such letters that reads as a well-known name, full-width or
  enclosed letters, an ideographic full stop for a dot. The evidence shows the host it reads
  as. An internationalized domain written in one script is not reported, and neither is an
  address shown in the prose of an instruction file.
- Shell execution covers `subprocess`/`os.system`, `asyncio.create_subprocess_*`, Node
  `child_process`, and common process-spawning libraries (Python `sh`/`plumbum`/`pexpect`/
  `invoke`/`fabric`; Node `zx`/`execa`/`cross-spawn`/`shelljs`/`tinyexec`/`node-pty`).
- MCP dangerous tools are classified by name/description both in JSON manifests **and when
  defined in code** (`server.tool("run_command", …)`, `@mcp.tool` over `def read_file`).
- **MCP tool annotations** are checked against the tool's handler: TypeScript/JavaScript
  `server.registerTool(name, { annotations }, handler)` and `server.tool(name, …, annotations,
  handler)`, Python `@mcp.tool(annotations=…)` (a dict or `ToolAnnotations(…)`) and
  `mcp.add_tool(fn, annotations=…)`. The annotations can be inline or a constant of the same file;
  the handler can be inline, the decorated function, or a function of the same file passed by
  name. Only the handler's own body is read. A call it makes to a helper function is not followed,
  in the same file or another, so a write done in a helper is not reported against the
  annotation (the write itself is still reported as a filesystem write). A missing
  `destructiveHint` is never reported: the MCP specification defaults it to true. Annotations a
  server builds at run time (a helper that returns them, a low-level `tools/list` handler) are not
  read. A read-only claim is contradicted by a file write or delete (`fs.promises.*`, names
  imported from `fs/promises`, and the module bound to a name of its own, as in
  `import * as fsp from "fs/promises"` or `import { promises as fsp } from "fs"`, included), by
  a PUT, PATCH or DELETE request, and by a process
  call that either runs what the tool is handed (a command line with a computed part, a computed
  program, subcommand or `sh -c` script) or runs a written-out command that changes things:
  `rm`, `rmdir`, `mv`, `cp`, `dd`, `chmod`, `chown`, `tee`, `truncate`, a `>` redirect into a
  file, `git push/commit/reset/checkout/clean/rm`, `kubectl apply/delete/patch/create/scale`,
  `docker rm/rmi/run`, `npm install/i/ci/add/uninstall`, `yarn add/remove`,
  `pnpm add/remove/install`, `pip install/uninstall` (also `python -m pip`). A POST does not
  count, because GraphQL and search APIs read through POST. A written-out `git log`,
  `kubectl get` or `ls` does not count, and neither does a computed argument after one
  (`["git", "-C", repo, "log"]`). In Python a command held in a module-level name that is
  assigned once in the file, to a string or a list of strings, reads as written out.
- SARIF, JSON and baseline files that SkillTotal wrote into the scanned folder are recognised by
  their content, listed in `needs_review` and not scanned (their rule descriptions quote detection
  patterns).
