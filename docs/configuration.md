# Configuration

How to configure SkillTotal: the project config file, environment variables and scanning through
a registry mirror. The ways to accept a reviewed finding are in
[Accepting findings](accepting-findings.md). The [README](../README.md) has the short version.

## Project config

Commit a `.skilltotal.toml` instead of repeating flags (CLI flags override it):

```toml
fail_on = "high"           # low | medium | high | critical
fail_on_score = 50         # or gate on the 0-100 risk score
fail_on_unanalyzed = true  # or when part of the component could not be analyzed (true/false)
exclude = ["vendor/*", "*.min.js"]
ignore = ["ST-NET-PY"]     # rule ids to drop
baseline = ".skilltotal-baseline.json"   # relative to this file; write it first (--write-baseline)

# Per-rule policy: reviewable gate decisions that live in the repo, not in a dashboard.
[policy]
"ST-SHELL-PIPE-EXEC" = "block"   # gate trips (exit 2) whenever this rule fires,
                                 # even with no fail_on configured
"ST-DESERIALIZE-PY" = "warn"     # explicit accept-but-show: reported, still counts toward
                                 # the risk score, but exempt from the fail_on severity gate
"ST-SENS-WORD" = "ignore"        # suppressed entirely (same effect as `ignore`)
```

A `baseline` path cannot name a network share or a device; pass one with `--baseline` instead.

The config is read from the directory you run `skilltotal` in (not from the scanned folder), or
from the file `--config` names; `--no-config` ignores it. A config it cannot honor stops the scan
with exit code 1, so a typo can't turn a gate off: invalid TOML, an unknown key, a value of the
wrong kind, an unknown policy action, a rule id in `ignore` or `[policy]` that no rule has (the
error suggests the closest id), a `--config` path that does not exist, or a `baseline` file that
does not exist yet. A relative `baseline` path is resolved against the config file's folder.

An applied config is always named: on a `Config    :` line in the text report, as a
`config applied: ...` line on stderr with `--json` or `--sarif`, and in the report's
`metadata.config_applied`. A `baseline` set in the config is named there too. How a baseline,
`ignore` and `[policy]` accept findings is in [Accepting findings](accepting-findings.md).

Which commands read it:

| Command | Reads |
|---|---|
| `scan` | Every key but `min_age` |
| `diff` | `exclude`, `ignore` and `[policy]` `ignore` entries. Not the gates (`fail_on`, `fail_on_score`, `fail_on_unanalyzed`, `block`), `warn` or `baseline`: `diff` gates with `--fail-on-new` |
| `guard`, `hook` | `[policy]` `min_age`, and only from your own `~/.skilltotal.toml` ([Minimum release age](cli.md#minimum-release-age)). Nothing from a project's or a component's file |
| `scan`, `diff`, `guard` | `max_file_size`, and only from your own `~/.skilltotal.toml` ([Your own settings](#your-own-settings)) |
| `inventory`, `mcp` | Nothing. They judge a component as it is published, and the MCP server runs outside any one project |

The GitHub Action and the pre-commit hook run `scan`, so they read every key.

`min_age` and `max_file_size` are an error in any config that is not `~/.skilltotal.toml`: a
project's file must not look as if it set the limit, or be able to change it.

### Your own settings

Two keys count only in `.skilltotal.toml` in your home folder:

```toml
max_file_size = 8          # MiB of one file read in full, a whole number from 1 to 16

[policy]
min_age = "7d"             # guard and the plugin: hold releases younger than this
```

`max_file_size` is the same as [`--max-file-size`](detection.md#size-limits), which overrides it. It
is read whatever folder you are in and whatever config is applied, `--no-config` included. It
never lowers the limit of an entry point. The plugin, `inventory` and the MCP server keep the default
limits. When your home
folder is itself inside what you scan, the key is not used and a note on stderr says so: use the flag.

> **Protect the config in CI.** The GitHub Action and the pre-commit hook run from the root of the
> repository they scan, so that repository's own `.skilltotal.toml` is applied, and a pull request
> can change it: lower `fail_on`, `ignore` a rule, point `baseline` at a file that suppresses
> everything. Inline `skilltotal:ignore` markers come with the code too. Put `.skilltotal.toml` and
> the baseline file under CODEOWNERS with branch protection, and review new ignore markers like any
> other code. When you scan code you don't control from its own root, pass `--no-config` (Action:
> `config: none`).

### A config that comes with the component

`skilltotal scan .` applies the `.skilltotal.toml` of the folder you are in. In your own repository
that is the point. In somebody else's it is a file the component's author wrote, and it can hide
what you are looking for.

> **Scanning somebody else's repository? Pass `--no-config`.**
> `cd their-repo && skilltotal scan . --no-config`, or scan it from a folder of your own that has
> no config: `skilltotal scan path/to/their-repo`. In the GitHub Action, set `config: none`.

SkillTotal cannot tell the two cases apart, so the config is applied either way, with the same
score, gates and exit codes. The report also says what the config hides through `exclude`,
`ignore`, `[policy]` `ignore` and `baseline`. It does so whenever SkillTotal found the config in
the current directory (you did not name it with `--config`), whatever you scan from there:

- A `Hidden by .skilltotal.toml` section lists the hidden rules with their file and line. Hidden
  capabilities are only counted.
- When a malicious indicator or a risk of medium severity or above is hidden, the verdict line says
  so, with the count and the highest level, instead of "No significant risks found".
- JSON has the same in `metadata.config_hidden`, SARIF in the run's `properties.config_hidden`, and
  stderr gets a warning with either format. The GitHub Action adds it to the log and the job summary.
- A config that hides nothing adds nothing to the report.

To find this out, the excluded files are read once, up to 2,000 files and 2 MB of text (entry
points and agent instructions first). When there is more, the report and the verdict line say how
many files were not checked. With this check, a scan takes about as long as one that excludes
nothing. In a small folder it can take up to twice as long as without the check. A config with
only gates, `warn` or `block` costs no extra time, and one that ignores rules or names a baseline
costs little. `diff` does the same for a side that contains the config, and warns on stderr.

## Inline suppression

A `skilltotal:ignore[ST-ID]` comment on a finding's line, or on the line above it, accepts that
occurrence when you scan a local folder. It never hides a malicious indicator. The rules are in
[Accepting findings](accepting-findings.md#inline-marker).

## Environment variables

Every variable is read from the environment of the process that runs SkillTotal, never from the
scanned component.

**Settings** (limits for the CLI, the plugin, the MCP server and the action):

| Variable | Default | What it sets |
|---|---|---|
| `SKILLTOTAL_MAX_ARCHIVE_MB` | 150 | Largest archive downloaded or read |
| `SKILLTOTAL_MAX_EXTENSION_MB` | 400 | Most bytes fetched for a `vscode:` or `openvsx:` extension. It has a limit of its own because most of a large `.vsix` is binaries the scan does not read |
| `SKILLTOTAL_MAX_EXTRACT_MB` | 400 | Largest total size an archive may extract to (the binary files of a `vscode:` or `openvsx:` extension do not count) |
| `SKILLTOTAL_MAX_ARCHIVE_MEMBERS` | 30000 | Most entries an archive may hold |
| `SKILLTOTAL_MAX_CLONE_MB` | 200 | Largest git working tree cloned |
| `SKILLTOTAL_MAX_READABLE_MB` | same as clone | Most text a scan reads |
| `SKILLTOTAL_CLONE_TIMEOUT` | 300 | Seconds a git clone may take |
| `SKILLTOTAL_WORKERS` | up to 4 | Processes a large scan uses (1 for one) |

A source over a limit is refused with its size and the variable to raise. A value that is not a
positive whole number is an error.

**Other variables:**

| Variable | Default | What it sets |
|---|---|---|
| `SKILLTOTAL_GITHUB_TOKEN` | unset | A GitHub token for the size check before a clone (below) |
| `SKILLTOTAL_NPM_REGISTRY`, `SKILLTOTAL_PYPI_INDEX`, `SKILLTOTAL_REGISTRY_TOKEN` | unset | A registry mirror to fetch `npm:` and `pypi:` sources from ([below](#scanning-through-a-registry-mirror)) |
| `VSCODE_EXTENSIONS` | unset | VS Code's own setting for its extensions folder; `inventory` and `guard --installed` read that folder too |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Where `inventory` and `guard --installed` look for Claude Code's config, plugins and skills, as Claude Code does |
| `SKILLTOTAL_STRICT`, `SKILLTOTAL_ALLOW_UNCHECKED`, `SKILLTOTAL_STRICT_PARTIAL`, `SKILLTOTAL_STRICT_OSV`, `SKILLTOTAL_HOOK_BUDGET`, `SKILLTOTAL_CACHE_DIR`, `SKILLTOTAL_OSV` | | The agent hooks: CI strict mode, what they let through, their time budget, their cache and the lockfile lookup in OSV ([plugin settings](plugin.md#settings)) |

`SKILLTOTAL_GITHUB_TOKEN`: before cloning a GitHub repository, SkillTotal asks the GitHub API how
large the checkout will be. Without a token GitHub allows 60 such requests an hour per address.
Past that, the size check is skipped and only the size limit applied during the clone itself is
left, so an oversized repository is downloaded before it is refused. With a token the limit is
5000 requests an hour. A fine-grained token with no permissions is enough. SkillTotal sends it
only to `api.github.com` and never along a redirect.

## Scanning through a registry mirror

If your installers fetch from a company mirror (Artifactory, Nexus, Verdaccio, devpi), point
SkillTotal at it to scan the copy they get:

| Variable | Default | What it sets |
|---|---|---|
| `SKILLTOTAL_NPM_REGISTRY` | unset | npm registry mirror that `npm:` sources are fetched from |
| `SKILLTOTAL_PYPI_INDEX` | unset | PyPI mirror that `pypi:` sources are fetched from |
| `SKILLTOTAL_REGISTRY_TOKEN` | unset | Token sent to the mirror as `Authorization: Bearer` |

```bash
export SKILLTOTAL_NPM_REGISTRY=https://artifactory.example.com/artifactory/api/npm/npm-remote
export SKILLTOTAL_PYPI_INDEX=https://artifactory.example.com/artifactory/api/pypi/pypi-remote
export SKILLTOTAL_REGISTRY_TOKEN=...   # optional; from your CI secret store
skilltotal scan npm:left-pad
skilltotal scan pypi:requests==2.32.3
```

- `SKILLTOTAL_NPM_REGISTRY` is the base URL of an npm-protocol registry: SkillTotal reads
  `<base>/<name>/<version or tag>` (or `<base>/<name>`) and downloads `dist.tarball`.
- `SKILLTOTAL_PYPI_INDEX` is the base of a PyPI-style JSON API: SkillTotal reads
  `<base>/pypi/<name>/json` (or `<base>/pypi/<name>/<version>/json`), the way pypi.org,
  Artifactory and devpi serve it. It is not the `/simple` URL pip uses.
- The URL must be https (plain http only for `localhost`, `127.0.0.1` or `::1`) and must not hold
  a user name, password, query or fragment. Anything else stops the scan with an error naming the
  variable.
- The token is sent only to the mirror's own scheme and host. It is never sent to the public
  registries, never follows a redirect to another host, and never appears in a report or an
  error.
- Download URLs the mirror returns must be on the mirror's host or the public registry's file
  host (`registry.npmjs.org`, `files.pythonhosted.org`); anything else is refused. Redirects to
  plain http are refused.
- The report says where the package came from: `component.download_url` is the mirror's file
  URL, and a `needs_review` note ("Fetched through a registry mirror") names the mirror.
  `--provenance` (deprecated) reads the mirror too.

The settings come only from the environment of the process that runs the scan, never from the
scanned component. Unset, `npm:` and `pypi:` sources are fetched from the public registries as
before. The Claude Code plugin uses the mirror for installs whose configured registry is that
mirror (see
[docs/plugin.md](https://github.com/pezhik/skilltotal/blob/main/docs/plugin.md#custom-registries-and-mirrors)).
The plugin's own settings are listed in
[docs/plugin.md](https://github.com/pezhik/skilltotal/blob/main/docs/plugin.md).
