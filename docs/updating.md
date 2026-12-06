# Updating SkillTotal

No install route updates itself, and the scanner never contacts a server to look for a newer
release. A new release reaches you when you run one of the commands below. Releases are listed in
the [changelog](../CHANGELOG.md); rule changes are in the [ruleset changelog](../RULES_CHANGELOG.md).

`skilltotal --version` prints the version you have. Every JSON report also names the engine and
ruleset versions that produced it (`metadata.skilltotal_version`, `metadata.ruleset_version`).

`skilltotal scan` reminds you once the installed rules are more than 90 days old: its text report
is followed by one `note:` line on stderr that gives their age and the update command. It compares
today's date with the release date stored in the package, so it works offline and cannot tell
whether a newer release exists.

## The command for each install route

| Installed with | Update with |
|---|---|
| `pipx install skilltotal` | `pipx upgrade skilltotal` |
| `pip install skilltotal` | `pip install -U skilltotal` |
| `uv tool install skilltotal` | `uv tool upgrade skilltotal` |
| `uv tool install skilltotal==<version>` | `uv tool install skilltotal@latest` (uv keeps an exact pin on upgrade) |
| `uvx skilltotal@<version>` | change the version in the command |
| `npx --package=skilltotal@<version>` | change the version in the command |
| GitHub Action `pezhik/skilltotal@v<version>` | change the tag, or let Dependabot propose it (below) |
| pre-commit `rev: v<version>` | `pre-commit autoupdate --repo https://github.com/pezhik/skilltotal` |
| Claude Code plugin | `claude plugin update skilltotal@skilltotal`, then `/reload-plugins` |
| MCP server | update the CLI, or change the version in a pinned `uvx` or `npx` entry of the client's config |

In CI, pin an exact version and move to a new one on purpose. A new scanner version can report
different results for the same code.

## GitHub Action: let Dependabot open the pull request

A pinned Action tag does not change until someone edits it. Dependabot can open a pull request
for each new release. Add `.github/dependabot.yml` to the repository that uses the Action:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

The pull request shows the new tag. The Action's own run on that pull request shows what the new
release reports.

## Claude Code plugin: two parts, two updates

The plugin is a hook. The `skilltotal` CLI installed on the machine does the scanning. The two
update separately:

1. The plugin: `claude plugin update skilltotal@skilltotal`, then `/reload-plugins` or a restart.
2. The CLI: `pipx upgrade skilltotal` or `pip install -U skilltotal`.

When the CLI is older than the plugin, the hook says so in the line it prints for the checked
install, and names the command to run.

Claude Code updates plugins by itself only for marketplaces where auto-update is on. It is on for
Anthropic's own marketplaces and off for all others, including this one. To turn it on, open
`/plugin`, go to the Marketplaces tab, choose `skilltotal` and enable auto-update. Claude Code then
fetches new plugin releases in the background and tells you to run `/reload-plugins`. The CLI still
needs its own update.

## Official sources

SkillTotal is published at [skilltotal.ai](https://www.skilltotal.ai), on GitHub as
`pezhik/skilltotal`, and on PyPI and npm as `skilltotal`. The full list is on the
[official sources page](https://www.skilltotal.ai/official). A separate service at skilltotal.com is
run by another company and is not affiliated with this project.
