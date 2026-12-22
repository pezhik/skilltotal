#!/bin/sh
# SkillTotal: runs before every Bash or PowerShell command the agent wants to execute.
#
# The skilltotal CLI, which the person installs, reads the hook event on standard input and prints
# the whole answer itself, or nothing when the command installs nothing. This script only handles a
# CLI that is missing, older than this plugin or broken: it then prints one of the two fixed answers
# at the end, so that an install nobody checked never looks like one that was. It never approves a
# command, changes none, and runs nothing from the component being checked.

# With `.` or an empty element in PYTHONPATH, Python imports the CLI and its own library from the
# current folder first, which is the person's project. The other three can point there too.
unset PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONPYCACHEPREFIX

# The CLI's check. The second form is for Windows Smart App Control, which refuses to start
# skilltotal.exe: the signed Python on PATH runs the same CLI. It starts in the plugin's folder
# because `python -m` also looks for modules in the current one, which is the person's project.
# A CLI older than this plugin does not know --plugin and fails before it reads the event. One that
# died after reading it leaves nothing to read, and the next try then fails too.
check() {
  skilltotal hook claude-code --protocol 2 --plugin "${CLAUDE_PLUGIN_ROOT}" ||
    (cd "${CLAUDE_PLUGIN_ROOT}" &&
      python -m skilltotal hook claude-code --protocol 2 --plugin "${CLAUDE_PLUGIN_ROOT}")
}

# The same check by a CLI older than this plugin. `grep .` passes its answer on as it is, and fails
# when there is none: the silence of an old CLI is no verdict.
older_check() {
  { skilltotal hook claude-code ||
    (cd "${CLAUDE_PLUGIN_ROOT}" && python -m skilltotal hook claude-code); } | grep .
}

# Succeeds when CI strict mode is off, read the way the CLI reads it: SKILLTOTAL_STRICT decides
# when it is set, otherwise the variables CI services set. When awk cannot run, strict mode is on.
not_strict() {
  awk '
    function word(text) { gsub(/[ \t\r\n]/, "", text); return tolower(text) }
    function off(text) { return text ~ /^(0|false|no|off)$/ }
    BEGIN {
      own = word(ENVIRON["SKILLTOTAL_STRICT"])
      if (own != "") exit !off(own)
      count = split("CI TF_BUILD JENKINS_URL TEAMCITY_VERSION CODEBUILD_BUILD_ID BUILDKITE GITLAB_CI", names, " ")
      for (i = 1; i <= count; i++) {
        value = word(ENVIRON[names[i]])
        if (value != "" && !off(value)) exit 1
      }
      exit 0
    }'
}

# Succeeds when the event, if it is still there to read, names no installer, download or decoder.
# Only a heuristic, for the warning below. Quotes and other punctuation are dropped first, because
# the shell runs n''px as npx. An event that a failed CLI already read counts as an install.
names_no_install() {
  LC_ALL=C tr -cd '[:alnum:] /-' |
    grep -Eivq 'npm|npx|yarn|bun|pip|uv|python|py |mcp|poetry|pdm|conda|mamba|curl|wget|irm|iwr|iex|invoke-|downloadstring|downloadfile|webclient|corepack|rye |pixi|volta|easyinstall|deno|hatch|tox|nox|git .*clone| plugin.*(install|marketplace| add| update)| extension.*install|install-extension| skill.*(install| add)|smithery|base64|certutil|(powershell|pwsh).* [/-]e'
}

if check; then
  exit 0
fi

if not_strict; then
  if older_check || names_no_install; then
    exit 0
  fi
  echo '{"systemMessage": "SkillTotal did not check this command: the skilltotal CLI is not on PATH, is older than this plugin or failed to run. To fix it, install the CLI (pipx install skilltotal or pip install skilltotal) or update it (pipx upgrade skilltotal or pip install -U skilltotal). If it is installed, run pipx ensurepath and start Claude Code from a new terminal.", "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "SkillTotal did not check this command: its CLI is missing, older than the plugin or failed to run."}}'
  exit 0
fi

echo '{"systemMessage": "(CI rule) SkillTotal blocked this command: the skilltotal CLI is not on PATH, is older than this plugin or failed to run, so it could not be checked. To fix it, install the CLI (pipx install skilltotal or pip install skilltotal) or update it (pipx upgrade skilltotal or pip install -U skilltotal). Strict mode is on because SKILLTOTAL_STRICT, CI or the variable of a CI service is set (SKILLTOTAL_STRICT=0 turns it off).", "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "(CI rule) SkillTotal blocked this command: the skilltotal CLI is not on PATH, is older than this plugin or failed to run, so it could not be checked."}}'
