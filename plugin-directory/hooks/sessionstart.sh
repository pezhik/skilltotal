#!/bin/sh
# SkillTotal: runs when a session starts and when skills or settings change. The skilltotal CLI
# tells the agent what its last look at the installed components found, and starts the next look in
# the background. The second form is for Windows Smart App Control (see pretooluse.sh).

# Python must not import the CLI from the person's project (see pretooluse.sh).
unset PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONPYCACHEPREFIX

watch() {
  skilltotal watch --session --plugin "${CLAUDE_PLUGIN_ROOT}" ||
    (cd "${CLAUDE_PLUGIN_ROOT}" &&
      python -m skilltotal watch --session --plugin "${CLAUDE_PLUGIN_ROOT}")
}

if watch; then
  exit 0
fi

# A CLI older than this plugin does not know --plugin. It still does what it can, and when it has
# nothing to say, or there is no CLI at all, the person is told.
if skilltotal watch --session | grep .; then
  exit 0
fi
echo '{"systemMessage": "SkillTotal cannot fully check installs: the skilltotal CLI is not on PATH, is older than this plugin or failed to run. To fix it, install the CLI (pipx install skilltotal or pip install skilltotal) or update it (pipx upgrade skilltotal or pip install -U skilltotal)."}'
